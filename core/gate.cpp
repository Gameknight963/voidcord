#include "gate.hpp"

#include "disasm.hpp"
#include "log.hpp"
#include "patch.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <optional>
#include <vector>

namespace voidcord::Gate {

namespace {

constexpr std::string_view GateBlockedLiteral = "desktop_access_gate_blocked";
constexpr std::uint32_t LiteralReach = 512;
constexpr std::uint32_t MaxStubSize = 64;

constexpr std::uint32_t ReaderLocatorVersion = 1;
constexpr std::uint32_t EnforcedLocatorVersion = 1;

// mov al, 2; ret
constexpr std::array<std::uint8_t, 3> ReturnNoGate = {0xB0, 0x02, 0xC3};

// xor eax, eax; ret
constexpr std::array<std::uint8_t, 3> ReturnFalse = {0x31, 0xC0, 0xC3};

std::int32_t ReadI32(const std::uint8_t* p) {
    std::int32_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

std::optional<Pe::FunctionRange> FindGatePage(const Pe::Image& image) {
    const std::vector<std::uint32_t> strHits = image.FindData(GateBlockedLiteral);
    if (strHits.empty()) {
        Log::Write("gate: literal 'desktop_access_gate_blocked' not found");
        return std::nullopt;
    }

    std::vector<Pe::FunctionRange> pages;
    for (const std::uint32_t strRva : strHits) {
        const std::uint32_t lo = strRva > LiteralReach ? strRva - LiteralReach : 0;
        const std::uint32_t hi = strRva;

        std::uint32_t bestTarget = 0;
        bool hasBest = false;
        std::vector<std::uint32_t> bestSites;

        for (const Pe::Section& sec : image.Sections()) {
            if (!sec.Executable || sec.Size < 7) {
                continue;
            }
            const std::uint8_t* bytes = sec.Data;
            const std::uint32_t limit = sec.Size - 6;
            for (std::uint32_t i = 1; i < limit; ++i) {
                if (bytes[i] != 0x8D) {
                    continue;
                }
                const std::uint8_t rex = bytes[i - 1];
                const std::uint8_t modrm = bytes[i + 1];
                if ((rex != 0x48 && rex != 0x4C) || (modrm & 0xC7) != 0x05) {
                    continue;
                }
                const std::uint32_t siteRva = sec.Rva + (i - 1);
                const std::int64_t target =
                    static_cast<std::int64_t>(siteRva) + 7 + ReadI32(bytes + i + 2);
                if (target < lo || target > hi) {
                    continue;
                }
                const std::uint32_t targetRva = static_cast<std::uint32_t>(target);
                if (!hasBest || targetRva > bestTarget) {
                    hasBest = true;
                    bestTarget = targetRva;
                    bestSites.clear();
                    bestSites.push_back(siteRva);
                } else if (targetRva == bestTarget) {
                    bestSites.push_back(siteRva);
                }
            }
        }

        for (const std::uint32_t siteRva : bestSites) {
            const std::optional<Pe::FunctionRange> fn = image.FindFunction(siteRva);
            if (fn.has_value()) {
                pages.push_back(*fn);
            }
        }
    }

    std::sort(pages.begin(), pages.end(),
        [](const Pe::FunctionRange& a, const Pe::FunctionRange& b) {
            return a.BeginRva < b.BeginRva;
        });
    pages.erase(std::unique(pages.begin(), pages.end(),
        [](const Pe::FunctionRange& a, const Pe::FunctionRange& b) {
            return a.BeginRva == b.BeginRva;
        }), pages.end());

    if (pages.size() != 1) {
        Log::Writef("gate: expected 1 page function, matched %zu", pages.size());
        return std::nullopt;
    }
    return pages[0];
}

std::vector<std::uint32_t> CollectDirectCalls(const Pe::Image& image, const Pe::FunctionRange& fn) {
    const std::vector<Disasm::DecodedInsn> insns = Disasm::DecodeRange(image, fn.BeginRva, fn.EndRva);
    std::vector<std::uint32_t> targets;
    for (const Disasm::DecodedInsn& insn : insns) {
        if (insn.Kind == Disasm::OpKind::Call && insn.TargetRva.has_value()) {
            targets.push_back(*insn.TargetRva);
        }
    }
    return targets;
}

std::optional<std::uint32_t> LocateReader(const Pe::Image& image) {
    const std::optional<Pe::FunctionRange> page = FindGatePage(image);
    if (!page) {
        return std::nullopt;
    }
    Log::Writef("gate: page function at RVA 0x%X..0x%X (%u bytes)",
        page->BeginRva, page->EndRva, page->Size());

    const std::vector<Disasm::DecodedInsn> insns =
        Disasm::DecodeRange(image, page->BeginRva, page->EndRva);

    std::vector<std::uint32_t> calls;
    for (const Disasm::DecodedInsn& insn : insns) {
        if (insn.Kind == Disasm::OpKind::Call && insn.TargetRva.has_value()) {
            calls.push_back(*insn.TargetRva);
        }
    }

    // Pattern 1 (non-inlined stub): adjacent calls (A, B) where A is <= 64 bytes and A's first call is B.
    std::vector<std::uint32_t> candidates;
    for (std::size_t i = 0; i + 1 < calls.size(); ++i) {
        const std::optional<Pe::FunctionRange> stub = image.FindFunctionExact(calls[i]);
        if (!stub || stub->Size() > MaxStubSize) {
            continue;
        }
        const std::vector<std::uint32_t> stubCalls = CollectDirectCalls(image, *stub);
        if (!stubCalls.empty() && stubCalls[0] == calls[i + 1]) {
            candidates.push_back(calls[i + 1]);
        }
    }

    std::sort(candidates.begin(), candidates.end());
    candidates.erase(std::unique(candidates.begin(), candidates.end()), candidates.end());
    if (candidates.size() == 1) {
        return candidates[0];
    }

    // Pattern 2 (inlined check): `call target` followed by `cmp al, 2` (skipping optional `nop`).
    candidates.clear();
    for (std::size_t i = 0; i + 1 < insns.size(); ++i) {
        if (insns[i].Kind != Disasm::OpKind::Call || !insns[i].TargetRva.has_value()) {
            continue;
        }
        std::size_t next = i + 1;
        if (next < insns.size() && insns[next].Kind == Disasm::OpKind::Nop) {
            ++next;
        }
        if (next < insns.size() &&
            insns[next].Kind == Disasm::OpKind::Cmp &&
            insns[next].DstIsAl &&
            insns[next].Immediate == 2) {
            candidates.push_back(*insns[i].TargetRva);
        }
    }

    std::sort(candidates.begin(), candidates.end());
    candidates.erase(std::unique(candidates.begin(), candidates.end()), candidates.end());
    if (candidates.size() == 1) {
        return candidates[0];
    }

    Log::Writef("gate: expected 1 reader candidate, matched %zu", candidates.size());
    return std::nullopt;
}

bool MatchesEnforcedShape(const Pe::Image& image, const Pe::FunctionRange& fn) {
    const std::uint32_t size = fn.Size();
    if (size < 16 || size > 48) {
        return false;
    }

    // Fast pre-filter before Zydis decode: must start with `push rax` (50) or `sub rsp, imm8` (48 83 EC)
    // and end with `ret` (C3).
    const std::uint8_t* raw = image.Ptr(fn.BeginRva);
    const bool validHead = (raw[0] == 0x50) || (raw[0] == 0x48 && raw[1] == 0x83 && raw[2] == 0xEC);
    if (!validHead || raw[size - 1] != 0xC3) {
        return false;
    }

    const std::vector<Disasm::DecodedInsn> insns =
        Disasm::DecodeRange(image, fn.BeginRva, fn.EndRva);
    if (insns.size() < 7 || insns.size() > 10) {
        return false;
    }

    std::size_t i = 0;

    // 1. Prologue: `push rax` or `sub rsp, imm`
    if (insns[i].Kind == Disasm::OpKind::Push ||
        (insns[i].Kind == Disasm::OpKind::Sub && insns[i].DstIsRsp)) {
        ++i;
    } else {
        return false;
    }

    // 2. State pointer off rcx:
    //    Variant A: `mov eax, imm; add rax, [rcx]; mov rcx, rax`
    //    Variant B: `mov rcx, [rcx]; add rcx, imm`
    if (i + 3 <= insns.size() &&
        insns[i].Kind == Disasm::OpKind::Mov && insns[i].DstIsEax && insns[i].Immediate.has_value() &&
        insns[i + 1].Kind == Disasm::OpKind::Add && insns[i + 1].DstIsRax && insns[i + 1].SrcIsMemRcx && insns[i + 1].MemDisp == 0 &&
        insns[i + 2].Kind == Disasm::OpKind::Mov && insns[i + 2].DstIsRcx && insns[i + 2].SrcIsRax) {
        i += 3;
    } else if (i + 2 <= insns.size() &&
               insns[i].Kind == Disasm::OpKind::Mov && insns[i].DstIsRcx && insns[i].SrcIsMemRcx && insns[i].MemDisp == 0 &&
               insns[i + 1].Kind == Disasm::OpKind::Add && insns[i + 1].DstIsRcx && insns[i + 1].Immediate.has_value()) {
        i += 2;
    } else {
        return false;
    }

    // 3. `call <executable target>`
    if (i + 5 != insns.size() ||
        insns[i].Kind != Disasm::OpKind::Call ||
        !insns[i].TargetRva.has_value() ||
        !image.IsExecutableRva(*insns[i].TargetRva)) {
        return false;
    }
    ++i;

    // 4. `mov al, [rax + disp]` + `xor al, 1`
    if (insns[i].Kind != Disasm::OpKind::Mov || !insns[i].DstIsAl || !insns[i].SrcIsMemRax) {
        return false;
    }
    ++i;

    if (insns[i].Kind != Disasm::OpKind::Xor || !insns[i].DstIsAl || insns[i].Immediate != 1) {
        return false;
    }
    ++i;

    // 5. Epilogue (`pop` or `add rsp, imm`) + `ret`
    const bool validEpilogue =
        insns[i].Kind == Disasm::OpKind::Pop ||
        (insns[i].Kind == Disasm::OpKind::Add && insns[i].DstIsRsp);
    return validEpilogue && insns[i + 1].Kind == Disasm::OpKind::Ret;
}

std::optional<std::uint32_t> LocateEnforced(const Pe::Image& image) {
    std::vector<std::uint32_t> candidates;
    for (const Pe::FunctionRange& fn : image.Functions()) {
        if (MatchesEnforcedShape(image, fn)) {
            candidates.push_back(fn.BeginRva);
        }
    }

    if (candidates.size() != 1) {
        Log::Writef("gate: expected 1 enforced candidate, matched %zu", candidates.size());
        return std::nullopt;
    }
    return candidates[0];
}

} // namespace

bool Open(const Pe::Image& image, Cache& cache) {
    const std::optional<std::uint32_t> readerRva = cache.Resolve(
        image, "gate.reader", ReaderLocatorVersion,
        [&image]() { return LocateReader(image); });
    if (!readerRva) {
        return false;
    }

    std::uint8_t* target = image.Ptr(*readerRva);
    Log::Writef("gate: reader at RVA 0x%X (orig bytes: %02X %02X %02X)",
        *readerRva, target[0], target[1], target[2]);

    if (!Patch::WriteCode(target, ReturnNoGate)) {
        Log::Writef("gate: VirtualProtect/write failed (err=%lu)", GetLastError());
        return false;
    }

    Log::Write("gate: patched with 'mov al, 2; ret' (open)");
    return true;
}

bool CloseEnforced(const Pe::Image& image, Cache& cache) {
    const std::optional<std::uint32_t> enforcedRva = cache.Resolve(
        image, "gate.enforced", EnforcedLocatorVersion,
        [&image]() { return LocateEnforced(image); });
    if (!enforcedRva) {
        return false;
    }

    std::uint8_t* target = image.Ptr(*enforcedRva);
    Log::Writef("gate: enforced at RVA 0x%X (orig bytes: %02X %02X %02X)",
        *enforcedRva, target[0], target[1], target[2]);

    if (!Patch::WriteCode(target, ReturnFalse)) {
        Log::Writef("gate: VirtualProtect/write failed for enforced (err=%lu)", GetLastError());
        return false;
    }

    Log::Write("gate: enforced patched with 'xor eax, eax; ret' (notifications on)");
    return true;
}

} // namespace voidcord::Gate
