#include "gate.hpp"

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

// mov al, 2; ret
constexpr std::array<std::uint8_t, 3> ReturnNoGate = {0xB0, 0x02, 0xC3};

// xor eax, eax; ret
constexpr std::array<std::uint8_t, 3> ReturnFalse = {0x31, 0xC0, 0xC3};

struct CallSite {
    std::uint32_t SiteRva = 0;
    std::uint32_t TargetRva = 0;
};

std::int32_t ReadI32(const std::uint8_t* p) {
    std::int32_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

// Finds the unique .pdata function that loads the string literal containing `GateBlockedLiteral`.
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

// Collects direct `call rel32` (0xE8) instructions in `fn` whose targets are valid .pdata function starts.
std::vector<CallSite> FindDirectCalls(const Pe::Image& image, const Pe::FunctionRange& fn) {
    std::vector<CallSite> calls;
    if (fn.Size() < 5) {
        return calls;
    }
    const std::uint8_t* code = image.Ptr(fn.BeginRva);
    const std::uint32_t limit = fn.Size() - 4;
    for (std::uint32_t i = 0; i < limit; ++i) {
        if (code[i] != 0xE8) {
            continue;
        }
        const std::uint32_t siteRva = fn.BeginRva + i;
        const std::int64_t target =
            static_cast<std::int64_t>(siteRva) + 5 + ReadI32(code + i + 1);
        if (target <= 0 || target > 0xFFFFFFFFLL) {
            continue;
        }
        const std::uint32_t targetRva = static_cast<std::uint32_t>(target);
        if (image.FindFunctionExact(targetRva).has_value()) {
            calls.push_back(CallSite{.SiteRva = siteRva, .TargetRva = targetRva});
        }
    }
    return calls;
}

std::optional<std::uint32_t> LocateReader(const Pe::Image& image, const Pe::FunctionRange& page) {
    const std::vector<CallSite> calls = FindDirectCalls(image, page);

    // Pattern 1 (non-inlined stub): adjacent calls (A, B) where A is <= 64 bytes and A's first call is B.
    std::vector<std::uint32_t> candidates;
    for (std::size_t i = 0; i + 1 < calls.size(); ++i) {
        const std::optional<Pe::FunctionRange> stub = image.FindFunctionExact(calls[i].TargetRva);
        if (!stub || stub->Size() > MaxStubSize) {
            continue;
        }
        const std::vector<CallSite> stubCalls = FindDirectCalls(image, *stub);
        if (!stubCalls.empty() && stubCalls[0].TargetRva == calls[i + 1].TargetRva) {
            candidates.push_back(calls[i + 1].TargetRva);
        }
    }

    std::sort(candidates.begin(), candidates.end());
    candidates.erase(std::unique(candidates.begin(), candidates.end()), candidates.end());
    if (candidates.size() == 1) {
        return candidates[0];
    }

    // Pattern 2 (inlined check): `call target` immediately followed by `cmp al, 2` (3C 02) or `nop; cmp al, 2`.
    candidates.clear();
    for (const CallSite& c : calls) {
        const std::uint32_t after = c.SiteRva + 5;
        if (after + 2 > page.EndRva) {
            continue;
        }
        const std::uint8_t* next = image.Ptr(after);
        const bool directCmp = (next[0] == 0x3C && next[1] == 0x02);
        const bool nopCmp = (after + 3 <= page.EndRva &&
            next[0] == 0x90 && next[1] == 0x3C && next[2] == 0x02);
        if (directCmp || nopCmp) {
            candidates.push_back(c.TargetRva);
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

    const std::uint8_t* code = image.Ptr(fn.BeginRva);
    std::uint32_t pos = 0;

    // 1. Prologue: `push rax` (50) or `sub rsp, imm8` (48 83 EC imm8)
    if (code[0] == 0x50) {
        pos = 1;
    } else if (code[0] == 0x48 && code[1] == 0x83 && code[2] == 0xEC) {
        pos = 4;
    } else {
        return false;
    }

    // 2. State pointer off rcx:
    //    Variant A: `mov eax, imm32; add rax, [rcx]; mov rcx, rax`
    //    Variant B: `mov rcx, [rcx]; add rcx, imm8/imm32`
    if (pos + 11 <= size &&
        code[pos] == 0xB8 &&
        code[pos + 5] == 0x48 && code[pos + 6] == 0x03 && code[pos + 7] == 0x01 &&
        code[pos + 8] == 0x48 && code[pos + 9] == 0x89 && code[pos + 10] == 0xC1) {
        pos += 11;
    } else if (pos + 7 <= size &&
               code[pos] == 0x48 && code[pos + 1] == 0x8B && code[pos + 2] == 0x09) {
        pos += 3;
        if (pos + 4 <= size &&
            code[pos] == 0x48 && code[pos + 1] == 0x83 && code[pos + 2] == 0xC1) {
            pos += 4;
        } else if (pos + 7 <= size &&
                   code[pos] == 0x48 && code[pos + 1] == 0x81 && code[pos + 2] == 0xC1) {
            pos += 7;
        } else {
            return false;
        }
    } else {
        return false;
    }

    // 3. `call rel32` into an executable section (callee may be a leaf function omitted from .pdata)
    if (pos + 5 > size || code[pos] != 0xE8) {
        return false;
    }
    const std::uint32_t callSiteRva = fn.BeginRva + pos;
    const std::int64_t callTarget =
        static_cast<std::int64_t>(callSiteRva) + 5 + ReadI32(code + pos + 1);
    if (callTarget <= 0 || callTarget > 0xFFFFFFFFLL) {
        return false;
    }
    const std::uint32_t callTargetRva = static_cast<std::uint32_t>(callTarget);
    bool targetInCode = false;
    for (const Pe::Section& sec : image.Sections()) {
        if (sec.Executable && callTargetRva >= sec.Rva && callTargetRva < sec.Rva + sec.Size) {
            targetInCode = true;
            break;
        }
    }
    if (!targetInCode) {
        return false;
    }
    pos += 5;

    // 4. `mov al, [rax + disp]` (8A 00 | 8A 40 disp8 | 8A 80 disp32) + `xor al, 1` (34 01)
    if (pos + 2 <= size && code[pos] == 0x8A && code[pos + 1] == 0x00) {
        pos += 2;
    } else if (pos + 3 <= size && code[pos] == 0x8A && code[pos + 1] == 0x40) {
        pos += 3;
    } else if (pos + 6 <= size && code[pos] == 0x8A && code[pos + 1] == 0x80) {
        pos += 6;
    } else {
        return false;
    }

    if (pos + 2 > size || code[pos] != 0x34 || code[pos + 1] != 0x01) {
        return false;
    }
    pos += 2;

    // 5. Epilogue (`pop rax/rcx` or `add rsp, imm8`) + `ret` (C3) at exact function end
    if (pos + 2 == size && (code[pos] == 0x58 || code[pos] == 0x59) && code[pos + 1] == 0xC3) {
        return true;
    }
    if (pos + 5 == size &&
        code[pos] == 0x48 && code[pos + 1] == 0x83 && code[pos + 2] == 0xC4 &&
        code[pos + 4] == 0xC3) {
        return true;
    }

    return false;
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

bool Open(const Pe::Image& image) {
    const std::optional<Pe::FunctionRange> page = FindGatePage(image);
    if (!page) {
        return false;
    }
    Log::Writef("gate: page function at RVA 0x%X..0x%X (%u bytes)",
        page->BeginRva, page->EndRva, page->Size());

    const std::optional<std::uint32_t> readerRva = LocateReader(image, *page);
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

bool CloseEnforced(const Pe::Image& image) {
    const std::optional<std::uint32_t> enforcedRva = LocateEnforced(image);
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
