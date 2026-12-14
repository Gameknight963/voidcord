#include "../../include/voidcord.hpp"

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <optional>
#include <string_view>
#include <vector>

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

std::uint32_t RangeSize(const VoidcordFunctionRange& fn) {
    return fn.EndRva - fn.BeginRva;
}

std::optional<VoidcordFunctionRange> FindGatePage(const voidcord::Sdk::HostApi& api) {
    const std::vector<std::uint32_t> strHits = api.FindData(GateBlockedLiteral);
    if (strHits.empty()) {
        api.Log("gate-plugin: literal 'desktop_access_gate_blocked' not found");
        return std::nullopt;
    }

    const std::vector<VoidcordSection> sections = api.Sections();
    std::vector<VoidcordFunctionRange> pages;
    for (const std::uint32_t strRva : strHits) {
        const std::uint32_t lo = strRva > LiteralReach ? strRva - LiteralReach : 0;
        const std::uint32_t hi = strRva;

        std::uint32_t bestTarget = 0;
        bool hasBest = false;
        std::vector<std::uint32_t> bestSites;

        for (const VoidcordSection& sec : sections) {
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
            const std::optional<VoidcordFunctionRange> fn = api.FindFunction(siteRva);
            if (fn.has_value()) {
                pages.push_back(*fn);
            }
        }
    }

    std::sort(pages.begin(), pages.end(),
        [](const VoidcordFunctionRange& a, const VoidcordFunctionRange& b) {
            return a.BeginRva < b.BeginRva;
        });
    pages.erase(std::unique(pages.begin(), pages.end(),
        [](const VoidcordFunctionRange& a, const VoidcordFunctionRange& b) {
            return a.BeginRva == b.BeginRva;
        }), pages.end());

    if (pages.size() != 1) {
        char buf[128]{};
        std::snprintf(buf, sizeof(buf),
            "gate-plugin: expected 1 page function, matched %zu", pages.size());
        api.Log(buf);
        return std::nullopt;
    }
    return pages[0];
}

std::vector<std::uint32_t> CollectDirectCalls(
    const voidcord::Sdk::HostApi& api,
    const VoidcordFunctionRange& fn) {
    const std::vector<VoidcordDecodedInsn> insns = api.DecodeRange(fn.BeginRva, fn.EndRva);
    std::vector<std::uint32_t> targets;
    for (const VoidcordDecodedInsn& insn : insns) {
        if (insn.Kind == VOIDCORD_OP_CALL && insn.HasTarget) {
            targets.push_back(insn.TargetRva);
        }
    }
    return targets;
}

std::optional<std::uint32_t> LocateReader(const voidcord::Sdk::HostApi& api) {
    const std::optional<VoidcordFunctionRange> page = FindGatePage(api);
    if (!page.has_value()) {
        return std::nullopt;
    }

    char buf[128]{};
    std::snprintf(buf, sizeof(buf),
        "gate-plugin: page function at RVA 0x%X..0x%X (%u bytes)",
        page->BeginRva, page->EndRva, RangeSize(*page));
    api.Log(buf);

    const std::vector<VoidcordDecodedInsn> insns = api.DecodeRange(page->BeginRva, page->EndRva);

    std::vector<std::uint32_t> calls;
    for (const VoidcordDecodedInsn& insn : insns) {
        if (insn.Kind == VOIDCORD_OP_CALL && insn.HasTarget) {
            calls.push_back(insn.TargetRva);
        }
    }

    // Pattern 1 (non-inlined stub): adjacent calls (A, B) where A is <= 64 bytes and A's first call is B.
    std::vector<std::uint32_t> candidates;
    for (std::size_t i = 0; i + 1 < calls.size(); ++i) {
        const std::optional<VoidcordFunctionRange> stub = api.FindFunctionExact(calls[i]);
        if (!stub.has_value() || RangeSize(*stub) > MaxStubSize) {
            continue;
        }
        const std::vector<std::uint32_t> stubCalls = CollectDirectCalls(api, *stub);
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
        if (insns[i].Kind != VOIDCORD_OP_CALL || !insns[i].HasTarget) {
            continue;
        }
        std::size_t next = i + 1;
        if (next < insns.size() && insns[next].Kind == VOIDCORD_OP_NOP) {
            ++next;
        }
        if (next < insns.size() &&
            insns[next].Kind == VOIDCORD_OP_CMP &&
            (insns[next].Flags & VOIDCORD_INSN_DST_AL) != 0 &&
            insns[next].HasImmediate &&
            insns[next].Immediate == 2) {
            candidates.push_back(insns[i].TargetRva);
        }
    }

    std::sort(candidates.begin(), candidates.end());
    candidates.erase(std::unique(candidates.begin(), candidates.end()), candidates.end());
    if (candidates.size() == 1) {
        return candidates[0];
    }

    std::snprintf(buf, sizeof(buf),
        "gate-plugin: expected 1 reader candidate, matched %zu", candidates.size());
    api.Log(buf);
    return std::nullopt;
}

bool MatchesEnforcedShape(const voidcord::Sdk::HostApi& api, const VoidcordFunctionRange& fn) {
    const std::uint32_t size = RangeSize(fn);
    if (size < 16 || size > 48) {
        return false;
    }

    const std::uint8_t* raw = api.Ptr(fn.BeginRva);
    const bool validHead = (raw[0] == 0x50) || (raw[0] == 0x48 && raw[1] == 0x83 && raw[2] == 0xEC);
    if (!validHead || raw[size - 1] != 0xC3) {
        return false;
    }

    const std::vector<VoidcordDecodedInsn> insns = api.DecodeRange(fn.BeginRva, fn.EndRva);
    if (insns.size() < 7 || insns.size() > 10) {
        return false;
    }

    std::size_t i = 0;

    // 1. Prologue
    if (insns[i].Kind == VOIDCORD_OP_PUSH ||
        (insns[i].Kind == VOIDCORD_OP_SUB && (insns[i].Flags & VOIDCORD_INSN_DST_RSP) != 0)) {
        ++i;
    } else {
        return false;
    }

    // 2. State pointer off rcx
    if (i + 3 <= insns.size() &&
        insns[i].Kind == VOIDCORD_OP_MOV && (insns[i].Flags & VOIDCORD_INSN_DST_EAX) != 0 && insns[i].HasImmediate &&
        insns[i + 1].Kind == VOIDCORD_OP_ADD && (insns[i + 1].Flags & VOIDCORD_INSN_DST_RAX) != 0 &&
        (insns[i + 1].Flags & VOIDCORD_INSN_SRC_MEM_RCX) != 0 && insns[i + 1].MemDisp == 0 &&
        insns[i + 2].Kind == VOIDCORD_OP_MOV && (insns[i + 2].Flags & VOIDCORD_INSN_DST_RCX) != 0 &&
        (insns[i + 2].Flags & VOIDCORD_INSN_SRC_RAX) != 0) {
        i += 3;
    } else if (i + 2 <= insns.size() &&
               insns[i].Kind == VOIDCORD_OP_MOV && (insns[i].Flags & VOIDCORD_INSN_DST_RCX) != 0 &&
               (insns[i].Flags & VOIDCORD_INSN_SRC_MEM_RCX) != 0 && insns[i].MemDisp == 0 &&
               insns[i + 1].Kind == VOIDCORD_OP_ADD && (insns[i + 1].Flags & VOIDCORD_INSN_DST_RCX) != 0 &&
               insns[i + 1].HasImmediate) {
        i += 2;
    } else {
        return false;
    }

    // 3. `call <executable target>`
    if (i + 5 != insns.size() ||
        insns[i].Kind != VOIDCORD_OP_CALL ||
        !insns[i].HasTarget ||
        !api.IsExecutableRva(insns[i].TargetRva)) {
        return false;
    }
    ++i;

    // 4. `mov al, [rax + disp]` + `xor al, 1`
    if (insns[i].Kind != VOIDCORD_OP_MOV ||
        (insns[i].Flags & VOIDCORD_INSN_DST_AL) == 0 ||
        (insns[i].Flags & VOIDCORD_INSN_SRC_MEM_RAX) == 0) {
        return false;
    }
    ++i;

    if (insns[i].Kind != VOIDCORD_OP_XOR ||
        (insns[i].Flags & VOIDCORD_INSN_DST_AL) == 0 ||
        !insns[i].HasImmediate ||
        insns[i].Immediate != 1) {
        return false;
    }
    ++i;

    // 5. Epilogue + `ret`
    const bool validEpilogue =
        insns[i].Kind == VOIDCORD_OP_POP ||
        (insns[i].Kind == VOIDCORD_OP_ADD && (insns[i].Flags & VOIDCORD_INSN_DST_RSP) != 0);
    return validEpilogue && insns[i + 1].Kind == VOIDCORD_OP_RET;
}

std::optional<std::uint32_t> LocateEnforced(const voidcord::Sdk::HostApi& api) {
    std::vector<std::uint32_t> candidates;
    const std::size_t count = api.FunctionCount();
    for (std::size_t idx = 0; idx < count; ++idx) {
        const std::optional<VoidcordFunctionRange> fn = api.GetFunction(idx);
        if (fn.has_value() && MatchesEnforcedShape(api, *fn)) {
            candidates.push_back(fn->BeginRva);
        }
    }

    if (candidates.size() != 1) {
        char buf[128]{};
        std::snprintf(buf, sizeof(buf),
            "gate-plugin: expected 1 enforced candidate, matched %zu", candidates.size());
        api.Log(buf);
        return std::nullopt;
    }
    return candidates[0];
}

} // namespace

extern "C" VOIDCORD_PLUGIN_EXPORT void voidcord_plugin_info(VoidcordPluginInfo* outInfo) {
    outInfo->Name = "Access Gate";
    outInfo->Version = "0.1.0";
    outInfo->Description = "Bypasses Phoenix access gate and restores notifications";
    outInfo->Flags = VOIDCORD_PLUGIN_NONE;
}

extern "C" VOIDCORD_PLUGIN_EXPORT bool voidcord_plugin_init(const VoidcordHostApi* rawApi) {
    const voidcord::Sdk::HostApi api(rawApi);
    if (!api.IsCompatible()) {
        return false;
    }

    bool anyOk = false;

    const std::optional<std::uint32_t> readerRva = api.ResolveRva(
        "gate.reader", ReaderLocatorVersion,
        [&api]() { return LocateReader(api); });
    if (readerRva.has_value()) {
        const std::uint8_t* target = api.Ptr(*readerRva);
        char buf[128]{};
        std::snprintf(buf, sizeof(buf),
            "gate-plugin: reader at RVA 0x%X (orig bytes: %02X %02X %02X)",
            *readerRva, target[0], target[1], target[2]);
        api.Log(buf);

        if (api.WriteCode(*readerRva, ReturnNoGate)) {
            api.Log("gate-plugin: patched with 'mov al, 2; ret' (open)");
            anyOk = true;
        } else {
            api.Log("gate-plugin: WriteCode failed for reader");
        }
    }

    const std::optional<std::uint32_t> enforcedRva = api.ResolveRva(
        "gate.enforced", EnforcedLocatorVersion,
        [&api]() { return LocateEnforced(api); });
    if (enforcedRva.has_value()) {
        const std::uint8_t* target = api.Ptr(*enforcedRva);
        char buf[128]{};
        std::snprintf(buf, sizeof(buf),
            "gate-plugin: enforced at RVA 0x%X (orig bytes: %02X %02X %02X)",
            *enforcedRva, target[0], target[1], target[2]);
        api.Log(buf);

        if (api.WriteCode(*enforcedRva, ReturnFalse)) {
            api.Log("gate-plugin: enforced patched with 'xor eax, eax; ret' (notifications on)");
        } else {
            api.Log("gate-plugin: WriteCode failed for enforced");
        }
    }

    return anyOk;
}
