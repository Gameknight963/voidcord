#include "../../include/voidcord.hpp"

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <optional>
#include <vector>

namespace {

constexpr std::uint32_t ExpiryMs = 14u * 86'400'000u;
constexpr std::uint32_t NagMs = 7u * 86'400'000u;

constexpr std::uint32_t NagSearchWindow = 256;
constexpr std::uint32_t EntryLookback = 256;
constexpr std::uint32_t ExpiryLocatorVersion = 1;

// xor eax, eax; mov dword ptr [rcx], eax; mov rax, rcx; ret
constexpr std::array<std::uint8_t, 8> ReturnNotExpiring = {
    0x31, 0xC0, 0x89, 0x01, 0x48, 0x89, 0xC8, 0xC3
};

std::uint32_t ReadU32(const std::uint8_t* p) {
    std::uint32_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

bool ContainsU32(const std::uint8_t* data, std::uint32_t len, std::uint32_t value) {
    if (len < 4) {
        return false;
    }
    for (std::uint32_t i = 0; i <= len - 4; ++i) {
        if (ReadU32(data + i) == value) {
            return true;
        }
    }
    return false;
}

std::optional<std::uint32_t> LocateBuildExpiry(const voidcord::Sdk::HostApi& api) {
    std::vector<std::uint32_t> candidates;

    const std::vector<VoidcordSection> sections = api.Sections();
    for (const VoidcordSection& sec : sections) {
        if (!sec.Executable || sec.Size < 16) {
            continue;
        }
        const std::uint8_t* bytes = sec.Data;
        const std::uint32_t limit = sec.Size - 4;

        for (std::uint32_t i = 0; i <= limit; ++i) {
            if (ReadU32(bytes + i) != ExpiryMs) {
                continue;
            }

            const std::uint32_t winLen = (std::min)(NagSearchWindow, sec.Size - i);
            if (!ContainsU32(bytes + i, winLen, NagMs)) {
                continue;
            }

            const std::uint32_t backStart = i > EntryLookback ? i - EntryLookback : 0;
            for (std::uint32_t j = i; j >= backStart + 6; --j) {
                const std::uint32_t pos = j - 6;
                if (bytes[pos] != 0x31 || bytes[pos + 1] != 0xC0) {
                    continue;
                }
                const std::uint32_t entryRva = sec.Rva + pos;
                const std::optional<VoidcordDecodedInsn> first = api.DecodeOne(entryRva, 4);
                const std::optional<VoidcordDecodedInsn> second =
                    first.has_value() ? api.DecodeOne(entryRva + first->Length, 8) : std::nullopt;
                if (first.has_value() && second.has_value() &&
                    first->Kind == VOIDCORD_OP_XOR &&
                    (first->Flags & VOIDCORD_INSN_DST_EAX) != 0 &&
                    second->Kind == VOIDCORD_OP_CMP &&
                    (second->Flags & VOIDCORD_INSN_SRC_MEM_RDX) != 0 &&
                    second->MemDisp == 0x11 &&
                    second->HasImmediate &&
                    second->Immediate == 0) {
                    candidates.push_back(entryRva);
                    break;
                }
            }
        }
    }

    std::sort(candidates.begin(), candidates.end());
    candidates.erase(std::unique(candidates.begin(), candidates.end()), candidates.end());

    if (candidates.size() != 1) {
        char buf[128]{};
        std::snprintf(buf, sizeof(buf),
            "expiry-plugin: expected 1 build_expiry candidate, matched %zu", candidates.size());
        api.Log(buf);
        return std::nullopt;
    }
    return candidates[0];
}

} // namespace

extern "C" VOIDCORD_PLUGIN_EXPORT void voidcord_plugin_info(VoidcordPluginInfo* outInfo) {
    outInfo->Name = "Build Expiry";
    outInfo->Version = "0.1.0";
    outInfo->Description = "Disables Phoenix 14-day build expiry";
    outInfo->Flags = VOIDCORD_PLUGIN_NONE;
}

extern "C" VOIDCORD_PLUGIN_EXPORT bool voidcord_plugin_init(const VoidcordHostApi* rawApi) {
    const voidcord::Sdk::HostApi api(rawApi);
    if (!api.IsCompatible()) {
        return false;
    }

    const std::optional<std::uint32_t> expiryRva = api.ResolveRva(
        "expiry.state", ExpiryLocatorVersion,
        [&api]() { return LocateBuildExpiry(api); });
    if (!expiryRva.has_value()) {
        return false;
    }

    const std::uint8_t* target = api.Ptr(*expiryRva);
    char buf[128]{};
    std::snprintf(buf, sizeof(buf),
        "expiry-plugin: state at RVA 0x%X (orig bytes: %02X %02X %02X)",
        *expiryRva, target[0], target[1], target[2]);
    api.Log(buf);

    if (!api.WriteCode(*expiryRva, ReturnNotExpiring)) {
        api.Log("expiry-plugin: WriteCode failed");
        return false;
    }

    api.Log("expiry-plugin: patched build_expiry::state (disabled)");
    return true;
}
