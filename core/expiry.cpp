#include "expiry.hpp"

#include "disasm.hpp"
#include "log.hpp"
#include "patch.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <optional>
#include <vector>

namespace voidcord::Expiry {

namespace {

// 14 days in ms (0x48190800) and 7 days in ms (0x240C8400)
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

std::optional<std::uint32_t> LocateBuildExpiry(const Pe::Image& image) {
    std::vector<std::uint32_t> candidates;

    for (const Pe::Section& sec : image.Sections()) {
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

            // Search backward within EntryLookback for `xor eax, eax` followed by `cmp byte ptr [rdx + 0x11], 0`.
            const std::uint32_t backStart = i > EntryLookback ? i - EntryLookback : 0;
            for (std::uint32_t j = i; j >= backStart + 6; --j) {
                const std::uint32_t pos = j - 6;
                if (bytes[pos] != 0x31 || bytes[pos + 1] != 0xC0) {
                    continue;
                }
                const std::uint32_t entryRva = sec.Rva + pos;
                const std::optional<Disasm::DecodedInsn> first = Disasm::DecodeOne(image, entryRva, 4);
                const std::optional<Disasm::DecodedInsn> second =
                    first.has_value() ? Disasm::DecodeOne(image, entryRva + first->Length, 8) : std::nullopt;
                if (first.has_value() && second.has_value() &&
                    first->Kind == Disasm::OpKind::Xor && first->DstIsEax &&
                    second->Kind == Disasm::OpKind::Cmp && second->SrcIsMemRdx &&
                    second->MemDisp == 0x11 && second->Immediate == 0) {
                    candidates.push_back(entryRva);
                    break;
                }
            }
        }
    }

    std::sort(candidates.begin(), candidates.end());
    candidates.erase(std::unique(candidates.begin(), candidates.end()), candidates.end());

    if (candidates.size() != 1) {
        Log::Writef("expiry: expected 1 build_expiry candidate, matched %zu", candidates.size());
        return std::nullopt;
    }
    return candidates[0];
}

} // namespace

bool Disable(const Pe::Image& image, Cache& cache) {
    const std::optional<std::uint32_t> expiryRva = cache.Resolve(
        image, "expiry.state", ExpiryLocatorVersion,
        [&image]() { return LocateBuildExpiry(image); });
    if (!expiryRva) {
        return false;
    }

    std::uint8_t* target = image.Ptr(*expiryRva);
    Log::Writef("expiry: state at RVA 0x%X (orig bytes: %02X %02X %02X)",
        *expiryRva, target[0], target[1], target[2]);

    if (!Patch::WriteCode(target, ReturnNotExpiring)) {
        Log::Writef("expiry: VirtualProtect/write failed (err=%lu)", GetLastError());
        return false;
    }

    Log::Write("expiry: patched with 'xor eax, eax; mov [rcx], eax; mov rax, rcx; ret' (disabled)");
    return true;
}

} // namespace voidcord::Expiry
