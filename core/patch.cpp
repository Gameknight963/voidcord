#include "patch.hpp"

#include <Windows.h>
#include <algorithm>
#include <cstring>
#include <mutex>
#include <vector>

namespace voidcord::Patch {

namespace {

struct PatchedRange {
    VoidcordPluginHandle Owner = nullptr;
    std::uint32_t BeginRva = 0;
    std::uint32_t EndRva = 0;
    std::vector<std::uint8_t> OriginalBytes;
};

std::mutex g_mutex;
std::vector<PatchedRange> g_ranges;

} // namespace

bool WriteCode(void* address, std::span<const std::uint8_t> bytes) {
    if (!address || bytes.empty()) {
        return false;
    }

    DWORD oldProtect = 0;
    if (!VirtualProtect(address, bytes.size(), PAGE_EXECUTE_READWRITE, &oldProtect)) {
        return false;
    }

    std::memcpy(address, bytes.data(), bytes.size());
    FlushInstructionCache(GetCurrentProcess(), address, bytes.size());

    DWORD ignored = 0;
    VirtualProtect(address, bytes.size(), oldProtect, &ignored);
    return true;
}

void RecordRange(VoidcordPluginHandle hPlugin, std::uint32_t rva, std::span<const std::uint8_t> originalBytes) {
    if (originalBytes.empty()) {
        return;
    }
    std::lock_guard<std::mutex> lock(g_mutex);
    g_ranges.push_back(PatchedRange{
        .Owner = hPlugin,
        .BeginRva = rva,
        .EndRva = rva + static_cast<std::uint32_t>(originalBytes.size()),
        .OriginalBytes = std::vector<std::uint8_t>(originalBytes.begin(), originalBytes.end()),
    });
}

bool HasOverlap(std::uint32_t rva, std::uint32_t len) {
    if (len == 0) {
        return false;
    }
    const std::uint32_t endRva = rva + len;
    std::lock_guard<std::mutex> lock(g_mutex);
    for (const PatchedRange& range : g_ranges) {
        if (rva < range.EndRva && range.BeginRva < endRva) {
            return true;
        }
    }
    return false;
}

void RestoreByOwner(const Pe::Image& image, VoidcordPluginHandle hPlugin) {
    std::vector<PatchedRange> toRestore;
    {
        std::lock_guard<std::mutex> lock(g_mutex);
        std::vector<PatchedRange> remaining;
        remaining.reserve(g_ranges.size());
        for (PatchedRange& range : g_ranges) {
            if (range.Owner == hPlugin) {
                toRestore.push_back(std::move(range));
            } else {
                remaining.push_back(std::move(range));
            }
        }
        g_ranges = std::move(remaining);
    }

    for (std::size_t i = toRestore.size(); i > 0; --i) {
        const PatchedRange& range = toRestore[i - 1];
        WriteCode(image.Ptr(range.BeginRva), range.OriginalBytes);
    }
}

} // namespace voidcord::Patch
