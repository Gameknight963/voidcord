#include "patch.hpp"

#include <Windows.h>
#include <cstring>
#include <mutex>
#include <vector>

namespace voidcord::Patch {

namespace {

struct PatchedRange {
    std::uint32_t BeginRva = 0;
    std::uint32_t EndRva = 0;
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

void RecordRange(std::uint32_t rva, std::uint32_t len) {
    if (len == 0) {
        return;
    }
    std::lock_guard<std::mutex> lock(g_mutex);
    g_ranges.push_back(PatchedRange{.BeginRva = rva, .EndRva = rva + len});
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

} // namespace voidcord::Patch
