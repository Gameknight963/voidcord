#include "patch.hpp"

#include <Windows.h>
#include <cstring>

namespace voidcord::Patch {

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

} // namespace voidcord::Patch
