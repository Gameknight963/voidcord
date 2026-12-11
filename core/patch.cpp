#include "patch.hpp"

#include <Windows.h>
#include <cstring>

namespace voidcord::patch {

bool write_code(void* address, std::span<const std::uint8_t> bytes) {
    if (!address || bytes.empty()) {
        return false;
    }

    DWORD old_protect = 0;
    if (!VirtualProtect(address, bytes.size(), PAGE_EXECUTE_READWRITE, &old_protect)) {
        return false;
    }

    std::memcpy(address, bytes.data(), bytes.size());
    FlushInstructionCache(GetCurrentProcess(), address, bytes.size());

    DWORD ignored = 0;
    VirtualProtect(address, bytes.size(), old_protect, &ignored);
    return true;
}

} // namespace voidcord::patch
