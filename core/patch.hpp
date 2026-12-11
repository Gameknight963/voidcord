#pragma once

#include <cstdint>
#include <span>

namespace voidcord::patch {

bool write_code(void* address, std::span<const std::uint8_t> bytes);

} // namespace voidcord::patch
