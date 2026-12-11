#pragma once

#include <cstdint>
#include <span>

namespace voidcord::Patch {

bool WriteCode(void* address, std::span<const std::uint8_t> bytes);

} // namespace voidcord::Patch
