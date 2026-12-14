#pragma once

#include <cstdint>
#include <span>

namespace voidcord::Patch {

bool WriteCode(void* address, std::span<const std::uint8_t> bytes);
void RecordRange(std::uint32_t rva, std::uint32_t len);
bool HasOverlap(std::uint32_t rva, std::uint32_t len);

} // namespace voidcord::Patch
