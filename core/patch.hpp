#pragma once

#include <cstdint>
#include <span>

#include "pe.hpp"

namespace voidcord::Patch {

bool WriteCode(void* address, std::span<const std::uint8_t> bytes);
void RecordRange(std::uint32_t ownerId, std::uint32_t rva, std::span<const std::uint8_t> originalBytes);
bool HasOverlap(std::uint32_t rva, std::uint32_t len);
void RestoreByOwner(const Pe::Image& image, std::uint32_t ownerId);

} // namespace voidcord::Patch
