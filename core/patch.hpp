#pragma once

#include <cstdint>
#include <span>

#include "../include/voidcord.h"
#include "pe.hpp"

namespace voidcord::Patch {

bool WriteCode(void* address, std::span<const std::uint8_t> bytes);
void RecordRange(VoidcordPluginHandle hPlugin, std::uint32_t rva, std::span<const std::uint8_t> originalBytes);
bool HasOverlap(std::uint32_t rva, std::uint32_t len);
void RestoreByOwner(const Pe::Image& image, VoidcordPluginHandle hPlugin);

} // namespace voidcord::Patch
