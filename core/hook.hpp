#pragma once

#include <cstdint>

#include "pe.hpp"

namespace voidcord::Hook {

bool Init();
bool Attach(const Pe::Image& image, std::uint32_t rva, void* detour, void** outOriginal);
bool HasOverlap(std::uint32_t rva, std::uint32_t len);

} // namespace voidcord::Hook
