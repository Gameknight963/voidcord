#pragma once

#include <cstdint>

#include "../include/voidcord.h"
#include "cache.hpp"
#include "pe.hpp"

namespace voidcord::Http {

bool Install(const Pe::Image& image, Cache& cache);
bool IsInstalled();
bool RegisterInterceptor(std::uint32_t ownerId, VoidcordHttpInterceptorFn callback, void* userData);
void UnregisterByOwner(std::uint32_t ownerId);

} // namespace voidcord::Http
