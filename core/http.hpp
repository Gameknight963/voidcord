#pragma once

#include <cstdint>

#include "../include/voidcord.h"
#include "cache.hpp"
#include "pe.hpp"

namespace voidcord::Http {

bool Install(const Pe::Image& image, Cache& cache);
bool IsInstalled();
bool RegisterInterceptor(VoidcordPluginHandle hPlugin, VoidcordHttpInterceptorFn callback, void* userData);
void UnregisterByOwner(VoidcordPluginHandle hPlugin);

} // namespace voidcord::Http
