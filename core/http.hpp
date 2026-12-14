#pragma once

#include "../include/voidcord.h"
#include "cache.hpp"
#include "pe.hpp"

namespace voidcord::Http {

bool Install(const Pe::Image& image, Cache& cache);
bool RegisterInterceptor(VoidcordHttpInterceptorFn callback, void* userData);

} // namespace voidcord::Http
