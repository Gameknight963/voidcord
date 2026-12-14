#pragma once

#include "cache.hpp"
#include "pe.hpp"

namespace voidcord::Gate {

bool Open(const Pe::Image& image, Cache& cache);
bool CloseEnforced(const Pe::Image& image, Cache& cache);

} // namespace voidcord::Gate
