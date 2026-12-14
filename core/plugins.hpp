#pragma once

#include <Windows.h>

#include "cache.hpp"
#include "pe.hpp"

namespace voidcord::Plugins {

void LoadAll(HMODULE selfModule, const Pe::Image& image, Cache& cache);

} // namespace voidcord::Plugins
