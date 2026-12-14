#pragma once

#include "pe.hpp"

namespace voidcord::Gate {

bool Open(const Pe::Image& image);
bool CloseEnforced(const Pe::Image& image);

} // namespace voidcord::Gate
