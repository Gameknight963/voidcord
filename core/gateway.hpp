#pragma once

#include <cstdint>

#include "../include/voidcord.h"
#include "pe.hpp"

namespace voidcord::Gateway {

bool Install(const Pe::Image& image);
std::size_t HookedEventCount();
bool RegisterInterceptor(
    VoidcordPluginHandle hPlugin,
    const char* eventName,
    VoidcordGatewayInterceptorFn callback,
    void* userData);
void UnregisterByOwner(VoidcordPluginHandle hPlugin);

} // namespace voidcord::Gateway
