#pragma once

#include <cstdint>

#include "../include/voidcord.h"
#include "pe.hpp"

namespace voidcord::Gateway {

bool Install(const Pe::Image& image);
std::size_t HookedEventCount();
bool RegisterInterceptor(
    std::uint32_t ownerId,
    const char* eventName,
    VoidcordGatewayInterceptorFn callback,
    void* userData);
void UnregisterByOwner(std::uint32_t ownerId);

} // namespace voidcord::Gateway
