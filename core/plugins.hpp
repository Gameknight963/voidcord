#pragma once

#include <Windows.h>

#include "cache.hpp"
#include "pe.hpp"
#include "settings.hpp"

// Publicly opaque. Its address stays stable for the lifetime of the loaded DLL.
struct VoidcordPlugin {
    std::string Id;
    HMODULE Module = nullptr;
    bool CanUnload = false;
    bool HasHooks = false;
    bool Failed = false;
    voidcord::Settings::Store Settings;
};

namespace voidcord::Plugins {

const VoidcordHostApi* GetHostApi();
void LoadAll(HMODULE selfModule, const Pe::Image& image, Cache& cache);
void StartWatcher();

} // namespace voidcord::Plugins
