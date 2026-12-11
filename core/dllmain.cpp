#include <Windows.h>

#include "gate.hpp"
#include "log.hpp"
#include "pe.hpp"

namespace {

HMODULE g_self = nullptr;

VOID CALLBACK apc_init(ULONG_PTR /*param*/) {
    voidcord::log::init(g_self);
    voidcord::log::write("apc_init: running before host entry point");

    const std::optional<voidcord::pe::Image> image = voidcord::pe::Image::from_current_exe();
    if (!image) {
        voidcord::log::write("apc_init: failed to parse host PE image");
        return;
    }

    voidcord::log::writef("apc_init: host base=0x%llX, sections=%zu, pdata_funcs=%zu",
        static_cast<unsigned long long>(image->base()),
        image->sections().size(),
        image->functions().size());

    voidcord::gate::open(*image);
}

} // namespace

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID /*reserved*/) {
    if (reason == DLL_PROCESS_ATTACH) {
        g_self = instance;
        DisableThreadLibraryCalls(instance);
        QueueUserAPC(apc_init, GetCurrentThread(), 0);
    }
    return TRUE;
}
