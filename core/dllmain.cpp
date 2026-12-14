#include <Windows.h>

#include "expiry.hpp"
#include "gate.hpp"
#include "log.hpp"
#include "pe.hpp"

namespace {

HMODULE g_self = nullptr;

VOID CALLBACK ApcInit(ULONG_PTR /*param*/) {
    voidcord::Log::Init(g_self);
    voidcord::Log::Write("ApcInit: running before host entry point");

    const std::optional<voidcord::Pe::Image> image = voidcord::Pe::Image::FromCurrentExe();
    if (!image) {
        voidcord::Log::Write("ApcInit: failed to parse host PE image");
        return;
    }

    voidcord::Log::Writef("ApcInit: host base=0x%llX, sections=%zu, pdata_funcs=%zu",
        static_cast<unsigned long long>(image->Base()),
        image->Sections().size(),
        image->Functions().size());

    voidcord::Gate::Open(*image);
    voidcord::Gate::CloseEnforced(*image);
    voidcord::Expiry::Disable(*image);
}

} // namespace

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID /*reserved*/) {
    if (reason == DLL_PROCESS_ATTACH) {
        g_self = instance;
        DisableThreadLibraryCalls(instance);
        QueueUserAPC(ApcInit, GetCurrentThread(), 0);
    }
    return TRUE;
}
