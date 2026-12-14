#include <Windows.h>

#include "cache.hpp"
#include "gate.hpp"
#include "log.hpp"
#include "pe.hpp"
#include "plugins.hpp"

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

    voidcord::Log::Writef("ApcInit: host base=0x%llX, sections=%zu, pdata_funcs=%zu, build=%s",
        static_cast<unsigned long long>(image->Base()),
        image->Sections().size(),
        image->Functions().size(),
        image->BuildFingerprint().c_str());

    voidcord::Cache cache;
    cache.Load(g_self, *image);

    voidcord::Gate::Open(*image, cache);
    voidcord::Gate::CloseEnforced(*image, cache);
    voidcord::Plugins::LoadAll(g_self, *image, cache);

    cache.Save();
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
