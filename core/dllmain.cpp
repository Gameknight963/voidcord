#include <Windows.h>

#include "cache.hpp"
#include "gateway.hpp"
#include "http.hpp"
#include "log.hpp"
#include "pe.hpp"
#include "plugins.hpp"

namespace {

HMODULE g_self = nullptr;
std::optional<voidcord::Pe::Image> g_image;
voidcord::Cache g_cache;

VOID CALLBACK ApcInit(ULONG_PTR /*param*/) {
    voidcord::Log::Init(g_self);
    voidcord::Log::Write("ApcInit: running before host entry point");

    g_image = voidcord::Pe::Image::FromCurrentExe();
    if (!g_image) {
        voidcord::Log::Write("ApcInit: failed to parse host PE image");
        return;
    }

    voidcord::Log::Writef("ApcInit: host base=0x%llX, sections=%zu, pdata_funcs=%zu, build=%s",
        static_cast<unsigned long long>(g_image->Base()),
        g_image->Sections().size(),
        g_image->Functions().size(),
        g_image->BuildFingerprint().c_str());

    g_cache.Load(g_self, *g_image);

    voidcord::Http::Install(*g_image, g_cache);
    voidcord::Gateway::Install(*g_image);
    voidcord::Plugins::LoadAll(g_self, *g_image, g_cache);

    g_cache.Save();
    voidcord::Plugins::StartWatcher();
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
