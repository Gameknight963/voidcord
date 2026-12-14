#include "../../include/voidcord.hpp"

#include <string_view>

namespace {

const VoidcordHostApi* g_rawApi = nullptr;

VoidcordHttpVerdict OnHttpRequest(const voidcord::Sdk::HttpRequestView& req) {
    if (g_rawApi == nullptr) {
        return VOIDCORD_HTTP_KEEP;
    }
    const voidcord::Sdk::HostApi api(g_rawApi);
    if (req.Url.find("/science") != std::string_view::npos &&
        api.GetSettingBool("no_telemetry", "block_science", true)) {
        return VOIDCORD_HTTP_DROP;
    }
    if (req.Url.find("/metrics/v2") != std::string_view::npos &&
        api.GetSettingBool("no_telemetry", "block_metrics", true)) {
        return VOIDCORD_HTTP_DROP;
    }
    return VOIDCORD_HTTP_KEEP;
}

} // namespace

extern "C" VOIDCORD_PLUGIN_EXPORT void voidcord_plugin_info(VoidcordPluginInfo* outInfo) {
    outInfo->Name = "No Telemetry";
    outInfo->Version = "0.1.0";
    outInfo->Description = "Blocks Discord /science and /metrics/v2 requests";
    outInfo->Flags = VOIDCORD_PLUGIN_CAN_UNLOAD;
}

extern "C" VOIDCORD_PLUGIN_EXPORT bool voidcord_plugin_init(const VoidcordHostApi* rawApi) {
    const voidcord::Sdk::HostApi api(rawApi);
    if (!api.IsCompatible(5)) {
        return false;
    }
    g_rawApi = rawApi;

    api.DefineBool("no_telemetry", "block_science", "Block /science", "Drops Discord analytics telemetry requests", true);
    api.DefineBool("no_telemetry", "block_metrics", "Block /metrics/v2", "Drops Discord client metrics requests", true);

    if (!api.RegisterHttpInterceptor(&OnHttpRequest)) {
        api.Log("no-telemetry: failed to register HTTP interceptor");
        return false;
    }

    api.Log("no-telemetry: blocking /science and /metrics/v2");
    return true;
}
