#include "../../include/voidcord.hpp"

#include <string_view>

namespace {

VoidcordHttpVerdict OnHttpRequest(const voidcord::Sdk::HttpRequestView& req) {
    if (req.Url.find("/science") != std::string_view::npos ||
        req.Url.find("/metrics/v2") != std::string_view::npos) {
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
    if (!api.IsCompatible(2)) {
        return false;
    }

    if (!api.RegisterHttpInterceptor(&OnHttpRequest)) {
        api.Log("no-telemetry: failed to register HTTP interceptor");
        return false;
    }

    api.Log("no-telemetry: blocking /science and /metrics/v2");
    return true;
}
