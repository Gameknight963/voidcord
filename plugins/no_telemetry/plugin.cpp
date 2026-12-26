#include "../../include/voidcord.hpp"

#include <string_view>

namespace vc = voidcord;

namespace {

VoidcordHttpVerdict OnHttpRequest(vc::HttpRequestView req) {
    if (req.Url.find("/science") != std::string_view::npos &&
        vc::GetSettingBool("block_science")) {
        return VOIDCORD_HTTP_DROP;
    }
    if (req.Url.find("/metrics/v2") != std::string_view::npos &&
        vc::GetSettingBool("block_metrics")) {
        return VOIDCORD_HTTP_DROP;
    }
    return VOIDCORD_HTTP_KEEP;
}

} // namespace

VOIDCORD_PLUGIN_METADATA = {
    .Id = "no_telemetry",
    .Name = "No Telemetry",
    .Version = "0.1.0",
    .Description = "Blocks Discord /science and /metrics/v2 requests",
    .Flags = VOIDCORD_PLUGIN_CAN_UNLOAD,
};

bool VoidcordPluginInit() {
    vc::DefineBool("block_science", "Block /science", true, "Drops Discord analytics telemetry requests");
    vc::DefineBool("block_metrics", "Block /metrics/v2", true, "Drops Discord client metrics requests");

    if (!vc::RegisterHttpInterceptor(&OnHttpRequest)) {
        vc::Log("no-telemetry: failed to register HTTP interceptor");
        return false;
    }

    vc::Log("no-telemetry: blocking /science and /metrics/v2");
    return true;
}
