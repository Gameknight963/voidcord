#include "../../include/voidcord.hpp"

#include <string_view>

namespace vc = voidcord;

namespace {

VoidcordHttpVerdict OnHttpRequest(vc::HttpRequestView req) {
    if (req.Url.ends_with("/typing")) {
        return VOIDCORD_HTTP_DROP;
    }
    return VOIDCORD_HTTP_KEEP;
}

} // namespace

VOIDCORD_PLUGIN_METADATA = {
    .Id = "silent_typing",
    .Name = "Silent Typing",
    .Version = "0.1.0",
    .Description = "Blocks outgoing typing indicator requests",
    .Flags = VOIDCORD_PLUGIN_CAN_UNLOAD,
};

bool VoidcordPluginInit() {
    if (!vc::RegisterHttpInterceptor(&OnHttpRequest)) {
        vc::Log("silent-typing: failed to register HTTP interceptor");
        return false;
    }

    vc::Log("silent-typing: blocking /typing requests");
    return true;
}
