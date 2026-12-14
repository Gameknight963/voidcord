#include "../../include/voidcord.hpp"

#include <string_view>

namespace {

VoidcordHttpVerdict OnHttpRequest(const voidcord::Sdk::HttpRequestView& req) {
    if (req.Url.ends_with("/typing")) {
        return VOIDCORD_HTTP_DROP;
    }
    return VOIDCORD_HTTP_KEEP;
}

} // namespace

extern "C" VOIDCORD_PLUGIN_EXPORT bool voidcord_plugin_init(const VoidcordHostApi* rawApi) {
    const voidcord::Sdk::HostApi api(rawApi);
    if (!api.IsCompatible(2)) {
        return false;
    }

    if (!api.RegisterHttpInterceptor(&OnHttpRequest)) {
        api.Log("silent-typing: failed to register HTTP interceptor");
        return false;
    }

    api.Log("silent-typing: blocking /typing requests");
    return true;
}
