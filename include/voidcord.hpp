#ifndef VOIDCORD_HPP
#define VOIDCORD_HPP

#include "voidcord.h"

#include <cstdint>
#include <filesystem>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

// Define VOIDCORD_PLUGIN_METADATA and bool VoidcordPluginInit() in one .cpp.
// The C entry point below binds the SDK before calling VoidcordPluginInit.
// Use voidcord:: functions from init onward, never in static initializers.
bool VoidcordPluginInit();

namespace voidcord {

// The plugin's translation units share one binding for the lifetime of its DLL.
namespace detail {
inline const VoidcordHostApi* host;
inline VoidcordPluginHandle hPlugin;
} // namespace detail

struct HttpRequestView {
    std::string_view Method;
    std::string_view Url;
};

using HttpInterceptorFn = VoidcordHttpVerdict (*)(HttpRequestView request);

struct GatewayEventView {
    std::string_view Name;
    std::string_view Json;
};

using GatewayInterceptorFn = VoidcordGatewayVerdict (*)(GatewayEventView event);

// Match a choice from the same plugin. Empty means always visible.
struct VisibleWhen {
    const char* Key = nullptr;
    const char* Value = nullptr;
};

inline void Log(const char* message) {
    detail::host->LogWrite(message);
}

inline void Log(std::string message) {
    detail::host->LogWrite(message.c_str());
}

[[nodiscard]] inline std::uintptr_t HostBase() {
    return detail::host->GetHostBase();
}

[[nodiscard]] inline std::uint8_t* Ptr(std::uint32_t rva) {
    return reinterpret_cast<std::uint8_t*>(detail::host->GetHostBase() + rva);
}

[[nodiscard]] inline std::string_view BuildFingerprint() {
    return detail::host->GetBuildFingerprint();
}

[[nodiscard]] inline bool IsExecutableRva(std::uint32_t rva) {
    return detail::host->IsExecutableRva(rva);
}

[[nodiscard]] inline std::vector<VoidcordSection> Sections() {
    const std::size_t count = detail::host->GetSectionCount();
    std::vector<VoidcordSection> result;
    result.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
        VoidcordSection sec{};
        if (detail::host->GetSection(i, &sec)) {
            result.push_back(sec);
        }
    }
    return result;
}

[[nodiscard]] inline std::size_t SectionCount() {
    return detail::host->GetSectionCount();
}

[[nodiscard]] inline std::optional<VoidcordSection> GetSection(std::size_t index) {
    VoidcordSection section{};
    if (detail::host->GetSection(index, &section)) return section;
    return std::nullopt;
}

[[nodiscard]] inline std::size_t FunctionCount() {
    return detail::host->GetFunctionCount();
}

[[nodiscard]] inline std::optional<VoidcordFunctionRange> GetFunction(std::size_t index) {
    VoidcordFunctionRange range{};
    if (detail::host->GetFunction(index, &range)) {
        return range;
    }
    return std::nullopt;
}

[[nodiscard]] inline std::optional<VoidcordFunctionRange> FindFunction(std::uint32_t rva) {
    VoidcordFunctionRange range{};
    if (detail::host->FindFunction(rva, &range)) {
        return range;
    }
    return std::nullopt;
}

[[nodiscard]] inline std::optional<VoidcordFunctionRange> FindFunctionExact(std::uint32_t beginRva) {
    VoidcordFunctionRange range{};
    if (detail::host->FindFunctionExact(beginRva, &range)) {
        return range;
    }
    return std::nullopt;
}

[[nodiscard]] inline std::vector<std::uint32_t> FindData(std::string_view needle) {
    const std::size_t total = detail::host->FindData(needle.data(), needle.size(), nullptr, 0);
    std::vector<std::uint32_t> hits(total);
    if (total > 0) {
        detail::host->FindData(needle.data(), needle.size(), hits.data(), hits.size());
    }
    return hits;
}

[[nodiscard]] inline std::optional<VoidcordDecodedInsn> DecodeOne(
    std::uint32_t rva,
    std::uint32_t maxBytes) {
    VoidcordDecodedInsn insn{};
    if (detail::host->DecodeOne(rva, maxBytes, &insn)) {
        return insn;
    }
    return std::nullopt;
}

[[nodiscard]] inline std::vector<VoidcordDecodedInsn> DecodeRange(
    std::uint32_t beginRva,
    std::uint32_t endRva) {
    std::vector<VoidcordDecodedInsn> result;
    detail::host->DecodeRange(beginRva, endRva, [](const VoidcordDecodedInsn* insn, void* data) {
        std::vector<VoidcordDecodedInsn>* out = static_cast<std::vector<VoidcordDecodedInsn>*>(data);
        try {
            out->push_back(*insn);
            return true;
        } catch (...) {
            out->clear();
            return false;
        }
    }, &result);
    return result;
}

template <typename LocateFn>
[[nodiscard]] inline std::optional<std::uint32_t> ResolveRva(
    const char* key,
    std::uint32_t version,
    LocateFn locate) {
    struct Trampoline {
        static bool Call(void* userData, uint32_t* outRva) {
            LocateFn* fn = static_cast<LocateFn*>(userData);
            std::optional<std::uint32_t> found;
            try {
                found = (*fn)();
            } catch (...) {
                return false;
            }
            if (!found.has_value()) {
                return false;
            }
            *outRva = *found;
            return true;
        }
    };

    std::uint32_t rva = 0;
    if (detail::host->ResolveRva(key, version, &Trampoline::Call, &locate, &rva)) {
        return rva;
    }
    return std::nullopt;
}

[[nodiscard]] inline bool WriteCode(std::uint32_t rva, std::span<const std::uint8_t> bytes) {
    return detail::host->WriteCode(detail::hPlugin, rva, bytes.data(), bytes.size());
}

template <typename FnPtr>
[[nodiscard]] inline bool HookFunction(std::uint32_t rva, FnPtr detour, FnPtr* outOriginal) {
    void* orig = nullptr;
    if (!detail::host->HookFunction(detail::hPlugin, rva, reinterpret_cast<void*>(detour), &orig)) {
        return false;
    }
    *outOriginal = reinterpret_cast<FnPtr>(orig);
    return true;
}

inline bool RegisterHttpInterceptor(HttpInterceptorFn callback) {
    return detail::host->RegisterHttpInterceptor(detail::hPlugin,
        [](const VoidcordHostApi*, VoidcordPluginHandle, const VoidcordHttpRequest* request, void* data) {
            HttpInterceptorFn fn = reinterpret_cast<HttpInterceptorFn>(data);
            try {
                return fn({{request->Method, request->MethodLen}, {request->Url, request->UrlLen}});
            } catch (...) {
                Log("HTTP interceptor threw an exception");
                return VOIDCORD_HTTP_KEEP;
            }
        }, reinterpret_cast<void*>(callback));
}

inline bool RegisterGatewayInterceptor(const char* eventName, GatewayInterceptorFn callback) {
    return detail::host->RegisterGatewayInterceptor(detail::hPlugin, eventName,
        [](const VoidcordHostApi*, VoidcordPluginHandle, const VoidcordGatewayEvent* event, void* data) {
            GatewayInterceptorFn fn = reinterpret_cast<GatewayInterceptorFn>(data);
            try {
                return fn({{event->Name, event->NameLen}, {event->Json, event->JsonLen}});
            } catch (...) {
                Log("Gateway interceptor threw an exception");
                return VOIDCORD_GATEWAY_KEEP;
            }
        }, reinterpret_cast<void*>(callback));
}

[[nodiscard]] inline std::filesystem::path GetPluginDataDir() {
    std::size_t length = detail::host->GetPluginDataDir(detail::hPlugin, nullptr, 0);
    if (!length) return {};
    std::wstring path(length, L'\0');
    detail::host->GetPluginDataDir(detail::hPlugin, path.data(), length + 1);
    return std::filesystem::path(path);
}

inline bool DefineSetting(VoidcordSettingDef def) {
    def.StructSize = sizeof(def);
    return detail::host->DefineSetting(detail::hPlugin, &def);
}

namespace detail {
inline bool Define(VoidcordSettingType type, const char* key, const char* label,
                   const char* value, const char* description, VisibleWhen when,
                   std::span<const char* const> choices = {}, std::int64_t min = 0, std::int64_t max = 0) {
    VoidcordSettingDef def{};
    def.Type = type;
    def.Key = key;
    def.Label = label;
    def.Description = description;
    def.DefaultValue = value;
    def.IntMin = min;
    def.IntMax = max;
    def.Choices = choices.data();
    def.ChoiceCount = choices.size();
    def.VisibleWhenKey = when.Key;
    def.VisibleWhenValue = when.Value;
    return DefineSetting(def);
}
} // namespace detail

inline bool DefineBool(const char* key, const char* label, bool value,
                       const char* description = nullptr, VisibleWhen when = {}) {
    return detail::Define(VOIDCORD_SETTING_BOOL, key, label, value ? "1" : "0", description, when);
}

inline bool DefineInt(const char* key, const char* label, std::int64_t value,
                      std::int64_t min = 0, std::int64_t max = 0,
                      const char* description = nullptr, VisibleWhen when = {}) {
    return detail::Define(VOIDCORD_SETTING_INT, key, label, std::to_string(value).c_str(),
                          description, when, {}, min, max);
}

inline bool DefineString(const char* key, const char* label, const char* value,
                         const char* description = nullptr, VisibleWhen when = {}) {
    return detail::Define(VOIDCORD_SETTING_STRING, key, label, value, description, when);
}

inline bool DefineChoice(const char* key, const char* label, const char* value,
                         std::span<const char* const> choices, const char* description = nullptr,
                         VisibleWhen when = {}) {
    return detail::Define(VOIDCORD_SETTING_CHOICE, key, label, value, description, when, choices);
}

inline bool DefineEnum(const char* key, const char* label, const char* value,
                       std::span<const char* const> choices, const char* description = nullptr,
                       VisibleWhen when = {}) {
    return detail::Define(VOIDCORD_SETTING_ENUM, key, label, value, description, when, choices);
}

inline bool DefineUInt32(const char* key, const char* label, const char* value,
                         const char* description = nullptr, VisibleWhen when = {}) {
    return detail::Define(VOIDCORD_SETTING_UINT32, key, label, value, description, when);
}

inline bool DefineRgba(const char* key, const char* label, const char* value,
                       const char* description = nullptr, VisibleWhen when = {}) {
    return detail::Define(VOIDCORD_SETTING_RGBA, key, label, value, description, when);
}

[[nodiscard]] inline bool GetSettingBool(const char* key) {
    return detail::host->GetSettingBool(detail::hPlugin, key);
}

[[nodiscard]] inline std::int64_t GetSettingInt(const char* key) {
    return detail::host->GetSettingInt(detail::hPlugin, key);
}

[[nodiscard]] inline std::string GetSettingString(const char* key) {
    std::string value;
    for (;;) {
        std::size_t length = detail::host->GetSettingString(detail::hPlugin, key, value.data(), value.size() + 1);
        if (length <= value.size()) {
            value.resize(length);
            return value;
        }
        value.resize(length);
    }
}

inline bool SetSetting(const char* key, const char* value) {
    return detail::host->SetSetting(detail::hPlugin, key, value);
}

using SettingChangedFn = void (*)(const char* key);

inline bool OnSettingChanged(SettingChangedFn callback) {
    return detail::host->OnSettingChanged(detail::hPlugin,
        [](const VoidcordHostApi*, VoidcordPluginHandle, const char* key, void* data) {
            SettingChangedFn fn = reinterpret_cast<SettingChangedFn>(data);
            try {
                fn(key);
            } catch (...) {
                Log("Settings callback threw an exception");
            }
        }, reinterpret_cast<void*>(callback));
}

} // namespace voidcord

extern "C" VOIDCORD_PLUGIN_EXPORT inline bool voidcord_plugin_init(
    const VoidcordHostApi* host, VoidcordPluginHandle hPlugin)
{
    voidcord::detail::host = host;
    voidcord::detail::hPlugin = hPlugin;
    try {
        return VoidcordPluginInit();
    } catch (...) {
        host->LogWrite("Plugin initialization threw an exception");
        return false;
    }
}

#endif /* VOIDCORD_HPP */
