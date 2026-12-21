#pragma once

#include "voidcord.h"

#include <cstdint>
#include <filesystem>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace voidcord::Sdk {

struct HttpRequestView {
    std::string_view Method;
    std::string_view Url;
};

using HttpInterceptorFn = VoidcordHttpVerdict (*)(const HttpRequestView& request);

struct GatewayEventView {
    std::string_view Name;
    std::string_view Json;
};

using GatewayInterceptorFn = VoidcordGatewayVerdict (*)(const GatewayEventView& event);

// Match a choice from the same plugin. Empty means always visible.
struct VisibleWhen {
    const char* Key = nullptr;
    const char* Value = nullptr;
};

class HostApi {
public:
    explicit HostApi(const VoidcordHostApi* raw) noexcept : raw_(raw) {}

    [[nodiscard]] bool IsCompatible(std::uint32_t minMinor = 0) const noexcept {
        return raw_ != nullptr &&
               raw_->ApiMajor == VOIDCORD_API_MAJOR &&
               raw_->ApiMinor >= minMinor &&
               raw_->StructSize >= (minMinor >= 7 ? sizeof(VoidcordHostApi) : offsetof(VoidcordHostApi, OnSettingChanged));
    }

    void Log(const char* message) const {
        raw_->LogWrite(message);
    }

    void Log(const std::string& message) const {
        raw_->LogWrite(message.c_str());
    }

    [[nodiscard]] std::uintptr_t HostBase() const noexcept {
        return raw_->GetHostBase();
    }

    [[nodiscard]] std::uint8_t* Ptr(std::uint32_t rva) const noexcept {
        return reinterpret_cast<std::uint8_t*>(raw_->GetHostBase() + rva);
    }

    [[nodiscard]] std::string_view BuildFingerprint() const noexcept {
        return raw_->GetBuildFingerprint();
    }

    [[nodiscard]] bool IsExecutableRva(std::uint32_t rva) const noexcept {
        return raw_->IsExecutableRva(rva);
    }

    [[nodiscard]] std::vector<VoidcordSection> Sections() const {
        const std::size_t count = raw_->GetSectionCount();
        std::vector<VoidcordSection> result;
        result.reserve(count);
        for (std::size_t i = 0; i < count; ++i) {
            VoidcordSection sec{};
            if (raw_->GetSection(i, &sec)) {
                result.push_back(sec);
            }
        }
        return result;
    }

    [[nodiscard]] std::size_t FunctionCount() const noexcept {
        return raw_->GetFunctionCount();
    }

    [[nodiscard]] std::optional<VoidcordFunctionRange> GetFunction(std::size_t index) const noexcept {
        VoidcordFunctionRange range{};
        if (raw_->GetFunction(index, &range)) {
            return range;
        }
        return std::nullopt;
    }

    [[nodiscard]] std::optional<VoidcordFunctionRange> FindFunction(std::uint32_t rva) const noexcept {
        VoidcordFunctionRange range{};
        if (raw_->FindFunction(rva, &range)) {
            return range;
        }
        return std::nullopt;
    }

    [[nodiscard]] std::optional<VoidcordFunctionRange> FindFunctionExact(std::uint32_t beginRva) const noexcept {
        VoidcordFunctionRange range{};
        if (raw_->FindFunctionExact(beginRva, &range)) {
            return range;
        }
        return std::nullopt;
    }

    [[nodiscard]] std::vector<std::uint32_t> FindData(std::string_view needle) const {
        const std::size_t total = raw_->FindData(needle.data(), needle.size(), nullptr, 0);
        std::vector<std::uint32_t> hits(total);
        if (total > 0) {
            raw_->FindData(needle.data(), needle.size(), hits.data(), hits.size());
        }
        return hits;
    }

    [[nodiscard]] std::optional<VoidcordDecodedInsn> DecodeOne(
        std::uint32_t rva,
        std::uint32_t maxBytes) const noexcept {
        VoidcordDecodedInsn insn{};
        if (raw_->DecodeOne(rva, maxBytes, &insn)) {
            return insn;
        }
        return std::nullopt;
    }

    [[nodiscard]] std::vector<VoidcordDecodedInsn> DecodeRange(
        std::uint32_t beginRva,
        std::uint32_t endRva) const {
        std::vector<VoidcordDecodedInsn> result;
        struct Collector {
            static bool OnInsn(const VoidcordDecodedInsn* insn, void* userData) {
                std::vector<VoidcordDecodedInsn>* out =
                    static_cast<std::vector<VoidcordDecodedInsn>*>(userData);
                out->push_back(*insn);
                return true;
            }
        };
        raw_->DecodeRange(beginRva, endRva, &Collector::OnInsn, &result);
        return result;
    }

    template <typename LocateFn>
    [[nodiscard]] std::optional<std::uint32_t> ResolveRva(
        const char* key,
        std::uint32_t version,
        LocateFn&& locate) const {
        struct Trampoline {
            static bool Call(void* userData, uint32_t* outRva) {
                LocateFn* fn = static_cast<LocateFn*>(userData);
                const std::optional<std::uint32_t> found = (*fn)();
                if (!found.has_value()) {
                    return false;
                }
                *outRva = *found;
                return true;
            }
        };

        std::uint32_t rva = 0;
        if (raw_->ResolveRva(key, version, &Trampoline::Call, &locate, &rva)) {
            return rva;
        }
        return std::nullopt;
    }

    [[nodiscard]] bool WriteCode(std::uint32_t rva, std::span<const std::uint8_t> bytes) const noexcept {
        return raw_->WriteCode(rva, bytes.data(), bytes.size());
    }

    template <typename FnPtr>
    [[nodiscard]] bool HookFunction(std::uint32_t rva, FnPtr detour, FnPtr* outOriginal) const noexcept {
        void* orig = nullptr;
        if (!raw_->HookFunction(rva, reinterpret_cast<void*>(detour), &orig)) {
            return false;
        }
        *outOriginal = reinterpret_cast<FnPtr>(orig);
        return true;
    }

    [[nodiscard]] bool RegisterHttpInterceptor(HttpInterceptorFn callback) const noexcept {
        struct Trampoline {
            static VoidcordHttpVerdict Call(const VoidcordHttpRequest* req, void* userData) {
                HttpInterceptorFn fn = reinterpret_cast<HttpInterceptorFn>(userData);
                const HttpRequestView view{
                    .Method = std::string_view(req->Method, req->MethodLen),
                    .Url = std::string_view(req->Url, req->UrlLen),
                };
                return fn(view);
            }
        };
        return raw_->RegisterHttpInterceptor(&Trampoline::Call, reinterpret_cast<void*>(callback));
    }

    [[nodiscard]] bool RegisterGatewayInterceptor(
        const char* eventName,
        GatewayInterceptorFn callback) const noexcept {
        struct Trampoline {
            static VoidcordGatewayVerdict Call(const VoidcordGatewayEvent* ev, void* userData) {
                GatewayInterceptorFn fn = reinterpret_cast<GatewayInterceptorFn>(userData);
                const GatewayEventView view{
                    .Name = std::string_view(ev->Name, ev->NameLen),
                    .Json = std::string_view(ev->Json, ev->JsonLen),
                };
                return fn(view);
            }
        };
        return raw_->RegisterGatewayInterceptor(
            eventName, &Trampoline::Call, reinterpret_cast<void*>(callback));
    }

    [[nodiscard]] std::filesystem::path GetPluginDataDir(const char* pluginName) const {
        wchar_t buf[512]{};
        const std::size_t len = raw_->GetPluginDataDir(pluginName, buf, 512);
        if (len == 0 || len >= 512) {
            return {};
        }
        return std::filesystem::path(buf, buf + len);
    }

    bool DefineBool(
        const char* pluginName, const char* key, const char* label, const char* description,
        bool defaultVal, VisibleWhen when = {}) const noexcept {
        return Define(pluginName, VOIDCORD_SETTING_BOOL, key, label, description, defaultVal ? "1" : "0", when);
    }

    bool DefineInt(
        const char* pluginName, const char* key, const char* label, const char* description,
        std::int64_t defaultVal, std::int64_t minVal = 0, std::int64_t maxVal = 0,
        VisibleWhen when = {}) const {
        return Define(pluginName, VOIDCORD_SETTING_INT, key, label, description,
                      std::to_string(defaultVal).c_str(), when, {}, minVal, maxVal);
    }

    bool DefineString(
        const char* pluginName, const char* key, const char* label, const char* description,
        const char* defaultVal, VisibleWhen when = {}) const noexcept {
        return Define(pluginName, VOIDCORD_SETTING_STRING, key, label, description, defaultVal, when);
    }

    bool DefineChoice(
        const char* pluginName, const char* key, const char* label, const char* description,
        const char* defaultVal, std::span<const char* const> choices, VisibleWhen when = {}) const noexcept {
        return Define(pluginName, VOIDCORD_SETTING_CHOICE, key, label, description, defaultVal, when, choices);
    }

    bool DefineEnum(
        const char* pluginName, const char* key, const char* label, const char* description,
        const char* defaultVal, std::span<const char* const> choices, VisibleWhen when = {}) const noexcept {
        return Define(pluginName, VOIDCORD_SETTING_ENUM, key, label, description, defaultVal, when, choices);
    }

    bool DefineUInt32(
        const char* pluginName, const char* key, const char* label, const char* description,
        const char* defaultVal, VisibleWhen when = {}) const noexcept {
        return Define(pluginName, VOIDCORD_SETTING_UINT32, key, label, description, defaultVal, when);
    }

    bool DefineRgba(
        const char* pluginName, const char* key, const char* label, const char* description,
        const char* defaultVal, VisibleWhen when = {}) const noexcept {
        return Define(pluginName, VOIDCORD_SETTING_RGBA, key, label, description, defaultVal, when);
    }

    [[nodiscard]] bool GetSettingBool(const char* pluginName, const char* key, bool defaultVal) const noexcept {
        return raw_->GetSettingBool(pluginName, key, defaultVal);
    }

    [[nodiscard]] std::int64_t GetSettingInt(
        const char* pluginName,
        const char* key,
        std::int64_t defaultVal) const noexcept {
        return raw_->GetSettingInt(pluginName, key, defaultVal);
    }

    [[nodiscard]] std::string GetSettingString(
        const char* pluginName,
        const char* key,
        std::string_view defaultVal = {}) const {
        const std::size_t needed = raw_->GetSettingString(pluginName, key, nullptr, 0);
        if (needed == 0) {
            return std::string(defaultVal);
        }
        std::string result(needed, '\0');
        raw_->GetSettingString(pluginName, key, result.data(), needed + 1);
        return result;
    }

    bool SetSetting(const char* pluginName, const char* key, const char* value) const noexcept {
        return raw_->SetSetting(pluginName, key, value);
    }

    bool OnSettingChanged(const char* pluginName, VoidcordSettingChangedFn callback, void* userData = nullptr) const noexcept {
        return IsCompatible(7) && raw_->OnSettingChanged(pluginName, callback, userData);
    }

private:
    bool Define(
        const char* pluginName, VoidcordSettingType type, const char* key, const char* label,
        const char* description, const char* defaultVal, VisibleWhen when,
        std::span<const char* const> choices = {}, std::int64_t minVal = 0, std::int64_t maxVal = 0) const noexcept {
        VoidcordSettingDef def{};
        def.StructSize = sizeof(def);
        def.Type = type;
        def.Key = key;
        def.Label = label;
        def.Description = description;
        def.DefaultValue = defaultVal;
        def.IntMin = minVal;
        def.IntMax = maxVal;
        def.Choices = choices.data();
        def.ChoiceCount = choices.size();
        def.VisibleWhenKey = when.Key;
        def.VisibleWhenValue = when.Value;
        return raw_->DefineSetting(pluginName, &def);
    }

    const VoidcordHostApi* raw_ = nullptr;
};

} // namespace voidcord::Sdk
