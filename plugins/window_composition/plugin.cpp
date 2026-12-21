#include "../../include/voidcord.hpp"

#include <Windows.h>
#include <dwmapi.h>
#include <commctrl.h>

#include <unordered_map>

#include <charconv>
#include <cstring>
#include <format>
#include <utility>

namespace {
using voidcord::Sdk::HostApi;
constexpr char plugin[] = "window_composition";

enum class Method { Gpui, Accent, Backdrop, Blur };
constexpr const char* methods[] = {
    "GPUI", "SetWindowCompositionAttribute", "DwmSetWindowAttribute", "DwmEnableBlurBehindWindow"
};
// Indices match the GPUI appearance, ACCENT_STATE and DWM_SYSTEMBACKDROP_TYPE enums.
constexpr const char* appearances[] = { "Opaque", "Transparent", "Acrylic", "Mica", "Mica Alt" };
constexpr const char* states[] = {
    "ACCENT_DISABLED", "ACCENT_ENABLE_GRADIENT", "ACCENT_ENABLE_TRANSPARENTGRADIENT",
    "ACCENT_ENABLE_BLURBEHIND", "ACCENT_ENABLE_ACRYLICBLURBEHIND", "ACCENT_ENABLE_HOSTBACKDROP"
};
constexpr const char* backdrops[] = {
    "DWMSBT_AUTO", "DWMSBT_NONE", "DWMSBT_MAINWINDOW", "DWMSBT_TRANSIENTWINDOW", "DWMSBT_TABBEDWINDOW"
};

struct AccentPolicy {
    uint32_t state;
    uint32_t flags;
    uint32_t gradientColor;
    int32_t animationId;
    bool operator==(const AccentPolicy&) const = default;
};
struct AttributeData {
    int attribute;
    void* data;
    size_t size;
};
using SetAttribute = BOOL (WINAPI*)(HWND, const AttributeData*);
using SetAppearance = void (*)(void*, uint8_t);
using SetAccent = void (*)(HWND, int);

const VoidcordHostApi* host;
struct Effect {
    Method method{};
    uint8_t appearance{};
    AccentPolicy policy{};
    uint32_t backdrop{};
    bool operator==(const Effect&) const = default;
};
struct WindowState {
    HWND hwnd;
    Effect effect;
    bool fallback = false;
    bool frameExtended = false;
};

SetAttribute setAttribute;
SetAppearance originalAppearance;
SetAccent originalAccent;
UINT updateMessage;
thread_local HWND* capture = nullptr;
thread_local std::unordered_map<uintptr_t, WindowState> windows;

bool DefineSettings() {
    const HostApi api(host);
    constexpr voidcord::Sdk::VisibleWhen accent{"method", "SetWindowCompositionAttribute"};
    return api.DefineChoice(plugin, "method", "Method",
                            "Changes apply live. Opaque backgrounds can hide the effect.", "GPUI", methods) &&
           api.DefineChoice(plugin, "appearance", "Appearance", "", "Acrylic", appearances, {"method", "GPUI"}) &&
           api.DefineEnum(plugin, "state", "Accent state", "", "ACCENT_DISABLED", states, accent) &&
           api.DefineUInt32(plugin, "flags", "Accent flags", "", "0x00000002", accent) &&
           api.DefineRgba(plugin, "gradientColor", "Gradient color", "", "#00000000", accent) &&
           api.DefineInt(plugin, "animationId", "Animation ID", "", 0, INT32_MIN, INT32_MAX, accent) &&
           api.DefineEnum(plugin, "backdrop", "System backdrop", "", "DWMSBT_MAINWINDOW", backdrops,
                          {"method", "DwmSetWindowAttribute"}) &&
           api.DefineBool(plugin, "extendFrame", "Extend frame into client area", "", false);
}

template<typename T>
bool ParseNumber(std::string_view text, T& value, int base = 10) {
    if (base == 10 && (text.starts_with("0x") || text.starts_with("0X"))) {
        text.remove_prefix(2);
        base = 16;
    }
    if (text.empty()) return false;
    const auto end = text.data() + text.size();
    const auto result = std::from_chars(text.data(), end, value, base);
    return result.ec == std::errc{} && result.ptr == end;
}

bool ParseColor(std::string_view text, uint32_t& color) {
    if (text.starts_with('#')) {
        if (text.size() != 9 || !ParseNumber(text.substr(1), color, 16)) return false;
        color = _byteswap_ulong(color); // #RRGGBBAA -> native AABBGGRR
        return true;
    }
    return (text.starts_with("0x") || text.starts_with("0X")) && ParseNumber(text, color);
}

bool ParseEnum(std::string_view text, std::span<const char* const> names, uint32_t& value) {
    for (uint32_t i = 0; i < names.size(); ++i) {
        if (text == names[i]) {
            value = i;
            return true;
        }
    }
    return ParseNumber(text, value);
}

bool ReadSettings(const HostApi& api, Effect& effect) {
    auto& [method, appearance, policy, backdrop] = effect;
    auto get = [&](const char* key) { return api.GetSettingString(plugin, key); };
    uint32_t index;
    if (!ParseEnum(get("method"), methods, index) || index >= std::size(methods)) return false;
    method = static_cast<Method>(index);
    switch (method) {
    case Method::Gpui:
        if (!ParseEnum(get("appearance"), appearances, index) || index >= std::size(appearances)) return false;
        appearance = static_cast<uint8_t>(index);
        return true;
    case Method::Accent:
        if (!setAttribute) {
            api.Log("window-composition: SetWindowCompositionAttribute unavailable");
            return false;
        }
        return ParseEnum(get("state"), states, policy.state) &&
               ParseNumber(get("flags"), policy.flags) &&
               ParseColor(get("gradientColor"), policy.gradientColor) &&
               ParseNumber(get("animationId"), policy.animationId);
    case Method::Backdrop:
        return ParseEnum(get("backdrop"), backdrops, backdrop);
    case Method::Blur:
        return true;
    }
    return false;
}

bool ApplyNative(HWND hwnd, Effect effect) {
    auto& [method, appearance, policy, backdrop] = effect;
    HRESULT result;
    switch (method) {
    case Method::Accent: {
        constexpr int WcaAccentPolicy = 19;
        AttributeData data{WcaAccentPolicy, &policy, sizeof(policy)};
        if (setAttribute(hwnd, &data)) return true;
        HostApi(host).Log(std::format("window-composition: Windows rejected accent state {} (flags {:#x})",
                                      policy.state, policy.flags));
        return false;
    }
    case Method::Backdrop:
        result = DwmSetWindowAttribute(hwnd, DWMWA_SYSTEMBACKDROP_TYPE, &backdrop, sizeof(backdrop));
        break;
    case Method::Blur: {
        DWM_BLURBEHIND blur{};
        blur.dwFlags = DWM_BB_ENABLE;
        blur.fEnable = TRUE;
        result = DwmEnableBlurBehindWindow(hwnd, &blur);
        break;
    }
    default:
        return false;
    }
    if (SUCCEEDED(result)) return true;
    HostApi(host).Log(std::format("window-composition: {} returned HRESULT 0x{:08X}",
                                  methods[static_cast<size_t>(method)], static_cast<uint32_t>(result)));
    return false;
}

void AccentHook(HWND hwnd, int state) {
    if (capture && state == 2) {
        *std::exchange(capture, nullptr) = hwnd;
        return;
    }
    originalAccent(hwnd, state);
}

void ClearPrevious(const WindowState& previous) {
    const auto hwnd = previous.hwnd;
    const auto& old = previous.effect;
    if (previous.fallback) {
        originalAccent(hwnd, 0);
    } else if (old.method == Method::Blur) {
        DWM_BLURBEHIND blur{};
        blur.dwFlags = DWM_BB_ENABLE;
        DwmEnableBlurBehindWindow(hwnd, &blur);
    } else if (old.method == Method::Backdrop || (old.method == Method::Gpui && old.appearance >= 3)) {
        const auto none = DWMSBT_NONE;
        DwmSetWindowAttribute(hwnd, DWMWA_SYSTEMBACKDROP_TYPE, &none, sizeof(none));
    } else {
        originalAccent(hwnd, 0);
    }
}

// Keep only the identity for comparisons, never a borrowed Rust receiver.
uintptr_t Identity(void* window) {
    uintptr_t id;
    std::memcpy(&id, window, sizeof(id));
    return id;
}

bool Apply(void* window, HWND hwnd, const Effect& effect) {
    if (effect.method == Method::Gpui) {
        originalAppearance(window, effect.appearance);
    } else if (!ApplyNative(hwnd, effect)) {
        host->LogWrite("window-composition: falling back to GPUI transparency");
        originalAccent(hwnd, 2);
        return false;
    }
    return true;
}

// Let GPUI set its own renderer to transparent and obtain the HWND from
// the resulting helper call, without reading any fields by offset.
HWND Prepare(void* window) {
    HWND hwnd = nullptr;
    auto previous = std::exchange(capture, &hwnd);
    originalAppearance(window, 1);
    capture = previous;
    return hwnd;
}

// Always reacquire the receiver on its UI thread. On this GPUI build
// GWLP_USERDATA and the platform window wrap the same inner object. A
// missing/replaced wrapper must never be passed to the appearance setter.
void UpdateWindow(HWND hwnd, uintptr_t id) {
    auto entry = windows.find(id);
    if (entry == windows.end() || entry->second.hwnd != hwnd) return;
    const auto previous = entry->second;
    Effect next{};
    if (!ReadSettings(HostApi(host), next)) {
        host->LogWrite("window-composition: invalid settings, leaving current effect active");
        return;
    }
    if (next == previous.effect) return;

    auto receiver = reinterpret_cast<void*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    const bool gpui = next.method == Method::Gpui || previous.effect.method == Method::Gpui;
    uintptr_t inner = 0;
    if (gpui && (!receiver || !ReadProcessMemory(GetCurrentProcess(), receiver, &inner, sizeof(inner), nullptr)
                 || inner != id)) {
        host->LogWrite("window-composition: GPUI window identity changed, restart required");
        return;
    }

    entry->second.effect = next;
    if (previous.fallback || previous.effect.method != next.method || previous.effect.method == Method::Gpui)
        ClearPrevious(previous);
    if (previous.effect.method == Method::Gpui && next.method != Method::Gpui)
        Prepare(receiver);
    const bool applied = Apply(receiver, hwnd, next);
    if (auto current = windows.find(id); current != windows.end()) current->second.fallback = !applied;
    InvalidateRect(hwnd, nullptr, FALSE);
    if (applied) {
        HostApi(host).Log(std::format("window-composition: applied {}",
            next.method == Method::Gpui ? appearances[next.appearance] : methods[static_cast<size_t>(next.method)]));
    }
}

bool ExtendFrame(HWND hwnd, bool enabled) {
    const MARGINS margins = enabled ? MARGINS{-1} : MARGINS{};
    const HRESULT result = DwmExtendFrameIntoClientArea(hwnd, &margins);
    if (FAILED(result)) {
        HostApi(host).Log(std::format("window-composition: DwmExtendFrameIntoClientArea returned HRESULT 0x{:08X}",
                                      static_cast<uint32_t>(result)));
        return false;
    }
    InvalidateRect(hwnd, nullptr, FALSE);
    return true;
}

void UpdateFrame(HWND hwnd, uintptr_t id, bool compositionChanged = false) {
    const auto entry = windows.find(id);
    if (entry == windows.end() || entry->second.hwnd != hwnd) return;
    const bool enabled = HostApi(host).GetSettingBool(plugin, "extendFrame", false);
    if (enabled == entry->second.frameExtended && !(compositionChanged && enabled)) return;
    if (ExtendFrame(hwnd, enabled)) {
        if (auto current = windows.find(id); current != windows.end()) current->second.frameExtended = enabled;
    }
}

LRESULT CALLBACK WindowProc(HWND hwnd, UINT msg, WPARAM w, LPARAM l, UINT_PTR id, DWORD_PTR) {
    if (msg == updateMessage) {
        UpdateWindow(hwnd, id);
        UpdateFrame(hwnd, id);
        return 0;
    }
    if (msg == WM_NCDESTROY) {
        windows.erase(id);
        RemoveWindowSubclass(hwnd, WindowProc, id);
    }
    const auto result = DefSubclassProc(hwnd, msg, w, l);
    if (msg == WM_DWMCOMPOSITIONCHANGED) UpdateFrame(hwnd, id, true);
    return result;
}

void AppearanceHook(void* window, uint8_t requested) {
    const auto id = Identity(window);
    const auto prior = windows.find(id);
    if (prior != windows.end()) {
        const auto old = prior->second;
        windows.erase(prior);
        RemoveWindowSubclass(old.hwnd, WindowProc, id);
        ClearPrevious(old);
        if (old.frameExtended) ExtendFrame(old.hwnd, false);
    }
    // Leave explicitly styled windows (including transparent popups) alone.
    if (requested != 0 || !originalAccent) return originalAppearance(window, requested);
    Effect effect{};
    if (!ReadSettings(HostApi(host), effect)) return originalAppearance(window, requested);
    HWND hwnd = Prepare(window);
    if (!hwnd) return originalAppearance(window, requested);
    const bool applied = Apply(window, hwnd, effect);
    const bool extended = HostApi(host).GetSettingBool(plugin, "extendFrame", false) && ExtendFrame(hwnd, true);
    if (SetWindowSubclass(hwnd, WindowProc, id, 0)) {
        windows.emplace(id, WindowState{hwnd, effect, !applied, extended});
    } else {
        host->LogWrite("window-composition: could not track window lifetime, updates disabled for this window");
    }
}

void OnSettingChanged(const char*, void*) {
    // Do not call GPUI or block waiting for a window from the file watcher.
    EnumWindows([](HWND hwnd, LPARAM) -> BOOL {
        DWORD pid;
        GetWindowThreadProcessId(hwnd, &pid);
        if (pid == GetCurrentProcessId()) {
            wchar_t name[32]{};
            if (GetClassNameW(hwnd, name, 32) && std::wcscmp(name, L"Zed::Window") == 0)
                PostMessageW(hwnd, updateMessage, 0, 0);
        }
        return TRUE;
    }, 0);
}

// GPUI dispatches on DL. Its opaque, acrylic and transparent arms tail-call
// the same helper with an HWND and a Windows accent state.
std::optional<uint32_t> AccentHelper(const HostApi& api, uint32_t setter) {
    const auto fn = api.FindFunctionExact(setter);
    if (!fn) return std::nullopt;
    uint32_t helper = 0;
    bool acrylic = false, transparent = false;
    int state = -1;
    for (const auto& op : api.DecodeRange(setter, fn->EndRva)) {
        const auto bytes = api.Ptr(op.Rva);
        if (op.Length == 2 && bytes[0] == 0x31 && bytes[1] == 0xd2) state = 0; // xor edx, edx
        if (op.Length == 5 && bytes[0] == 0xba) std::memcpy(&state, bytes + 1, sizeof(state)); // mov edx, imm32
        if (op.Kind != VOIDCORD_OP_JMP || !op.HasTarget ||
            (op.TargetRva >= setter && op.TargetRva < fn->EndRva)) continue;
        if (state == 0) helper = op.TargetRva;
        if (helper != op.TargetRva) return std::nullopt;
        acrylic |= state == 4;
        transparent |= state == 2;
        state = -1;
        if (acrylic && transparent && api.FindFunctionExact(helper)) return helper;
    }
    return std::nullopt;
}

std::optional<uint32_t> LocateSetter(const HostApi& api) {
    std::optional<uint32_t> result;
    constexpr char dispatch[] = "\x48\x63\x04\x81\x48\x01\xc8\xff\xe0\x48\x89\xf1\x31\xd2";
    for (const auto& sec : api.Sections()) {
        if (!sec.Executable) continue;
        for (size_t i = 0; i + 10 + sizeof(dispatch) - 1 <= sec.Size; ++i) {
            const auto p = sec.Data + i;
            if (*p != 0x0f || std::memcmp(p, "\x0f\xb6\xc2\x48\x8d\x0d", 6) ||
                std::memcmp(p + 10, dispatch, sizeof(dispatch) - 1)) continue;
            const auto fn = api.FindFunction(sec.Rva + static_cast<uint32_t>(i));
            if (!fn || !AccentHelper(api, fn->BeginRva)) continue;
            if (result && *result != fn->BeginRva) return std::nullopt;
            result = fn->BeginRva;
        }
    }
    return result;
}

} // namespace

extern "C" VOIDCORD_PLUGIN_EXPORT void voidcord_plugin_info(VoidcordPluginInfo* info) {
    info->Name = "Window Composition";
    info->Version = "0.2.0";
    info->Description = "Select a GPUI appearance or a native Windows backdrop.";
    info->Flags = VOIDCORD_PLUGIN_NONE;
}

extern "C" VOIDCORD_PLUGIN_EXPORT bool voidcord_plugin_init(const VoidcordHostApi* raw) {
    const HostApi api(raw);
    if (!api.IsCompatible(7)) return false;
    host = raw;
    setAttribute = reinterpret_cast<SetAttribute>(
        GetProcAddress(GetModuleHandleW(L"user32.dll"), "SetWindowCompositionAttribute"));
    Effect initial{};
    if (!DefineSettings()) return false;
    // The earlier standalone method used a transparent GPUI surface.
    if (api.GetSettingString(plugin, "method") == "DwmExtendFrameIntoClientArea") {
        if (!api.SetSetting(plugin, "extendFrame", "1") ||
            !api.SetSetting(plugin, "appearance", "Transparent") ||
            !api.SetSetting(plugin, "method", "GPUI")) return false;
    }
    if (!ReadSettings(api, initial)) {
        api.Log("window-composition: could not load the selected settings");
        return false;
    }
    const auto setter = api.ResolveRva("window_composition.appearance", 1, [&] { return LocateSetter(api); });
    const auto helper = setter ? AccentHelper(api, *setter) : std::nullopt;
    if (!setter || !helper) {
        api.Log("window-composition: unrecognized GPUI appearance setter");
        return false;
    }
    updateMessage = RegisterWindowMessageW(L"Voidcord.WindowComposition.SettingsChanged");
    if (!updateMessage || !api.OnSettingChanged(plugin, OnSettingChanged)) return false;
    if (!api.HookFunction(*setter, &AppearanceHook, &originalAppearance)) return false;
    // The host cannot detach already installed hooks on init failure.
    if (!api.HookFunction(*helper, &AccentHook, &originalAccent)) {
        api.Log("window-composition: accent hook failed, leaving GPUI unchanged");
    }
    api.Log(std::string("window-composition: selected ") + methods[static_cast<size_t>(initial.method)]);
    return true;
}
