#include "../../include/voidcord.hpp"

#include <Windows.h>
#include <dwmapi.h>
#include <commctrl.h>

#include <unordered_map>

#include <charconv>
#include <cstring>
#include <format>
#include <utility>

namespace vc = voidcord;

namespace {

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
using WindowMap = std::unordered_map<uintptr_t, WindowState>;
thread_local WindowMap windows;

bool DefineSettings() {
    constexpr vc::VisibleWhen accent{"method", "SetWindowCompositionAttribute"};
    return vc::DefineChoice("method", "Method", "GPUI", methods,
                            "Changes apply live. Opaque backgrounds can hide the effect.") &&
           vc::DefineChoice("appearance", "Appearance", "Acrylic", appearances, nullptr, {"method", "GPUI"}) &&
           vc::DefineEnum("state", "Accent state", "ACCENT_DISABLED", states, nullptr, accent) &&
           vc::DefineUInt32("flags", "Accent flags", "0x00000002", nullptr, accent) &&
           vc::DefineRgba("gradientColor", "Gradient color", "#00000000", nullptr, accent) &&
           vc::DefineInt("animationId", "Animation ID", 0, INT32_MIN, INT32_MAX, nullptr, accent) &&
           vc::DefineEnum("backdrop", "System backdrop", "DWMSBT_MAINWINDOW", backdrops,
                          nullptr, {"method", "DwmSetWindowAttribute"}) &&
           vc::DefineBool("extendFrame", "Extend frame into client area", false);
}

template<typename T>
bool ParseNumber(std::string_view text, T& value, int base = 10) {
    if (base == 10 && (text.starts_with("0x") || text.starts_with("0X"))) {
        text.remove_prefix(2);
        base = 16;
    }
    if (text.empty()) return false;
    const char* end = text.data() + text.size();
    const std::from_chars_result result = std::from_chars(text.data(), end, value, base);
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

bool ReadSettings(Effect& effect) {
    uint32_t index;
    if (!ParseEnum(vc::GetSettingString("method"), methods, index) || index >= std::size(methods)) return false;
    effect.method = static_cast<Method>(index);
    switch (effect.method) {
    case Method::Gpui:
        if (!ParseEnum(vc::GetSettingString("appearance"), appearances, index) || index >= std::size(appearances)) return false;
        effect.appearance = static_cast<uint8_t>(index);
        return true;
    case Method::Accent:
        if (!setAttribute) {
            vc::Log("window-composition: SetWindowCompositionAttribute unavailable");
            return false;
        }
        return ParseEnum(vc::GetSettingString("state"), states, effect.policy.state) &&
               ParseNumber(vc::GetSettingString("flags"), effect.policy.flags) &&
               ParseColor(vc::GetSettingString("gradientColor"), effect.policy.gradientColor) &&
               ParseNumber(vc::GetSettingString("animationId"), effect.policy.animationId);
    case Method::Backdrop:
        return ParseEnum(vc::GetSettingString("backdrop"), backdrops, effect.backdrop);
    case Method::Blur:
        return true;
    }
    return false;
}

bool ApplyNative(HWND hwnd, Effect effect) {
    HRESULT result;
    switch (effect.method) {
    case Method::Accent: {
        constexpr int WcaAccentPolicy = 19;
        AttributeData data{WcaAccentPolicy, &effect.policy, sizeof(effect.policy)};
        if (setAttribute(hwnd, &data)) return true;
        vc::Log(std::format("window-composition: Windows rejected accent state {} (flags {:#x})",
                                      effect.policy.state, effect.policy.flags));
        return false;
    }
    case Method::Backdrop:
        result = DwmSetWindowAttribute(hwnd, DWMWA_SYSTEMBACKDROP_TYPE, &effect.backdrop, sizeof(effect.backdrop));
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
    vc::Log(std::format("window-composition: {} returned HRESULT 0x{:08X}",
                                  methods[static_cast<size_t>(effect.method)], static_cast<uint32_t>(result)));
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
    const HWND hwnd = previous.hwnd;
    const Effect& old = previous.effect;
    if (previous.fallback) {
        originalAccent(hwnd, 0);
    } else if (old.method == Method::Blur) {
        DWM_BLURBEHIND blur{};
        blur.dwFlags = DWM_BB_ENABLE;
        DwmEnableBlurBehindWindow(hwnd, &blur);
    } else if (old.method == Method::Backdrop || (old.method == Method::Gpui && old.appearance >= 3)) {
        const DWM_SYSTEMBACKDROP_TYPE none = DWMSBT_NONE;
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
        vc::Log("window-composition: falling back to GPUI transparency");
        originalAccent(hwnd, 2);
        return false;
    }
    return true;
}

// Let GPUI set its own renderer to transparent and obtain the HWND from
// the resulting helper call, without reading any fields by offset.
HWND Prepare(void* window) {
    HWND hwnd = nullptr;
    HWND* previous = std::exchange(capture, &hwnd);
    originalAppearance(window, 1);
    capture = previous;
    return hwnd;
}

// Always reacquire the receiver on its UI thread. On this GPUI build
// GWLP_USERDATA and the platform window wrap the same inner object. A
// missing/replaced wrapper must never be passed to the appearance setter.
void UpdateWindow(HWND hwnd, uintptr_t id) {
    WindowMap::iterator entry = windows.find(id);
    if (entry == windows.end() || entry->second.hwnd != hwnd) return;
    const WindowState previous = entry->second;
    Effect next{};
    if (!ReadSettings(next)) {
        vc::Log("window-composition: invalid settings, leaving current effect active");
        return;
    }
    if (next == previous.effect) return;

    void* receiver = reinterpret_cast<void*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    const bool gpui = next.method == Method::Gpui || previous.effect.method == Method::Gpui;
    uintptr_t inner = 0;
    if (gpui && (!receiver || !ReadProcessMemory(GetCurrentProcess(), receiver, &inner, sizeof(inner), nullptr)
                 || inner != id)) {
        vc::Log("window-composition: GPUI window identity changed, restart required");
        return;
    }

    entry->second.effect = next;
    if (previous.fallback || previous.effect.method != next.method || previous.effect.method == Method::Gpui)
        ClearPrevious(previous);
    if (previous.effect.method == Method::Gpui && next.method != Method::Gpui)
        Prepare(receiver);
    const bool applied = Apply(receiver, hwnd, next);
    if (WindowMap::iterator current = windows.find(id); current != windows.end()) current->second.fallback = !applied;
    InvalidateRect(hwnd, nullptr, FALSE);
    if (applied) {
        vc::Log(std::format("window-composition: applied {}",
            next.method == Method::Gpui ? appearances[next.appearance] : methods[static_cast<size_t>(next.method)]));
    }
}

bool ExtendFrame(HWND hwnd, bool enabled) {
    const MARGINS margins = enabled ? MARGINS{-1} : MARGINS{};
    const HRESULT result = DwmExtendFrameIntoClientArea(hwnd, &margins);
    if (FAILED(result)) {
        vc::Log(std::format("window-composition: DwmExtendFrameIntoClientArea returned HRESULT 0x{:08X}",
                                      static_cast<uint32_t>(result)));
        return false;
    }
    InvalidateRect(hwnd, nullptr, FALSE);
    return true;
}

void UpdateFrame(HWND hwnd, uintptr_t id, bool compositionChanged = false) {
    const WindowMap::iterator entry = windows.find(id);
    if (entry == windows.end() || entry->second.hwnd != hwnd) return;
    const bool enabled = vc::GetSettingBool("extendFrame");
    if (enabled == entry->second.frameExtended && !(compositionChanged && enabled)) return;
    if (ExtendFrame(hwnd, enabled)) {
        if (WindowMap::iterator current = windows.find(id); current != windows.end()) current->second.frameExtended = enabled;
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
    const LRESULT result = DefSubclassProc(hwnd, msg, w, l);
    if (msg == WM_DWMCOMPOSITIONCHANGED) UpdateFrame(hwnd, id, true);
    return result;
}

void AppearanceHook(void* window, uint8_t requested) {
    const uintptr_t id = Identity(window);
    const WindowMap::iterator prior = windows.find(id);
    if (prior != windows.end()) {
        const WindowState old = prior->second;
        windows.erase(prior);
        RemoveWindowSubclass(old.hwnd, WindowProc, id);
        ClearPrevious(old);
        if (old.frameExtended) ExtendFrame(old.hwnd, false);
    }
    // Leave explicitly styled windows (including transparent popups) alone.
    if (requested != 0 || !originalAccent) return originalAppearance(window, requested);
    Effect effect{};
    if (!ReadSettings(effect)) return originalAppearance(window, requested);
    HWND hwnd = Prepare(window);
    if (!hwnd) return originalAppearance(window, requested);
    const bool applied = Apply(window, hwnd, effect);
    const bool extended = vc::GetSettingBool("extendFrame") && ExtendFrame(hwnd, true);
    if (SetWindowSubclass(hwnd, WindowProc, id, 0)) {
        windows.emplace(id, WindowState{hwnd, effect, !applied, extended});
    } else {
        vc::Log("window-composition: could not track window lifetime, updates disabled for this window");
    }
}

void OnSettingChanged(const char*) {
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
std::optional<uint32_t> AccentHelper(uint32_t setter) {
    const std::optional<VoidcordFunctionRange> fn = vc::FindFunctionExact(setter);
    if (!fn) return std::nullopt;
    uint32_t helper = 0;
    bool acrylic = false, transparent = false;
    int state = -1;
    for (const VoidcordDecodedInsn& op : vc::DecodeRange(setter, fn->EndRva)) {
        const uint8_t* bytes = vc::Ptr(op.Rva);
        if (op.Length == 2 && bytes[0] == 0x31 && bytes[1] == 0xd2) state = 0; // xor edx, edx
        if (op.Length == 5 && bytes[0] == 0xba) std::memcpy(&state, bytes + 1, sizeof(state)); // mov edx, imm32
        if (op.Kind != VOIDCORD_OP_JMP || !op.HasTarget ||
            (op.TargetRva >= setter && op.TargetRva < fn->EndRva)) continue;
        if (state == 0) helper = op.TargetRva;
        if (helper != op.TargetRva) return std::nullopt;
        acrylic |= state == 4;
        transparent |= state == 2;
        state = -1;
        if (acrylic && transparent && vc::FindFunctionExact(helper)) return helper;
    }
    return std::nullopt;
}

std::optional<uint32_t> LocateSetter() {
    std::optional<uint32_t> result;
    constexpr char dispatch[] = "\x48\x63\x04\x81\x48\x01\xc8\xff\xe0\x48\x89\xf1\x31\xd2";
    for (const VoidcordSection& sec : vc::Sections()) {
        if (!sec.Executable) continue;
        for (size_t i = 0; i + 10 + sizeof(dispatch) - 1 <= sec.Size; ++i) {
            const uint8_t* p = sec.Data + i;
            if (*p != 0x0f || std::memcmp(p, "\x0f\xb6\xc2\x48\x8d\x0d", 6) ||
                std::memcmp(p + 10, dispatch, sizeof(dispatch) - 1)) continue;
            const std::optional<VoidcordFunctionRange> fn = vc::FindFunction(sec.Rva + static_cast<uint32_t>(i));
            if (!fn || !AccentHelper(fn->BeginRva)) continue;
            if (result && *result != fn->BeginRva) return std::nullopt;
            result = fn->BeginRva;
        }
    }
    return result;
}

} // namespace

VOIDCORD_PLUGIN_METADATA = {
    .Id = "window_composition",
    .Name = "Window Composition",
    .Version = "0.2.0",
    .Description = "Select a GPUI appearance or a native Windows backdrop.",
    .Flags = VOIDCORD_PLUGIN_NONE,
};

bool VoidcordPluginInit() {
    setAttribute = reinterpret_cast<SetAttribute>(
        GetProcAddress(GetModuleHandleW(L"user32.dll"), "SetWindowCompositionAttribute"));
    Effect initial{};
    if (!DefineSettings()) return false;
    // The earlier standalone method used a transparent GPUI surface.
    if (vc::GetSettingString("method") == "DwmExtendFrameIntoClientArea") {
        if (!vc::SetSetting("extendFrame", "1") ||
            !vc::SetSetting("appearance", "Transparent") ||
            !vc::SetSetting("method", "GPUI")) return false;
    }
    if (!ReadSettings(initial)) {
        vc::Log("window-composition: could not load the selected settings");
        return false;
    }
    const std::optional<uint32_t> setter = vc::ResolveRva("window_composition.appearance", 1, LocateSetter);
    const std::optional<uint32_t> helper = setter ? AccentHelper(*setter) : std::nullopt;
    if (!setter || !helper) {
        vc::Log("window-composition: unrecognized GPUI appearance setter");
        return false;
    }
    updateMessage = RegisterWindowMessageW(L"Voidcord.WindowComposition.SettingsChanged");
    if (!updateMessage || !vc::OnSettingChanged(OnSettingChanged)) return false;
    if (!vc::HookFunction(*setter, &AppearanceHook, &originalAppearance)) return false;
    // The host cannot detach already installed hooks on init failure.
    if (!vc::HookFunction(*helper, &AccentHook, &originalAccent)) {
        vc::Log("window-composition: accent hook failed, leaving GPUI unchanged");
    }
    vc::Log(std::string("window-composition: selected ") + methods[static_cast<size_t>(initial.method)]);
    return true;
}
