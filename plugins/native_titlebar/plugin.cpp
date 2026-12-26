#include "../../include/voidcord.hpp"

#define NOMINMAX
#include <Windows.h>
#include "caption.hpp"

#include <atomic>
#include <cstdint>
#include <cstring>
#include <optional>
#include <string>
#include <unordered_set>
#include <vector>
#include "actions.hpp"

namespace vc = voidcord;

namespace {

using WindowControlsFn = void* (*)(void* outOpt, void* window, void* cx);
using TitleBarHeightFn = float (*)(void* window, void* cx);
using AppTitleBarRenderFn = void* (*)(void* outElem, void* self, std::uint32_t flags, void* window, void* cx);
using EmptyStatefulDivFn = void* (*)(void* outElem, const char* idPtr, std::size_t idLen);

constexpr const char* kButtonKeys[] = { "back", "forward", "inbox", "help" };

unsigned ButtonMask() {
    unsigned mask = 0;
    for (int i = 0; i < buttonCount; ++i) {
        if (vc::GetSettingBool(kButtonKeys[i])) mask |= 1u << i;
    }
    return mask;
}

constexpr const char* kModeHideStrip = "Hide entire strip";
constexpr const char* kModeHideControls = "Hide window controls only";
constexpr const char* kModeKeep = "Keep Discord titlebar";

WindowControlsFn g_origWindowControls = nullptr;
TitleBarHeightFn g_origTitleBarHeight = nullptr;
AppTitleBarRenderFn g_origAppTitleBarRender = nullptr;
EmptyStatefulDivFn g_emptyStatefulDiv = nullptr;
std::atomic<HWND> g_mainWindow{};
const UINT g_refresh = RegisterWindowMessageW(L"Voidcord.NativeTitlebar.Refresh");
std::atomic<WNDPROC> g_origWndProc{ nullptr };

enum class TitleBarMode {
    HideStrip,
    HideControlsOnly,
    Keep,
};

TitleBarMode CurrentMode() {
    const std::string val = vc::GetSettingString("mode");
    if (val == kModeHideControls) {
        return TitleBarMode::HideControlsOnly;
    }
    if (val == kModeKeep) {
        return TitleBarMode::Keep;
    }
    return TitleBarMode::HideStrip;
}

void* WindowControlsDetour(void* outOpt, void* window, void* cx) {
    if (CurrentMode() != TitleBarMode::Keep) {
        *reinterpret_cast<std::uint64_t*>(outOpt) = 0;
        return outOpt;
    }
    return g_origWindowControls(outOpt, window, cx);
}

float TitleBarHeightDetour(void* window, void* cx) {
    const TitleBarMode mode = CurrentMode();
    if (mode == TitleBarMode::HideStrip) {
        return 0.0f;
    }
    return g_origTitleBarHeight(window, cx);
}

void* AppTitleBarRenderDetour(void* outElem, void* self, std::uint32_t flags, void* window, void* cx) {
    const TitleBarMode mode = CurrentMode();
    static std::atomic<unsigned> showing{ 0 };
    const unsigned mask = ButtonMask();
    if (g_pending != Button::None) {
        const size_t index = static_cast<size_t>(g_pending);
        g_pending = Button::None;
        if ((mask & (1u << index)) && g_actions.dispatch) {
            void* app = *static_cast<void**>(cx);
            g_actions.dispatch(window, 1, g_actions.tables[index], app);
            vc::Log(std::string("native-titlebar: dispatched ") + std::string(Actions::names[index]));
        }
    }
    if (showing.exchange(mask) != mask) {
        if (HWND hwnd = g_mainWindow.load()) PostMessageW(hwnd, g_refresh, 0, 0);
    }
    if (g_emptyStatefulDiv != nullptr && mode == TitleBarMode::HideStrip) {
        static constexpr char kTitleBarId[] = "title-bar";
        return g_emptyStatefulDiv(outElem, kTitleBarId, sizeof(kTitleBarId) - 1);
    }
    return g_origAppTitleBarRender(outElem, self, flags, window, cx);
}

// Extracts the `div().id("title-bar")` constructor RVA from inside AppTitleBar::render
// using Zydis: `LEA ..., [rip + "title-bar"]` -> `PUSH 9` -> `CALL div_with_id`.
std::optional<std::uint32_t> ExtractEmptyStatefulDiv(std::uint32_t fnBeginRva) {
    const std::optional<VoidcordFunctionRange> fn = vc::FindFunctionExact(fnBeginRva);
    if (!fn.has_value()) {
        return std::nullopt;
    }

    const std::uint8_t* base = reinterpret_cast<const std::uint8_t*>(vc::HostBase());
    const std::vector<VoidcordDecodedInsn> insns = vc::DecodeRange(fn->BeginRva, fn->EndRva);

    for (std::size_t i = 0; i < insns.size(); ++i) {
        const VoidcordDecodedInsn& lea = insns[i];
        if (lea.Kind != VOIDCORD_OP_LEA || lea.HasTarget == 0) {
            continue;
        }
        if (std::memcmp(base + lea.TargetRva, "title-bar", 9) != 0) {
            continue;
        }

        for (std::size_t j = i + 1; j < insns.size() && j <= i + 6; ++j) {
            const VoidcordDecodedInsn& push = insns[j];
            if (push.Kind == VOIDCORD_OP_PUSH && push.HasImmediate != 0 && push.Immediate == 9) {
                for (std::size_t k = j + 1; k < insns.size() && k <= j + 4; ++k) {
                    const VoidcordDecodedInsn& call = insns[k];
                    if (call.Kind == VOIDCORD_OP_CALL && call.HasTarget != 0) {
                        return call.TargetRva;
                    }
                }
            }
        }
    }
    return std::nullopt;
}

std::optional<std::uint32_t> LocateWindowControls() {
    const std::vector<std::uint32_t> hitsVec = vc::FindData("window-controls");
    if (hitsVec.empty()) {
        return std::nullopt;
    }
    const std::unordered_set<std::uint32_t> hits(hitsVec.begin(), hitsVec.end());

    const std::uint8_t* base = reinterpret_cast<const std::uint8_t*>(vc::HostBase());

    for (const VoidcordSection sec : vc::Sections()) {
        if (!sec.Executable || sec.Size < 7) {
            continue;
        }
        const std::uint32_t start = sec.Rva;
        const std::uint32_t end = start + sec.Size - 7;
        for (std::uint32_t rva = start; rva < end; ++rva) {
            const std::uint8_t b0 = base[rva];
            if ((b0 == 0x48 || b0 == 0x4C) &&
                base[rva + 1] == 0x8D &&
                (base[rva + 2] & 0xC7) == 0x05) {
                std::int32_t disp = 0;
                std::memcpy(&disp, base + rva + 3, sizeof(disp));
                const std::uint32_t target = static_cast<std::uint32_t>(
                    static_cast<std::int64_t>(rva) + 7 + disp);
                if (hits.find(target) == hits.end()) {
                    continue;
                }

                const std::optional<VoidcordFunctionRange> fn = vc::FindFunction(rva);
                if (!fn.has_value()) {
                    continue;
                }

                // Verify with Zydis that this was a genuine instruction boundary.
                const std::vector<VoidcordDecodedInsn> insns = vc::DecodeRange(fn->BeginRva, fn->EndRva);
                for (const VoidcordDecodedInsn& insn : insns) {
                    if (insn.Kind == VOIDCORD_OP_LEA && insn.HasTarget != 0 && hits.find(insn.TargetRva) != hits.end()) {
                        return fn->BeginRva;
                    }
                }
            }
        }
    }
    return std::nullopt;
}

bool FunctionLoadsFloat32(std::uint32_t fnBeginRva) {
    const std::optional<VoidcordFunctionRange> fn = vc::FindFunctionExact(fnBeginRva);
    if (!fn.has_value()) {
        return false;
    }

    static constexpr std::uint32_t kFloat32Bits = 0x42000000u; // 32.0f
    const std::uint8_t* base = reinterpret_cast<const std::uint8_t*>(vc::HostBase());
    const std::vector<VoidcordDecodedInsn> insns = vc::DecodeRange(fn->BeginRva, fn->EndRva);
    for (const VoidcordDecodedInsn& insn : insns) {
        if (insn.Kind != VOIDCORD_OP_CALL && insn.Kind != VOIDCORD_OP_JMP &&
            insn.HasTarget != 0 && !vc::IsExecutableRva(insn.TargetRva)) {
            std::uint32_t bits = 0;
            std::memcpy(&bits, base + insn.TargetRva, sizeof(bits));
            if (bits == kFloat32Bits) {
                return true;
            }
        }
    }
    return false;
}

// Inspects every direct CALL inside window-controls (independent of call order),
// following any tail-jump, to find the base title_bar_height() -> f32 function
// that loads 32.0f.
std::optional<std::uint32_t> LocateTitleBarHeight(
    std::uint32_t windowControlsRva) {
    const std::optional<VoidcordFunctionRange> fn = vc::FindFunctionExact(windowControlsRva);
    if (!fn.has_value()) {
        return std::nullopt;
    }

    const std::vector<VoidcordDecodedInsn> insns = vc::DecodeRange(fn->BeginRva, fn->EndRva);
    for (const VoidcordDecodedInsn& insn : insns) {
        if (insn.Kind != VOIDCORD_OP_CALL || insn.HasTarget == 0) {
            continue;
        }

        const std::uint32_t calleeRva = insn.TargetRva;
        if (FunctionLoadsFloat32(calleeRva)) {
            return calleeRva;
        }

        const std::optional<VoidcordFunctionRange> calleeFn = vc::FindFunctionExact(calleeRva);
        if (!calleeFn.has_value()) {
            continue;
        }
        const std::vector<VoidcordDecodedInsn> calleeInsns = vc::DecodeRange(calleeFn->BeginRva, calleeFn->EndRva);
        for (const VoidcordDecodedInsn& ci : calleeInsns) {
            if (ci.Kind == VOIDCORD_OP_JMP && ci.HasTarget != 0 &&
                (ci.TargetRva < calleeFn->BeginRva || ci.TargetRva >= calleeFn->EndRva)) {
                if (FunctionLoadsFloat32(ci.TargetRva)) {
                    return ci.TargetRva;
                }
            }
        }
    }
    return std::nullopt;
}

std::optional<std::uint32_t> LocateAppTitleBar() {
    const std::vector<std::uint32_t> hitsVec = vc::FindData("title-bar");
    if (hitsVec.empty()) {
        return std::nullopt;
    }
    const std::unordered_set<std::uint32_t> hits(hitsVec.begin(), hitsVec.end());

    const std::uint8_t* base = reinterpret_cast<const std::uint8_t*>(vc::HostBase());

    for (const VoidcordSection sec : vc::Sections()) {
        if (!sec.Executable || sec.Size < 24) {
            continue;
        }
        const std::uint32_t start = sec.Rva;
        const std::uint32_t end = start + sec.Size - 24;
        for (std::uint32_t rva = start; rva < end; ++rva) {
            if (base[rva] == 0x48 && base[rva + 1] == 0x8D && base[rva + 2] == 0x15) {
                std::int32_t disp = 0;
                std::memcpy(&disp, base + rva + 3, sizeof(disp));
                const std::uint32_t target = static_cast<std::uint32_t>(
                    static_cast<std::int64_t>(rva) + 7 + disp);
                if (hits.find(target) == hits.end()) {
                    continue;
                }

                const std::optional<VoidcordFunctionRange> fn = vc::FindFunction(rva);
                if (fn.has_value() && ExtractEmptyStatefulDiv(fn->BeginRva).has_value()) {
                    return fn->BeginRva;
                }
            }
        }
    }
    return std::nullopt;
}

using OpenInboxFn = void (*)(void*, float, float, void*, void*);
using UiScaleFn = float (*)();
OpenInboxFn g_openInbox = nullptr;
UiScaleFn g_uiScale = nullptr;
float g_inboxGap = 0;

void OpenInboxDetour(void* workspace, float right, float top, void* window, void* cx) {
    // Without the GPUI button Phoenix falls back to a position below the
    // channel header. The native caption ends at the client origin.
    const TitleBarMode mode = CurrentMode();
    if (mode == TitleBarMode::HideStrip) {
        top = g_uiScale() * g_inboxGap;
    }
    g_openInbox(workspace, right, top, window, cx);
}

// The Inbox opener passes two scalar coordinates and then registers the
// title-bar-inbox anchor. Recover the normal gap from that helper's scale
// call and scalar multiply, so zoom follows Phoenix's own layout.
bool ResolveInboxGap(uint32_t opener) {
    const std::optional<VoidcordFunctionRange> fn = vc::FindFunctionExact(opener);
    if (!fn) return false;
    const std::vector<uint32_t> anchors = vc::FindData("title-bar-inbox");
    const std::vector<uint32_t> inbox = vc::FindData("inbox");
    bool foundInbox = false;
    for (const VoidcordDecodedInsn& op : vc::DecodeRange(fn->BeginRva, fn->EndRva)) {
        if (!op.HasTarget) continue;
        if (op.Kind == VOIDCORD_OP_LEA && std::find(inbox.begin(), inbox.end(), op.TargetRva) != inbox.end())
            foundInbox = true;
        if (!foundInbox || op.Kind != VOIDCORD_OP_CALL) continue;
        const std::optional<VoidcordFunctionRange> helper = vc::FindFunctionExact(op.TargetRva);
        if (!helper) continue;
        const std::vector<VoidcordDecodedInsn> code = vc::DecodeRange(helper->BeginRva, helper->EndRva);
        bool anchor = false;
        for (size_t i = 0; i + 1 < code.size(); ++i) {
            const VoidcordDecodedInsn& insn = code[i];
            if (insn.Kind == VOIDCORD_OP_LEA && insn.HasTarget &&
                std::find(anchors.begin(), anchors.end(), insn.TargetRva) != anchors.end()) anchor = true;
            const VoidcordDecodedInsn& mul = code[i + 1];
            if (!anchor || insn.Kind != VOIDCORD_OP_CALL || !insn.HasTarget ||
                !vc::IsExecutableRva(insn.TargetRva) || !mul.HasTarget || mul.Length != 8 ||
                memcmp(vc::Ptr(mul.Rva), "\xf3\x0f\x59\x05", 4) != 0 || vc::IsExecutableRva(mul.TargetRva)) continue;
            float gap;
            memcpy(&gap, vc::Ptr(mul.TargetRva), sizeof(gap));
            if (!(gap > 0 && gap < 32)) return false;
            g_inboxGap = gap;
            g_uiScale = reinterpret_cast<UiScaleFn>(vc::Ptr(insn.TargetRva));
            return true;
        }
    }
    return false;
}

std::optional<uint32_t> LocateInboxOpener() {
    const std::vector<uint32_t> hits = vc::FindData("inbox");
    const std::unordered_set<uint32_t> ids(hits.begin(), hits.end());
    for (const VoidcordSection sec : vc::Sections()) {
        if (!sec.Executable || sec.Size < 7) continue;
        const uint8_t* data = vc::Ptr(sec.Rva);
        for (uint32_t i = 0; i <= sec.Size - 7; ++i) {
            const uint8_t* p = data + i;
            if (*p != 0x48 || p[1] != 0x8d || p[2] != 0x15) continue;
            int32_t disp;
            memcpy(&disp, p + 3, sizeof(disp));
            if (!ids.contains(sec.Rva + i + 7 + disp)) continue;
            const std::optional<VoidcordFunctionRange> fn = vc::FindFunction(sec.Rva + i);
            if (!fn) continue;
            const std::vector<VoidcordDecodedInsn> code = vc::DecodeRange(fn->BeginRva, fn->EndRva);
            bool first = false, second = false;
            for (const VoidcordDecodedInsn& op : code) {
                if (op.Kind == VOIDCORD_OP_CALL) break;
                if (op.Length != 3) continue;
                first |= memcmp(vc::Ptr(op.Rva), "\x0f\x28\xf9", 3) == 0;
                second |= memcmp(vc::Ptr(op.Rva), "\x0f\x28\xf2", 3) == 0;
            }
            if (first && second && ResolveInboxGap(fn->BeginRva)) return fn->BeginRva;
        }
    }
    return std::nullopt;
}

LRESULT CALLBACK NativeTitlebarWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    static thread_local Caption caption;
    if (!IsRectEmpty(&caption.bounds) && caption.Input(hwnd, msg, lParam)) return 0;

    const bool refresh = g_refresh && msg == g_refresh;
    const bool frame = msg == WM_NCCALCSIZE || msg == WM_NCHITTEST ||
        msg == WM_NCACTIVATE || msg == WM_NCPAINT;
    const WNDPROC orig = g_origWndProc.load();
    const LRESULT result = refresh ? 0 : (frame || !orig)
        ? DefWindowProcW(hwnd, msg, wParam, lParam)
        : CallWindowProcW(orig, hwnd, msg, wParam, lParam);

    if (msg == WM_NCHITTEST && !IsRectEmpty(&caption.bounds) &&
        (result == HTCAPTION || result == HTSYSMENU)) {
        return PtInRect(&caption.iconRect, caption.LocalPoint(hwnd, lParam, false)) ? HTSYSMENU : HTCAPTION;
    }
    if (msg == WM_NCDESTROY) {
        g_mainWindow.store(nullptr);
        caption = {};
    } else if (!caption.painting && (refresh || msg == WM_NCPAINT || msg == WM_NCACTIVATE ||
        msg == WM_SETTEXT || msg == WM_SETICON || msg == WM_THEMECHANGED || msg == WM_SETTINGCHANGE ||
        msg == WM_WINDOWPOSCHANGED || msg == WM_EXITSIZEMOVE || msg == WM_DPICHANGED)) {
        const unsigned mask = ButtonMask();
        if (mask != caption.mask) {
            caption.Reset(hwnd);
            caption.Configure(mask);
        }
        if (mask) {
            caption.Paint(hwnd, caption.Layout(hwnd));
        } else if (caption.overlay) {
            caption.Reset(hwnd);
            caption.painting = true;
            caption.DestroyOverlay(hwnd);
            caption.painting = false;
        }
    }
    return result;
}

BOOL CALLBACK EnumWindowsProc(HWND hwnd, LPARAM) {
    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    if (pid != GetCurrentProcessId()) {
        return TRUE;
    }

    // Only attach to the primary top-level overlapped window (skip popups, children, or owned windows).
    const LONG_PTR style = GetWindowLongPtrW(hwnd, GWL_STYLE);
    if ((style & (WS_POPUP | WS_CHILD)) != 0 || GetWindow(hwnd, GW_OWNER) != nullptr) {
        return TRUE;
    }

    wchar_t className[64]{};
    const int len = GetClassNameW(hwnd, className, 64);
    if (len <= 0 || std::wcscmp(className, L"Zed::Window") != 0) {
        return TRUE;
    }

    const WNDPROC origProc = reinterpret_cast<WNDPROC>(
        SetWindowLongPtrW(hwnd, GWLP_WNDPROC, reinterpret_cast<LONG_PTR>(&NativeTitlebarWndProc)));
    if (origProc == nullptr) {
        return TRUE;
    }

    g_origWndProc.store(origProc);
    g_mainWindow.store(hwnd);

    const LONG_PTR newStyle = style | WS_CAPTION | WS_SYSMENU | WS_THICKFRAME | WS_MINIMIZEBOX | WS_MAXIMIZEBOX;
    if (newStyle != style) {
        SetWindowLongPtrW(hwnd, GWL_STYLE, newStyle);
    }

    SetWindowPos(
        hwnd,
        nullptr,
        0, 0, 0, 0,
        SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_FRAMECHANGED);

    vc::Log("native-titlebar: attached to main Zed::Window");
    return FALSE; // Stop enumerating once the main window is attached.
}

DWORD WINAPI AttachMainWindowThreadProc(LPVOID) {
    while (g_origWndProc.load(std::memory_order_relaxed) == nullptr) {
        EnumWindows(&EnumWindowsProc, 0);
        if (g_origWndProc.load(std::memory_order_relaxed) != nullptr) {
            break;
        }
        Sleep(100);
    }
    return 0;
}

} // namespace

VOIDCORD_PLUGIN_METADATA = {
    .Id = "native_titlebar",
    .Name = "Native Titlebar",
    .Version = "0.1.0",
    .Description = "Restores the native Windows titlebar and hides Discord's custom titlebar",
    .Flags = VOIDCORD_PLUGIN_NONE,
};

bool VoidcordPluginInit() {
    vc::Log(g_actions.Resolve() ? "native-titlebar: resolved GPUI actions" : "native-titlebar: missing GPUI actions");

    const std::string previous = vc::GetSettingString("mode");
    const bool legacyButtons = previous == "Show buttons in native titlebar";
    static constexpr const char* kChoices[] = {
        kModeHideStrip,
        kModeHideControls,
        kModeKeep,
    };
    vc::DefineChoice("mode", "Discord titlebar", kModeHideStrip, kChoices,
                     "Choose which parts of Discord's own titlebar to keep.");
    constexpr const char* labels[] = { "Back", "Forward", "Inbox", "Help" };
    constexpr const char* descriptions[] = {
        "Show Back in the Windows titlebar.",
        "Show Forward in the Windows titlebar.",
        "Show Inbox in the Windows titlebar.",
        "Show the Discord Support link in the Windows titlebar."
    };
    for (int i = 0; i < buttonCount; ++i) {
        // Preserve existing installations that opted out of native buttons.
        if (!previous.empty() && !legacyButtons &&
            vc::GetSettingString(kButtonKeys[i]).empty()) {
            vc::SetSetting(kButtonKeys[i], "0");
        }
        vc::DefineBool(kButtonKeys[i], labels[i], true, descriptions[i]);
    }
    if (legacyButtons) vc::SetSetting("mode", kModeHideStrip);

    const std::optional<std::uint32_t> controlsRva = vc::ResolveRva("titlebar.window_controls", 1, []() {
        return LocateWindowControls();
    });
    if (controlsRva.has_value()) {
        if (vc::HookFunction(*controlsRva, &WindowControlsDetour, &g_origWindowControls)) {
            vc::Log("native-titlebar: hooked window-controls");
        }

        const std::optional<std::uint32_t> heightRva = vc::ResolveRva("titlebar.height", 1, [controlsRva]() {
            return LocateTitleBarHeight(*controlsRva);
        });
        if (heightRva.has_value()) {
            if (vc::HookFunction(*heightRva, &TitleBarHeightDetour, &g_origTitleBarHeight)) {
                vc::Log("native-titlebar: hooked title_bar_height");
            }
        }
    }

    const std::optional<std::uint32_t> appBarRva = vc::ResolveRva("titlebar.app_render", 1, []() {
        return LocateAppTitleBar();
    });
    if (appBarRva.has_value()) {
        const std::optional<std::uint32_t> divCtorRva = ExtractEmptyStatefulDiv(*appBarRva);
        if (divCtorRva.has_value()) {
            g_emptyStatefulDiv = reinterpret_cast<EmptyStatefulDivFn>(vc::HostBase() + *divCtorRva);
            if (vc::HookFunction(*appBarRva, &AppTitleBarRenderDetour, &g_origAppTitleBarRender)) {
                vc::Log("native-titlebar: hooked AppTitleBar::render");
            }
        }
    }

    const std::optional<uint32_t> opener = vc::ResolveRva("titlebar.inbox_opener", 1, LocateInboxOpener);
    if (opener && (g_uiScale || ResolveInboxGap(*opener)) &&
        vc::HookFunction(*opener, &OpenInboxDetour, &g_openInbox)) {
        vc::Log("native-titlebar: hooked Inbox placement");
    } else {
        vc::Log("native-titlebar: retaining default Inbox placement");
    }

    const HANDLE thread = CreateThread(nullptr, 0, &AttachMainWindowThreadProc, nullptr, 0, nullptr);
    if (thread == nullptr) {
        vc::Log("native-titlebar: failed to start window attach thread");
        return false;
    }
    CloseHandle(thread);

    return true;
}
