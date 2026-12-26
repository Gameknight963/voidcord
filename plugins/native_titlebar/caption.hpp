#include <windowsx.h>
#include <dwmapi.h>

#include <shellapi.h>
#include <algorithm>
#include <string>
#include <uxtheme.h>
#include <vssym32.h>

namespace {

enum class Button { Back, Forward, Inbox, Help, None };
constexpr int buttonCount = static_cast<int>(Button::None);

void Invoke(HWND hwnd, Button button);

struct Caption {
    RECT bounds{};
    unsigned mask = 0;
    Button visible[buttonCount]{};
    int count = 0;

    void Configure(unsigned enabled) {
        mask = enabled;
        count = 0;
        for (int i = 0; i < buttonCount; ++i)
            if (enabled & (1u << i)) visible[count++] = static_cast<Button>(i);
    }

    Button hot = Button::None;
    Button pressed = Button::None;
    bool painting = false;
    HWND overlay = nullptr;

    RECT cells[buttonCount]{};
    RECT iconRect{};
    bool customCaption = false;

    bool SetCustomCaption(HWND hwnd, bool enabled) {
        if (customCaption == enabled) return true;
        constexpr DWORD maskBits = WTNCA_NODRAWCAPTION | WTNCA_NODRAWICON | WTNCA_NOSYSMENU;
        WTA_OPTIONS opts{ enabled ? maskBits : 0, maskBits };
        if (FAILED(SetWindowThemeAttribute(hwnd, WTA_NONCLIENT, &opts, sizeof(opts)))) return false;
        customCaption = enabled;
        return true;
    }

    void DestroyOverlay(HWND hwnd) {
        SetCustomCaption(hwnd, false);
        if (overlay) DestroyWindow(overlay);
        overlay = nullptr;
        bounds = {};
    }

    RECT Layout(HWND hwnd) {
        RECT window{}, controls{}, frame{};
        POINT client{};
        if (!count || IsIconic(hwnd) || !GetWindowRect(hwnd, &window) ||
            !ClientToScreen(hwnd, &client)) return {};

        const int dpi = GetDpiForWindow(hwnd);
        // TITLEBARINFO excludes the top resize band, which is visible glass.
        if (FAILED(DwmGetWindowAttribute(hwnd, DWMWA_EXTENDED_FRAME_BOUNDS, &frame, sizeof(frame))))
            frame = window;
        if (IsZoomed(hwnd)) {
            MONITORINFO monitor{ sizeof(monitor) };
            if (GetMonitorInfoW(MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST), &monitor))
                frame.top = std::max(frame.top, monitor.rcWork.top);
        }
        const int top = std::max(frame.top, window.top) - window.top;
        const int bottom = client.y - window.top;
        if (bottom - top < 12) return {};
        const int width = MulDiv(30, dpi, 96);
        int right = window.right - window.left - 4 * GetSystemMetricsForDpi(SM_CXSIZE, dpi);
        if (SUCCEEDED(DwmGetWindowAttribute(hwnd, DWMWA_CAPTION_BUTTON_BOUNDS, &controls, sizeof(controls))) &&
            controls.left > 0) right = controls.left;
        right -= MulDiv(4, dpi, 96);
        const int left = client.x - window.left;
        if (right - left < count * width + MulDiv(40, dpi, 96)) return {};

        // All drawing and hit testing share overlay-local rectangles.
        int x = 0, end = right - left;
        for (RECT& cell : cells) cell = {};
        for (int i = 0; i < count; ++i) {
            const Button button = visible[i];
            if (button == Button::Back || button == Button::Forward) {
                cells[static_cast<int>(button)] = { x, 0, x + width, bottom - top };
                x += width;
            }
        }
        for (int i = count - 1; i >= 0; --i) {
            const Button button = visible[i];
            if (button == Button::Inbox || button == Button::Help) {
                cells[static_cast<int>(button)] = { end - width, 0, end, bottom - top };
                end -= width;
            }
        }
        const int icon = GetSystemMetricsForDpi(SM_CXSMICON, dpi);
        const int y = (bottom - top - icon) / 2;
        x += MulDiv(4, dpi, 96);
        iconRect = { x, y, x + icon, y + icon };
        return { left, top, right, bottom };
    }

    POINT LocalPoint(HWND hwnd, LPARAM pos, bool client) const {
        POINT pt{ GET_X_LPARAM(pos), GET_Y_LPARAM(pos) };
        RECT window{};
        if ((client && !ClientToScreen(hwnd, &pt)) || !GetWindowRect(hwnd, &window)) return {-1, -1};
        return {pt.x - window.left - bounds.left, pt.y - window.top - bounds.top};
    }

    Button Hit(HWND hwnd, LPARAM pos, bool client) const {
        const POINT pt = LocalPoint(hwnd, pos, client);
        for (int i = 0; i < buttonCount; ++i)
            if (PtInRect(&cells[i], pt)) return static_cast<Button>(i);
        return Button::None;
    }

    bool Draw(HWND hwnd, HDC dc, SIZE size, DWORD* pixels) const {
        const UINT dpi = GetDpiForWindow(hwnd);
        NONCLIENTMETRICSW metrics{sizeof(metrics)};
        if (!SystemParametersInfoForDpi(SPI_GETNONCLIENTMETRICS, sizeof(metrics), &metrics, 0, dpi)) return false;
        HTHEME theme = OpenThemeDataForDpi(nullptr, L"CompositedWindow::Window", dpi);
        if (!theme) return false;
        DTTOPTS options{sizeof(options)};
        options.dwFlags = DTT_COMPOSITED | DTT_TEXTCOLOR | DTT_GLOWSIZE;
        options.crText = GetActiveWindow() == hwnd ? RGB(0,0,0) : RGB(60,60,60);
        if (FAILED(GetThemeInt(theme, 0, 0, TMT_TEXTGLOWSIZE, &options.iGlowSize)) || !options.iGlowSize)
            options.iGlowSize = MulDiv(16, dpi, 96);

        RECT textRect{ iconRect.right + MulDiv(5, dpi, 96), 0, size.cx, size.cy };
        HFONT symbols = CreateFontW(-MulDiv(14, dpi, 96), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
            DEFAULT_CHARSET, 0, 0, ANTIALIASED_QUALITY, 0, L"Segoe MDL2 Assets");
        HFONT font = CreateFontIndirectW(&metrics.lfCaptionFont);
        HGDIOBJ old = SelectObject(dc, symbols);
        bool ok = symbols && font;
        constexpr wchar_t glyphs[] = L"\uE72B\uE72A\uE715\uE897";
        constexpr UINT format = DT_NOPREFIX | DT_SINGLELINE | DT_VCENTER;
        for (int i = 0; i < count; ++i) {
            const Button button = visible[i];
            const int index = static_cast<int>(button);
            RECT cell = cells[index];
            if (cell.left > iconRect.right) textRect.right = std::min(textRect.right, cell.left);
            if (button == hot) {
                const DWORD fill = button == pressed ? 0x44000000u : 0x38383838u;
                for (int y = 0; y < size.cy; ++y)
                    std::fill(pixels + y * size.cx + cell.left, pixels + y * size.cx + cell.right, fill);
            }
            ok &= SUCCEEDED(DrawThemeTextEx(theme, dc, 0, 0, glyphs + index, 1, format | DT_CENTER, &cell, &options));
        }

        SelectObject(dc, font);
        std::wstring title(GetWindowTextLengthW(hwnd) + 1, L'\0');
        const int len = GetWindowTextW(hwnd, title.data(), static_cast<int>(title.size()));
        textRect.right -= MulDiv(6, dpi, 96);
        if (len && textRect.right > textRect.left)
            ok &= SUCCEEDED(DrawThemeTextEx(theme, dc, 0, 0, title.data(), len,
                format | DT_END_ELLIPSIS, &textRect, &options));
        SelectObject(dc, old);
        DeleteObject(symbols);
        DeleteObject(font);
        CloseThemeData(theme);

        HICON icon = reinterpret_cast<HICON>(SendMessageW(hwnd, WM_GETICON, ICON_SMALL2, dpi));
        if (!icon) icon = reinterpret_cast<HICON>(GetClassLongPtrW(hwnd, GCLP_HICONSM));
        if (!icon) icon = reinterpret_cast<HICON>(SendMessageW(hwnd, WM_GETICON, ICON_BIG, dpi));
        if (icon) DrawIconEx(dc, iconRect.left, iconRect.top, icon, iconRect.right - iconRect.left,
            iconRect.bottom - iconRect.top, 0, nullptr, DI_NORMAL);
        return ok;
    }

    bool Present(HWND hwnd, POINT position, SIZE size) const {
        HDC dc = CreateCompatibleDC(nullptr);
        if (!dc) return false;
        BITMAPINFO info{};
        info.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        info.bmiHeader.biWidth = size.cx;
        info.bmiHeader.biHeight = -size.cy;
        info.bmiHeader.biPlanes = 1;
        info.bmiHeader.biBitCount = 32;
        void* pixels{};
        HBITMAP dib = CreateDIBSection(dc, &info, DIB_RGB_COLORS, &pixels, nullptr, 0);
        bool ok = false;
        if (dib) {
            HGDIOBJ old = SelectObject(dc, dib);
            POINT origin{};
            BLENDFUNCTION blend{ AC_SRC_OVER, 0, 255, AC_SRC_ALPHA };
            ok = Draw(hwnd, dc, size, static_cast<DWORD*>(pixels)) &&
                UpdateLayeredWindow(overlay, nullptr, &position, &size, dc, &origin, 0, &blend, ULW_ALPHA);
            SelectObject(dc, old);
            DeleteObject(dib);
        }
        DeleteDC(dc);
        return ok;
    }

    void Paint(HWND hwnd, RECT next) {
        if (painting) return;
        painting = true;
        RECT window{};
        if (IsRectEmpty(&next) || IsIconic(hwnd) || !IsWindowVisible(hwnd) || !GetWindowRect(hwnd, &window)) {
            if (overlay) ShowWindow(overlay, SW_HIDE);
            if (!IsIconic(hwnd)) SetCustomCaption(hwnd, false);
            bounds = {};
            painting = false;
            return;
        }
        if (!overlay) {
            overlay = CreateWindowExW(WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW,
                L"STATIC", nullptr, WS_POPUP, 0, 0, 0, 0, hwnd, nullptr, GetModuleHandleW(nullptr), nullptr);
        }
        if (overlay) {
            if (Present(hwnd, {window.left + next.left, window.top + next.top},
                        {next.right - next.left, next.bottom - next.top}) && SetCustomCaption(hwnd, true)) {
                bounds = next;
                if (!IsWindowVisible(overlay)) ShowWindow(overlay, SW_SHOWNOACTIVATE);
            } else {
                DestroyOverlay(hwnd);
            }
        }
        painting = false;
    }
    bool Input(HWND hwnd, UINT msg, LPARAM pos) {
        const bool captured = pressed != Button::None;
        if (msg == WM_NCMOUSEMOVE || (captured && msg == WM_MOUSEMOVE)) {
            const Button over = Hit(hwnd, pos, msg == WM_MOUSEMOVE);
            if (over != hot) {
                hot = over;
                if (!captured && hot != Button::None) {
                    TRACKMOUSEEVENT track{ sizeof(track), TME_LEAVE | TME_NONCLIENT, hwnd };
                    TrackMouseEvent(&track);
                }
                Paint(hwnd, bounds);
            }
            return captured;
        }
        if (msg == WM_NCLBUTTONDOWN || msg == WM_NCLBUTTONDBLCLK) {
            const Button over = Hit(hwnd, pos, false);
            if (over == Button::None) return false;
            SetActiveWindow(hwnd);
            SetCapture(hwnd);
            if (GetCapture() == hwnd) hot = pressed = over;
            Paint(hwnd, bounds);
            return true;
        }
        if (captured && (msg == WM_LBUTTONUP || msg == WM_NCLBUTTONUP)) {
            const Button over = Hit(hwnd, pos, msg == WM_LBUTTONUP);
            const bool clicked = over == pressed;
            Reset(hwnd);
            Paint(hwnd, bounds);
            if (clicked) Invoke(hwnd, over);
            return true;
        }
        if ((captured && (msg == WM_CANCELMODE || msg == WM_CAPTURECHANGED)) ||
            (!captured && msg == WM_NCMOUSELEAVE && hot != Button::None)) {
            Reset(hwnd);
            Paint(hwnd, bounds);
        }
        return false;
    }

    void Reset(HWND hwnd) {
        const bool release = pressed != Button::None && GetCapture() == hwnd;
        pressed = hot = Button::None;
        if (release) ReleaseCapture();
    }
};

} // namespace
