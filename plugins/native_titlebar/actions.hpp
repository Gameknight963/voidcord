#pragma once
#include <array>
#include <string_view>

namespace {

// Rust dyn Action for a zero-sized, alignment-one type. Identify the
// implementation by its name getter, without invoking candidate code.
struct ActionTable {
    uintptr_t drop, size, alignment;
    uintptr_t typeId, clone, equals, name;
};

struct Actions {
    using Dispatch = void (*)(void* window, uintptr_t value, const ActionTable* action, void* app);
    Dispatch dispatch{};
    std::array<const ActionTable*, 3> tables{};
    static constexpr std::array<std::string_view, 5> names{
        "nav::NavigateBack", "nav::NavigateForward", "nav::Inbox",
        "focus_jump_section::JumpNext", "focus_jump_section::JumpPrev"
    };

    bool Resolve(const VoidcordHostApi* raw) {
        const voidcord::Sdk::HostApi api(raw);
        std::vector<VoidcordSection> sections;
        for (size_t i = 0; i < raw->GetSectionCount(); ++i) {
            VoidcordSection s{};
            if (raw->GetSection(i, &s) && !s.Writable) sections.push_back(s);
        }
        auto contains = [&](uintptr_t addr, size_t size, bool code) {
            for (const auto& s : sections) {
                if (s.Executable == code && size <= s.Size &&
                    addr - (api.HostBase() + s.Rva) <= s.Size - size) return true;
            }
            return false;
        };
        std::array<std::unordered_set<uintptr_t>, 2> anchors;
        for (const auto& s : sections) {
            if (s.Executable || s.Size < sizeof(ActionTable)) continue;
            for (size_t i = 0; i <= s.Size - sizeof(ActionTable); i += alignof(ActionTable)) {
                auto table = reinterpret_cast<const ActionTable*>(api.Ptr(s.Rva) + i);
                if (table->drop || table->size || table->alignment != 1 ||
                    !contains(table->name, 13, true) || !contains(table->clone, 1, true) ||
                    !contains(table->typeId, 1, true) || !contains(table->equals, 1, true)) continue;
                // name() returns the string slice via LEA RAX, MOV EDX, RET.
                auto code = reinterpret_cast<const uint8_t*>(table->name);
                if (memcmp(code, "\x48\x8d\x05", 3) || code[7] != 0xba || code[12] != 0xc3) continue;
                const auto lea = api.DecodeOne(static_cast<uint32_t>(table->name - api.HostBase()), 7);
                if (!lea || !lea->HasTarget) continue;
                uint32_t len;
                memcpy(&len, code + 8, sizeof(len));
                if (!contains(api.HostBase() + lea->TargetRva, len, false)) continue;
                const std::string_view name(reinterpret_cast<const char*>(api.Ptr(lea->TargetRva)), len);
                for (size_t j = 0; j < names.size(); ++j) {
                    if (names[j] != name) continue;
                    if (j < tables.size()) tables[j] = table;
                    else anchors[j - tables.size()].insert(reinterpret_cast<uintptr_t>(table));
                }
            }
        }
        if (!tables[0] || !tables[1] || !tables[2] || anchors[0].empty() || anchors[1].empty()) return false;
        // Both focus-jump callbacks dispatch a boxed unit action. Require
        // independent agreement on the callee and its argument convention.
        std::array<uint32_t, 2> targets{};
        for (const auto& s : sections) {
            if (!s.Executable || s.Size < 17) continue;
            const auto code = api.Ptr(s.Rva);
            for (uint32_t i = 0; i <= s.Size - 17; ++i) {
                const auto p = code + i;
                if (*p != 0x4c || memcmp(p, "\x4c\x8d\x05", 3) ||
                    memcmp(p + 7, "\xba\x01\x00\x00\x00\xe8", 6)) continue;
                auto insns = api.DecodeRange(s.Rva + i, s.Rva + i + 17);
                if (insns.size() != 3 || !insns.front().HasTarget || !insns.back().HasTarget ||
                    !api.FindFunctionExact(insns.back().TargetRva)) continue;
                for (size_t j = 0; j < anchors.size(); ++j) {
                    if (!anchors[j].contains(api.HostBase() + insns.front().TargetRva)) continue;
                    if (targets[j] && targets[j] != insns.back().TargetRva) return false;
                    targets[j] = insns.back().TargetRva;
                }
            }
        }
        if (!targets[0] || targets[0] != targets[1]) return false;
        dispatch = reinterpret_cast<Dispatch>(api.Ptr(targets[0]));
        return true;
    }
};

Actions g_actions;
thread_local Button g_pending = Button::None;

void Invoke(HWND hwnd, Button button) {
    if (button == Button::Help) {
        ShellExecuteW(hwnd, L"open", L"https://support.discord.com/", nullptr, nullptr, SW_SHOWNORMAL);
        return;
    }
    if (!g_actions.dispatch) return;
    g_pending = button;
    InvalidateRect(hwnd, nullptr, FALSE);
}

} // namespace
