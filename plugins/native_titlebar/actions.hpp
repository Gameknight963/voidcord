#ifndef VOIDCORD_NATIVE_TITLEBAR_ACTIONS_HPP
#define VOIDCORD_NATIVE_TITLEBAR_ACTIONS_HPP

#include "../../include/voidcord.hpp"

#include <array>
#include <string_view>
#include <unordered_set>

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

    static bool Contains(const std::vector<VoidcordSection>& sections, uintptr_t base,
                         uintptr_t addr, size_t size, bool code) {
        for (const VoidcordSection& section : sections) {
            if (section.Executable == code && size <= section.Size &&
                addr - (base + section.Rva) <= section.Size - size) return true;
        }
        return false;
    }

    bool Resolve() {
        const uintptr_t base = voidcord::HostBase();
        std::vector<VoidcordSection> sections = voidcord::Sections();
        std::erase_if(sections, [](VoidcordSection section) { return section.Writable; });
        std::array<std::unordered_set<uintptr_t>, 2> anchors;
        for (const VoidcordSection& s : sections) {
            if (s.Executable || s.Size < sizeof(ActionTable)) continue;
            for (size_t i = 0; i <= s.Size - sizeof(ActionTable); i += alignof(ActionTable)) {
                const ActionTable* table = reinterpret_cast<const ActionTable*>(voidcord::Ptr(s.Rva) + i);
                if (table->drop || table->size || table->alignment != 1 ||
                    !Contains(sections, base, table->name, 13, true) || !Contains(sections, base, table->clone, 1, true) ||
                    !Contains(sections, base, table->typeId, 1, true) || !Contains(sections, base, table->equals, 1, true)) continue;
                // name() returns the string slice via LEA RAX, MOV EDX, RET.
                const uint8_t* code = reinterpret_cast<const uint8_t*>(table->name);
                if (memcmp(code, "\x48\x8d\x05", 3) || code[7] != 0xba || code[12] != 0xc3) continue;
                const std::optional<VoidcordDecodedInsn> lea = voidcord::DecodeOne(static_cast<uint32_t>(table->name - voidcord::HostBase()), 7);
                if (!lea || !lea->HasTarget) continue;
                uint32_t len;
                memcpy(&len, code + 8, sizeof(len));
                if (!Contains(sections, base, base + lea->TargetRva, len, false)) continue;
                const std::string_view name(reinterpret_cast<const char*>(voidcord::Ptr(lea->TargetRva)), len);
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
        for (const VoidcordSection& s : sections) {
            if (!s.Executable || s.Size < 17) continue;
            const uint8_t* code = voidcord::Ptr(s.Rva);
            for (uint32_t i = 0; i <= s.Size - 17; ++i) {
                const uint8_t* p = code + i;
                if (*p != 0x4c || memcmp(p, "\x4c\x8d\x05", 3) ||
                    memcmp(p + 7, "\xba\x01\x00\x00\x00\xe8", 6)) continue;
                const std::vector<VoidcordDecodedInsn> insns = voidcord::DecodeRange(s.Rva + i, s.Rva + i + 17);
                if (insns.size() != 3 || !insns.front().HasTarget || !insns.back().HasTarget ||
                    !voidcord::FindFunctionExact(insns.back().TargetRva)) continue;
                for (size_t j = 0; j < anchors.size(); ++j) {
                    if (!anchors[j].contains(voidcord::HostBase() + insns.front().TargetRva)) continue;
                    if (targets[j] && targets[j] != insns.back().TargetRva) return false;
                    targets[j] = insns.back().TargetRva;
                }
            }
        }
        if (!targets[0] || targets[0] != targets[1]) return false;
        dispatch = reinterpret_cast<Dispatch>(voidcord::Ptr(targets[0]));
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

#endif /* VOIDCORD_NATIVE_TITLEBAR_ACTIONS_HPP */
