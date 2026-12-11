#include "gate.hpp"

#include "log.hpp"
#include "patch.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <optional>
#include <vector>

namespace voidcord::gate {

namespace {

constexpr std::string_view kGateBlockedLiteral = "desktop_access_gate_blocked";
constexpr std::uint32_t kLiteralReach = 512;
constexpr std::uint32_t kMaxStubSize = 64;

// mov al, 2; ret
constexpr std::array<std::uint8_t, 3> kReturnNoGate = {0xB0, 0x02, 0xC3};

struct CallSite {
    std::uint32_t site_rva = 0;
    std::uint32_t target_rva = 0;
};

std::int32_t read_i32(const std::uint8_t* p) {
    std::int32_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

// Finds the unique .pdata function that loads the string literal containing `needle`.
std::optional<pe::FunctionRange> find_gate_page(const pe::Image& image) {
    const std::vector<std::uint32_t> str_hits = image.find_data(kGateBlockedLiteral);
    if (str_hits.empty()) {
        log::write("gate: literal 'desktop_access_gate_blocked' not found");
        return std::nullopt;
    }

    std::vector<pe::FunctionRange> pages;
    for (const std::uint32_t str_rva : str_hits) {
        const std::uint32_t lo = str_rva > kLiteralReach ? str_rva - kLiteralReach : 0;
        const std::uint32_t hi = str_rva;

        std::uint32_t best_target = 0;
        bool has_best = false;
        std::vector<std::uint32_t> best_sites;

        for (const pe::Section& sec : image.sections()) {
            if (!sec.executable || sec.size < 7) {
                continue;
            }
            const std::uint8_t* bytes = sec.data;
            const std::uint32_t limit = sec.size - 6;
            for (std::uint32_t i = 1; i < limit; ++i) {
                if (bytes[i] != 0x8D) {
                    continue;
                }
                const std::uint8_t rex = bytes[i - 1];
                const std::uint8_t modrm = bytes[i + 1];
                if ((rex != 0x48 && rex != 0x4C) || (modrm & 0xC7) != 0x05) {
                    continue;
                }
                const std::uint32_t site_rva = sec.rva + (i - 1);
                const std::int64_t target =
                    static_cast<std::int64_t>(site_rva) + 7 + read_i32(bytes + i + 2);
                if (target < lo || target > hi) {
                    continue;
                }
                const std::uint32_t target_rva = static_cast<std::uint32_t>(target);
                if (!has_best || target_rva > best_target) {
                    has_best = true;
                    best_target = target_rva;
                    best_sites.clear();
                    best_sites.push_back(site_rva);
                } else if (target_rva == best_target) {
                    best_sites.push_back(site_rva);
                }
            }
        }

        for (const std::uint32_t site_rva : best_sites) {
            const std::optional<pe::FunctionRange> fn = image.find_function(site_rva);
            if (fn.has_value()) {
                pages.push_back(*fn);
            }
        }
    }

    std::sort(pages.begin(), pages.end(),
        [](const pe::FunctionRange& a, const pe::FunctionRange& b) {
            return a.begin_rva < b.begin_rva;
        });
    pages.erase(std::unique(pages.begin(), pages.end(),
        [](const pe::FunctionRange& a, const pe::FunctionRange& b) {
            return a.begin_rva == b.begin_rva;
        }), pages.end());

    if (pages.size() != 1) {
        log::writef("gate: expected 1 page function, matched %zu", pages.size());
        return std::nullopt;
    }
    return pages[0];
}

// Collects direct `call rel32` (0xE8) instructions in `fn` whose targets are valid .pdata function starts.
std::vector<CallSite> find_direct_calls(const pe::Image& image, const pe::FunctionRange& fn) {
    std::vector<CallSite> calls;
    if (fn.size() < 5) {
        return calls;
    }
    const std::uint8_t* code = image.ptr(fn.begin_rva);
    const std::uint32_t limit = fn.size() - 4;
    for (std::uint32_t i = 0; i < limit; ++i) {
        if (code[i] != 0xE8) {
            continue;
        }
        const std::uint32_t site_rva = fn.begin_rva + i;
        const std::int64_t target =
            static_cast<std::int64_t>(site_rva) + 5 + read_i32(code + i + 1);
        if (target <= 0 || target > 0xFFFFFFFFLL) {
            continue;
        }
        const std::uint32_t target_rva = static_cast<std::uint32_t>(target);
        if (image.find_function_exact(target_rva).has_value()) {
            calls.push_back(CallSite{.site_rva = site_rva, .target_rva = target_rva});
        }
    }
    return calls;
}

std::optional<std::uint32_t> locate_reader(const pe::Image& image, const pe::FunctionRange& page) {
    const std::vector<CallSite> calls = find_direct_calls(image, page);

    // Pattern 1 (non-inlined stub): adjacent calls (A, B) where A is <= 64 bytes and A's first call is B.
    std::vector<std::uint32_t> candidates;
    for (std::size_t i = 0; i + 1 < calls.size(); ++i) {
        const std::optional<pe::FunctionRange> stub = image.find_function_exact(calls[i].target_rva);
        if (!stub || stub->size() > kMaxStubSize) {
            continue;
        }
        const std::vector<CallSite> stub_calls = find_direct_calls(image, *stub);
        if (!stub_calls.empty() && stub_calls[0].target_rva == calls[i + 1].target_rva) {
            candidates.push_back(calls[i + 1].target_rva);
        }
    }

    std::sort(candidates.begin(), candidates.end());
    candidates.erase(std::unique(candidates.begin(), candidates.end()), candidates.end());
    if (candidates.size() == 1) {
        return candidates[0];
    }

    // Pattern 2 (inlined check): `call target` immediately followed by `cmp al, 2` (3C 02) or `nop; cmp al, 2`.
    candidates.clear();
    for (const CallSite& c : calls) {
        const std::uint32_t after = c.site_rva + 5;
        if (after + 2 > page.end_rva) {
            continue;
        }
        const std::uint8_t* next = image.ptr(after);
        const bool direct_cmp = (next[0] == 0x3C && next[1] == 0x02);
        const bool nop_cmp = (after + 3 <= page.end_rva &&
            next[0] == 0x90 && next[1] == 0x3C && next[2] == 0x02);
        if (direct_cmp || nop_cmp) {
            candidates.push_back(c.target_rva);
        }
    }

    std::sort(candidates.begin(), candidates.end());
    candidates.erase(std::unique(candidates.begin(), candidates.end()), candidates.end());
    if (candidates.size() == 1) {
        return candidates[0];
    }

    log::writef("gate: expected 1 reader candidate, matched %zu", candidates.size());
    return std::nullopt;
}

} // namespace

bool open(const pe::Image& image) {
    const std::optional<pe::FunctionRange> page = find_gate_page(image);
    if (!page) {
        return false;
    }
    log::writef("gate: page function at RVA 0x%X..0x%X (%u bytes)",
        page->begin_rva, page->end_rva, page->size());

    const std::optional<std::uint32_t> reader_rva = locate_reader(image, *page);
    if (!reader_rva) {
        return false;
    }

    std::uint8_t* target = image.ptr(*reader_rva);
    log::writef("gate: reader at RVA 0x%X (orig bytes: %02X %02X %02X)",
        *reader_rva, target[0], target[1], target[2]);

    if (!patch::write_code(target, kReturnNoGate)) {
        log::writef("gate: VirtualProtect/write failed (err=%lu)", GetLastError());
        return false;
    }

    log::write("gate: patched with 'mov al, 2; ret' (open)");
    return true;
}

} // namespace voidcord::gate
