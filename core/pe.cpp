#include "pe.hpp"

#include <Windows.h>
#include <algorithm>
#include <cstring>

namespace voidcord::pe {

std::optional<Image> Image::from_current_exe() {
    const HMODULE mod = GetModuleHandleW(nullptr);
    if (!mod) {
        return std::nullopt;
    }

    const std::uintptr_t base = reinterpret_cast<std::uintptr_t>(mod);
    const IMAGE_DOS_HEADER* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        return std::nullopt;
    }

    const IMAGE_NT_HEADERS64* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return std::nullopt;
    }

    Image img;
    img.base_ = base;

    const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    const WORD num_sections = nt->FileHeader.NumberOfSections;
    img.sections_.reserve(num_sections);
    for (WORD i = 0; i < num_sections; ++i) {
        const IMAGE_SECTION_HEADER& s = sec[i];
        const std::uint32_t size = s.Misc.VirtualSize;
        if (size == 0 || (s.Characteristics & IMAGE_SCN_MEM_READ) == 0) {
            continue;
        }
        img.sections_.push_back(Section{
            .rva = s.VirtualAddress,
            .size = size,
            .data = reinterpret_cast<const std::uint8_t*>(base + s.VirtualAddress),
            .executable = (s.Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0,
            .writable = (s.Characteristics & IMAGE_SCN_MEM_WRITE) != 0,
        });
    }

    const IMAGE_DATA_DIRECTORY& exc = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    if (exc.VirtualAddress != 0 && exc.Size >= sizeof(RUNTIME_FUNCTION)) {
        const RUNTIME_FUNCTION* entries =
            reinterpret_cast<const RUNTIME_FUNCTION*>(base + exc.VirtualAddress);
        const std::size_t count = exc.Size / sizeof(RUNTIME_FUNCTION);
        img.functions_.reserve(count);
        for (std::size_t i = 0; i < count; ++i) {
            const RUNTIME_FUNCTION& e = entries[i];
            if (e.BeginAddress == 0 && e.EndAddress == 0) {
                break;
            }
            if (e.EndAddress > e.BeginAddress) {
                img.functions_.push_back(FunctionRange{
                    .begin_rva = e.BeginAddress,
                    .end_rva = e.EndAddress,
                });
            }
        }
        std::sort(img.functions_.begin(), img.functions_.end(),
            [](const FunctionRange& a, const FunctionRange& b) {
                return a.begin_rva < b.begin_rva;
            });
    }

    return img;
}

std::optional<FunctionRange> Image::find_function(std::uint32_t rva) const noexcept {
    std::vector<FunctionRange>::const_iterator it = std::upper_bound(
        functions_.begin(), functions_.end(), rva,
        [](std::uint32_t addr, const FunctionRange& fn) {
            return addr < fn.begin_rva;
        });
    if (it == functions_.begin()) {
        return std::nullopt;
    }
    --it;
    if (rva < it->end_rva) {
        return *it;
    }
    return std::nullopt;
}

std::optional<FunctionRange> Image::find_function_exact(std::uint32_t begin_rva) const noexcept {
    std::vector<FunctionRange>::const_iterator it = std::lower_bound(
        functions_.begin(), functions_.end(), begin_rva,
        [](const FunctionRange& fn, std::uint32_t addr) {
            return fn.begin_rva < addr;
        });
    if (it != functions_.end() && it->begin_rva == begin_rva) {
        return *it;
    }
    return std::nullopt;
}

std::vector<std::uint32_t> Image::find_data(std::string_view needle) const {
    std::vector<std::uint32_t> hits;
    if (needle.empty()) {
        return hits;
    }

    const std::uint8_t first = static_cast<std::uint8_t>(needle[0]);
    for (const Section& sec : sections_) {
        if (sec.executable || sec.size < needle.size()) {
            continue;
        }
        const std::uint8_t* cur = sec.data;
        const std::uint8_t* end = sec.data + sec.size - needle.size() + 1;
        while (cur < end) {
            const void* found = std::memchr(cur, first, static_cast<std::size_t>(end - cur));
            if (!found) {
                break;
            }
            const std::uint8_t* pos = static_cast<const std::uint8_t*>(found);
            if (std::memcmp(pos, needle.data(), needle.size()) == 0) {
                hits.push_back(sec.rva + static_cast<std::uint32_t>(pos - sec.data));
            }
            cur = pos + 1;
        }
    }
    return hits;
}

} // namespace voidcord::pe
