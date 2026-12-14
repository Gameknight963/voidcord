#include "pe.hpp"

#include <Windows.h>
#include <algorithm>
#include <cstdio>
#include <cstring>

namespace voidcord::Pe {

namespace {

struct CvInfoPdb70 {
    DWORD CvSignature;
    GUID Signature;
    DWORD Age;
};

constexpr DWORD CvSignatureRsds = 0x53445352; // "RSDS"

std::string ComputeFingerprint(std::uintptr_t base, const IMAGE_NT_HEADERS64* nt) {
    const IMAGE_DATA_DIRECTORY& dbg = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG];
    if (dbg.VirtualAddress != 0 && dbg.Size >= sizeof(IMAGE_DEBUG_DIRECTORY)) {
        const IMAGE_DEBUG_DIRECTORY* entries =
            reinterpret_cast<const IMAGE_DEBUG_DIRECTORY*>(base + dbg.VirtualAddress);
        const std::size_t count = dbg.Size / sizeof(IMAGE_DEBUG_DIRECTORY);
        for (std::size_t i = 0; i < count; ++i) {
            const IMAGE_DEBUG_DIRECTORY& d = entries[i];
            if (d.Type == IMAGE_DEBUG_TYPE_CODEVIEW &&
                d.AddressOfRawData != 0 &&
                d.SizeOfData >= sizeof(CvInfoPdb70)) {
                const CvInfoPdb70* cv =
                    reinterpret_cast<const CvInfoPdb70*>(base + d.AddressOfRawData);
                if (cv->CvSignature == CvSignatureRsds) {
                    const GUID& g = cv->Signature;
                    char buf[96]{};
                    std::snprintf(buf, sizeof(buf),
                        "%08lX%04X%04X%02X%02X%02X%02X%02X%02X%02X%02X_%lu_%lX",
                        g.Data1, g.Data2, g.Data3,
                        g.Data4[0], g.Data4[1], g.Data4[2], g.Data4[3],
                        g.Data4[4], g.Data4[5], g.Data4[6], g.Data4[7],
                        cv->Age,
                        nt->OptionalHeader.SizeOfImage);
                    return std::string(buf);
                }
            }
        }
    }

    char buf[64]{};
    std::snprintf(buf, sizeof(buf), "%08lX_%08lX",
        nt->FileHeader.TimeDateStamp,
        nt->OptionalHeader.SizeOfImage);
    return std::string(buf);
}

} // namespace

std::optional<Image> Image::FromCurrentExe() {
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
    img.fingerprint_ = ComputeFingerprint(base, nt);

    const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    const WORD numSections = nt->FileHeader.NumberOfSections;
    img.sections_.reserve(numSections);
    for (WORD i = 0; i < numSections; ++i) {
        const IMAGE_SECTION_HEADER& s = sec[i];
        const std::uint32_t size = s.Misc.VirtualSize;
        if (size == 0 || (s.Characteristics & IMAGE_SCN_MEM_READ) == 0) {
            continue;
        }
        img.sections_.push_back(Section{
            .Rva = s.VirtualAddress,
            .Size = size,
            .Data = reinterpret_cast<const std::uint8_t*>(base + s.VirtualAddress),
            .Executable = (s.Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0,
            .Writable = (s.Characteristics & IMAGE_SCN_MEM_WRITE) != 0,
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
                    .BeginRva = e.BeginAddress,
                    .EndRva = e.EndAddress,
                });
            }
        }
        std::sort(img.functions_.begin(), img.functions_.end(),
            [](const FunctionRange& a, const FunctionRange& b) {
                return a.BeginRva < b.BeginRva;
            });
    }

    return img;
}

bool Image::IsExecutableRva(std::uint32_t rva) const noexcept {
    for (const Section& sec : sections_) {
        if (sec.Executable && rva >= sec.Rva && rva < sec.Rva + sec.Size) {
            return true;
        }
    }
    return false;
}

std::optional<FunctionRange> Image::FindFunction(std::uint32_t rva) const noexcept {
    std::vector<FunctionRange>::const_iterator it = std::upper_bound(
        functions_.begin(), functions_.end(), rva,
        [](std::uint32_t addr, const FunctionRange& fn) {
            return addr < fn.BeginRva;
        });
    if (it == functions_.begin()) {
        return std::nullopt;
    }
    --it;
    if (rva < it->EndRva) {
        return *it;
    }
    return std::nullopt;
}

std::optional<FunctionRange> Image::FindFunctionExact(std::uint32_t beginRva) const noexcept {
    std::vector<FunctionRange>::const_iterator it = std::lower_bound(
        functions_.begin(), functions_.end(), beginRva,
        [](const FunctionRange& fn, std::uint32_t addr) {
            return fn.BeginRva < addr;
        });
    if (it != functions_.end() && it->BeginRva == beginRva) {
        return *it;
    }
    return std::nullopt;
}

std::vector<std::uint32_t> Image::FindData(std::string_view needle) const {
    std::vector<std::uint32_t> hits;
    if (needle.empty()) {
        return hits;
    }

    const std::uint8_t first = static_cast<std::uint8_t>(needle[0]);
    for (const Section& sec : sections_) {
        if (sec.Executable || sec.Size < needle.size()) {
            continue;
        }
        const std::uint8_t* cur = sec.Data;
        const std::uint8_t* end = sec.Data + sec.Size - needle.size() + 1;
        while (cur < end) {
            const void* found = std::memchr(cur, first, static_cast<std::size_t>(end - cur));
            if (!found) {
                break;
            }
            const std::uint8_t* pos = static_cast<const std::uint8_t*>(found);
            if (std::memcmp(pos, needle.data(), needle.size()) == 0) {
                hits.push_back(sec.Rva + static_cast<std::uint32_t>(pos - sec.Data));
            }
            cur = pos + 1;
        }
    }
    return hits;
}

} // namespace voidcord::Pe
