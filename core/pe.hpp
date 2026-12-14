#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace voidcord::Pe {

struct Section {
    std::uint32_t Rva = 0;
    std::uint32_t Size = 0;
    const std::uint8_t* Data = nullptr;
    bool Executable = false;
    bool Writable = false;
};

struct FunctionRange {
    std::uint32_t BeginRva = 0;
    std::uint32_t EndRva = 0;

    [[nodiscard]] std::uint32_t Size() const noexcept {
        return EndRva - BeginRva;
    }
};

class Image {
public:
    static std::optional<Image> FromCurrentExe();

    [[nodiscard]] std::uintptr_t Base() const noexcept { return base_; }
    [[nodiscard]] const std::vector<Section>& Sections() const noexcept { return sections_; }
    [[nodiscard]] const std::vector<FunctionRange>& Functions() const noexcept { return functions_; }
    [[nodiscard]] const std::string& BuildFingerprint() const noexcept { return fingerprint_; }

    [[nodiscard]] std::uint8_t* Ptr(std::uint32_t rva) const noexcept {
        return reinterpret_cast<std::uint8_t*>(base_ + rva);
    }

    [[nodiscard]] bool IsExecutableRva(std::uint32_t rva) const noexcept;
    [[nodiscard]] std::optional<FunctionRange> FindFunction(std::uint32_t rva) const noexcept;
    [[nodiscard]] std::optional<FunctionRange> FindFunctionExact(std::uint32_t beginRva) const noexcept;
    [[nodiscard]] std::vector<std::uint32_t> FindData(std::string_view needle) const;

private:
    std::uintptr_t base_ = 0;
    std::vector<Section> sections_;
    std::vector<FunctionRange> functions_;
    std::string fingerprint_;
};

} // namespace voidcord::Pe
