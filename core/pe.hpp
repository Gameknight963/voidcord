#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace voidcord::pe {

struct Section {
    std::uint32_t rva = 0;
    std::uint32_t size = 0;
    const std::uint8_t* data = nullptr;
    bool executable = false;
    bool writable = false;
};

struct FunctionRange {
    std::uint32_t begin_rva = 0;
    std::uint32_t end_rva = 0;

    [[nodiscard]] std::uint32_t size() const noexcept {
        return end_rva - begin_rva;
    }
};

class Image {
public:
    static std::optional<Image> from_current_exe();

    [[nodiscard]] std::uintptr_t base() const noexcept { return base_; }
    [[nodiscard]] const std::vector<Section>& sections() const noexcept { return sections_; }
    [[nodiscard]] const std::vector<FunctionRange>& functions() const noexcept { return functions_; }

    [[nodiscard]] std::uint8_t* ptr(std::uint32_t rva) const noexcept {
        return reinterpret_cast<std::uint8_t*>(base_ + rva);
    }

    [[nodiscard]] std::optional<FunctionRange> find_function(std::uint32_t rva) const noexcept;
    [[nodiscard]] std::optional<FunctionRange> find_function_exact(std::uint32_t begin_rva) const noexcept;
    [[nodiscard]] std::vector<std::uint32_t> find_data(std::string_view needle) const;

private:
    std::uintptr_t base_ = 0;
    std::vector<Section> sections_;
    std::vector<FunctionRange> functions_;
};

} // namespace voidcord::pe
