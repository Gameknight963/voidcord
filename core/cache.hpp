#pragma once

#include <Windows.h>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>

#include "pe.hpp"

namespace voidcord {

class Cache {
public:
    void Load(HMODULE selfModule, const Pe::Image& image);
    void Save() const;

    std::optional<std::uint32_t> Resolve(
        const Pe::Image& image,
        std::string_view key,
        std::uint32_t version,
        const std::function<std::optional<std::uint32_t>()>& locate);

private:
    std::filesystem::path filePath_;
    std::string fingerprint_;
    std::unordered_map<std::string, std::uint32_t> entries_;
    bool dirty_ = false;
};

} // namespace voidcord
