#include "cache.hpp"

#include "log.hpp"

#include <charconv>
#include <cstdio>
#include <fstream>
#include <vector>
#include <algorithm>

namespace voidcord {

namespace {

std::string MakeVersionedKey(std::string_view key, std::uint32_t version) {
    std::string out(key);
    out.push_back('@');
    out.append(std::to_string(version));
    return out;
}

std::optional<std::uint32_t> ParseHexU32(std::string_view text) {
    if (text.size() >= 2 && text[0] == '0' && (text[1] == 'x' || text[1] == 'X')) {
        text.remove_prefix(2);
    }
    if (text.empty()) {
        return std::nullopt;
    }
    std::uint32_t value = 0;
    const std::from_chars_result res =
        std::from_chars(text.data(), text.data() + text.size(), value, 16);
    if (res.ec != std::errc{} || res.ptr != text.data() + text.size()) {
        return std::nullopt;
    }
    return value;
}

} // namespace

void Cache::Load(HMODULE selfModule, const Pe::Image& image) {
    entries_.clear();
    dirty_ = false;
    fingerprint_ = image.BuildFingerprint();

    wchar_t pathBuf[MAX_PATH]{};
    const DWORD len = GetModuleFileNameW(selfModule, pathBuf, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) {
        return;
    }

    filePath_ = std::filesystem::path(pathBuf);
    filePath_.replace_filename(L"voidcord.cache");

    std::ifstream in(filePath_);
    if (!in.is_open()) {
        return;
    }

    std::string savedFingerprint;
    std::unordered_map<std::string, std::uint32_t> loaded;

    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        if (line.empty() || line[0] == '#') {
            continue;
        }
        const std::size_t eq = line.find('=');
        if (eq == std::string::npos || eq == 0) {
            continue;
        }
        const std::string_view k(line.data(), eq);
        const std::string_view v(line.data() + eq + 1, line.size() - eq - 1);
        if (k == "fingerprint") {
            savedFingerprint.assign(v);
            continue;
        }
        const std::optional<std::uint32_t> rva = ParseHexU32(v);
        if (rva.has_value()) {
            loaded.emplace(std::string(k), *rva);
        }
    }

    if (savedFingerprint != fingerprint_) {
        Log::Writef("cache: build fingerprint changed (%s -> %s), invalidating",
            savedFingerprint.empty() ? "none" : savedFingerprint.c_str(),
            fingerprint_.c_str());
        dirty_ = true;
        return;
    }

    entries_ = std::move(loaded);
    Log::Writef("cache: loaded %zu cached RVA(s) for %s", entries_.size(), fingerprint_.c_str());
}

void Cache::Save() const {
    if (!dirty_ || filePath_.empty()) {
        return;
    }

    std::ofstream out(filePath_, std::ios::out | std::ios::trunc);
    if (!out.is_open()) {
        Log::Write("cache: failed to write voidcord.cache");
        return;
    }

    out << "fingerprint=" << fingerprint_ << '\n';

    std::vector<std::pair<std::string, std::uint32_t>> sorted(entries_.begin(), entries_.end());
    std::sort(sorted.begin(), sorted.end(),
        [](const std::pair<std::string, std::uint32_t>& a,
           const std::pair<std::string, std::uint32_t>& b) {
            return a.first < b.first;
        });

    char hexBuf[32]{};
    for (const std::pair<std::string, std::uint32_t>& item : sorted) {
        std::snprintf(hexBuf, sizeof(hexBuf), "0x%X", item.second);
        out << item.first << '=' << hexBuf << '\n';
    }
    Log::Writef("cache: saved %zu RVA(s) to voidcord.cache", sorted.size());
}

std::optional<std::uint32_t> Cache::Resolve(
    const Pe::Image& image,
    std::string_view key,
    std::uint32_t version,
    const std::function<std::optional<std::uint32_t>()>& locate) {

    const std::string versionedKey = MakeVersionedKey(key, version);
    const std::unordered_map<std::string, std::uint32_t>::const_iterator it =
        entries_.find(versionedKey);
    if (it != entries_.end()) {
        if (image.IsExecutableRva(it->second)) {
            Log::Writef("cache: hit %s = 0x%X", versionedKey.c_str(), it->second);
            return it->second;
        }
        Log::Writef("cache: ignoring invalid cached RVA 0x%X for %s", it->second, versionedKey.c_str());
    }

    const std::optional<std::uint32_t> found = locate();
    if (found.has_value()) {
        entries_[versionedKey] = *found;
        dirty_ = true;
    }
    return found;
}

} // namespace voidcord
