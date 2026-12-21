#include "settings.hpp"

#include "log.hpp"

#include <Windows.h>

#include <algorithm>
#include <atomic>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <mutex>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace voidcord::Settings {
namespace {

namespace fs = std::filesystem;

struct SettingSchema {
    VoidcordSettingType Type = VOIDCORD_SETTING_STRING;
    std::string Key;
    std::string Label;
    std::string Description;
    std::string DefaultValue;
    std::int64_t IntMin = 0;
    std::int64_t IntMax = 0;
    std::vector<std::string> Choices;
    std::string VisibleWhenKey;
    std::string VisibleWhenValue;
};

struct PluginSettingsStore {
    bool Loaded = false;
    std::unordered_map<std::string, std::string> Values;
    std::vector<SettingSchema> Schema;
};

std::mutex g_mutex;
fs::path g_rootDir;
std::unordered_map<std::string, PluginSettingsStore> g_stores;

struct Subscription {
    std::uint32_t owner;
    std::string plugin;
    VoidcordSettingChangedFn callback;
    void* userData;
};
// Unloading waits for callbacks in progress. A callback may read settings
// or change another key without holding the store lock.
std::recursive_mutex g_callbackMutex;
std::vector<Subscription> g_subscriptions;

void Notify(const std::string& plugin, const std::string& key) {
    std::lock_guard lock(g_callbackMutex);
    for (const auto& sub : g_subscriptions) {
        if (sub.plugin == plugin) sub.callback(key.c_str(), sub.userData);
    }
}

std::atomic<bool> g_watcherStop{ false };
HANDLE g_watcherThread = nullptr;

const char* SettingTypeToString(VoidcordSettingType type) {
    switch (type) {
    case VOIDCORD_SETTING_BOOL:   return "bool";
    case VOIDCORD_SETTING_INT:    return "int";
    case VOIDCORD_SETTING_STRING: return "string";
    case VOIDCORD_SETTING_CHOICE: return "choice";
    case VOIDCORD_SETTING_ENUM:   return "enum";
    case VOIDCORD_SETTING_UINT32: return "uint32";
    case VOIDCORD_SETTING_RGBA:   return "rgba";
    default:                      return "string";
    }
}

fs::path PluginDataDirLocked(const std::string& pluginName) {
    return g_rootDir / L"data" / pluginName;
}

bool LoadValuesFromDiskLocked(const std::string& pluginName, PluginSettingsStore& store) {
    const fs::path cfgPath = PluginDataDirLocked(pluginName) / L"settings.cfg";
    std::ifstream in(cfgPath);
    if (!in.is_open()) {
        store.Loaded = true;
        return false;
    }

    decltype(store.Values) values;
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
        const std::string key = line.substr(0, eq);
        const std::string val = line.substr(eq + 1);
        values[key] = val;
    }
    if (in.bad()) return false;
    for (const auto& def : store.Schema) values.try_emplace(def.Key, def.DefaultValue);
    store.Values = std::move(values);
    store.Loaded = true;
    return true;
}

bool SaveValuesToDiskLocked(const std::string& pluginName, const PluginSettingsStore& store) {
    if (g_rootDir.empty()) {
        return false;
    }

    const fs::path dir = PluginDataDirLocked(pluginName);
    std::error_code ec;
    fs::create_directories(dir, ec);

    const fs::path tmpPath = dir / L"settings.cfg.tmp";
    const fs::path finalPath = dir / L"settings.cfg";

    {
        std::ofstream out(tmpPath, std::ios::out | std::ios::trunc);
        if (!out.is_open()) {
            Log::Writef("settings: failed to write %s\\settings.cfg.tmp", pluginName.c_str());
            return false;
        }

        std::vector<std::pair<std::string, std::string>> sorted(store.Values.begin(), store.Values.end());
        std::sort(sorted.begin(), sorted.end(),
            [](const std::pair<std::string, std::string>& a, const std::pair<std::string, std::string>& b) {
                return a.first < b.first;
            });

        for (const std::pair<std::string, std::string>& item : sorted) {
            out << item.first << '=' << item.second << '\n';
        }
    }

    return MoveFileExW(tmpPath.c_str(), finalPath.c_str(), MOVEFILE_REPLACE_EXISTING) != 0;
}

void SaveSchemaToDiskLocked(const std::string& pluginName, const PluginSettingsStore& store) {
    if (g_rootDir.empty()) {
        return;
    }

    const fs::path dir = PluginDataDirLocked(pluginName);
    std::error_code ec;
    fs::create_directories(dir, ec);

    const fs::path tmpPath = dir / L"schema.cfg.tmp";
    const fs::path finalPath = dir / L"schema.cfg";

    {
        std::ofstream out(tmpPath, std::ios::out | std::ios::trunc);
        if (!out.is_open()) {
            Log::Writef("settings: failed to write %s\\schema.cfg.tmp", pluginName.c_str());
            return;
        }

        for (std::size_t i = 0; i < store.Schema.size(); ++i) {
            const SettingSchema& s = store.Schema[i];
            if (i > 0) {
                out << '\n';
            }
            out << "setting." << s.Key << ".type=" << SettingTypeToString(s.Type) << '\n';
            out << "setting." << s.Key << ".label=" << (s.Label.empty() ? s.Key : s.Label) << '\n';
            if (!s.Description.empty()) {
                out << "setting." << s.Key << ".description=" << s.Description << '\n';
            }
            out << "setting." << s.Key << ".default=" << s.DefaultValue << '\n';
            if (!s.VisibleWhenKey.empty()) {
                out << "setting." << s.Key << ".visibleWhen=" << s.VisibleWhenKey << '=' << s.VisibleWhenValue << '\n';
            }
            if (s.Type == VOIDCORD_SETTING_INT && (s.IntMin != 0 || s.IntMax != 0)) {
                out << "setting." << s.Key << ".min=" << s.IntMin << '\n';
                out << "setting." << s.Key << ".max=" << s.IntMax << '\n';
            }
            if ((s.Type == VOIDCORD_SETTING_CHOICE || s.Type == VOIDCORD_SETTING_ENUM) && !s.Choices.empty()) {
                out << "setting." << s.Key << ".choices=";
                for (std::size_t c = 0; c < s.Choices.size(); ++c) {
                    if (c > 0) {
                        out << '|';
                    }
                    out << s.Choices[c];
                }
                out << '\n';
            }
        }
    }

    MoveFileExW(tmpPath.c_str(), finalPath.c_str(), MOVEFILE_REPLACE_EXISTING);
}

void ReloadPluginFromDisk(const std::string& pluginName) {
    std::vector<std::string> changed;
    {
        std::lock_guard lock(g_mutex);
        const auto it = g_stores.find(pluginName);
        if (it == g_stores.end()) return;
        const auto previous = it->second.Values;
        if (!LoadValuesFromDiskLocked(pluginName, it->second)) return;
        const auto& current = it->second.Values;
        for (const auto& [key, value] : current) {
            const auto old = previous.find(key);
            if (old == previous.end() || old->second != value) changed.push_back(key);
        }
        for (const auto& [key, value] : previous) {
            if (!current.contains(key)) changed.push_back(key);
        }
    }
    for (const auto& key : changed) Notify(pluginName, key);
}

DWORD WINAPI SettingsWatcherProc(LPVOID) {
    fs::path dataDir;
    {
        std::lock_guard<std::mutex> lock(g_mutex);
        dataDir = g_rootDir / L"data";
    }

    std::error_code ec;
    fs::create_directories(dataDir, ec);

    const HANDLE dirHandle = CreateFileW(
        dataDir.c_str(),
        FILE_LIST_DIRECTORY,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS,
        nullptr);
    if (dirHandle == INVALID_HANDLE_VALUE) {
        Log::Writef("settings: failed to open data dir for watching (err=%lu)", GetLastError());
        return 0;
    }

    alignas(DWORD) std::uint8_t buffer[4096];
    DWORD bytesReturned = 0;

    while (!g_watcherStop.load(std::memory_order_relaxed)) {
        const BOOL ok = ReadDirectoryChangesW(
            dirHandle,
            buffer,
            sizeof(buffer),
            TRUE,
            FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_SIZE,
            &bytesReturned,
            nullptr,
            nullptr);
        if (!ok || bytesReturned == 0) {
            break;
        }

        std::vector<std::string> pluginsToReload;
        std::size_t offset = 0;
        while (true) {
            const FILE_NOTIFY_INFORMATION* info =
                reinterpret_cast<const FILE_NOTIFY_INFORMATION*>(buffer + offset);
            const std::wstring relPath(info->FileName, info->FileNameLength / sizeof(wchar_t));
            const fs::path p(relPath);
            if (_wcsicmp(p.filename().c_str(), L"settings.cfg") == 0) {
                const fs::path parent = p.parent_path();
                if (!parent.empty()) {
                    const std::string pluginName = parent.filename().string();
                    if (std::find(pluginsToReload.begin(), pluginsToReload.end(), pluginName) ==
                        pluginsToReload.end()) {
                        pluginsToReload.push_back(pluginName);
                    }
                }
            }
            if (info->NextEntryOffset == 0) {
                break;
            }
            offset += info->NextEntryOffset;
        }

        if (!pluginsToReload.empty()) {
            Sleep(25);
            for (const std::string& pluginName : pluginsToReload) {
                ReloadPluginFromDisk(pluginName);
            }
        }
    }

    CloseHandle(dirHandle);
    return 0;
}

} // namespace

void Init(const std::filesystem::path& rootDir) {
    std::lock_guard<std::mutex> lock(g_mutex);
    g_rootDir = rootDir;
}

void StartWatcher() {
    if (g_watcherThread != nullptr) {
        return;
    }
    g_watcherStop.store(false, std::memory_order_relaxed);
    g_watcherThread = CreateThread(nullptr, 0, &SettingsWatcherProc, nullptr, 0, nullptr);
}

void StopWatcher() {
    g_watcherStop.store(true, std::memory_order_relaxed);
}

bool Define(const char* pluginName, const VoidcordSettingDef& def) {
    if (pluginName == nullptr || pluginName[0] == '\0' ||
        def.Key == nullptr || def.Key[0] == '\0' ||
        def.StructSize < offsetof(VoidcordSettingDef, VisibleWhenKey)) {
        return false;
    }

    std::lock_guard<std::mutex> lock(g_mutex);
    const std::string plugin(pluginName);
    PluginSettingsStore& store = g_stores[plugin];
    if (!store.Loaded) {
        LoadValuesFromDiskLocked(plugin, store);
    }

    SettingSchema schema{};
    schema.Type = def.Type;
    schema.Key = def.Key;
    schema.Label = (def.Label != nullptr) ? def.Label : def.Key;
    schema.Description = (def.Description != nullptr) ? def.Description : "";
    schema.DefaultValue = (def.DefaultValue != nullptr) ? def.DefaultValue : "";
    schema.IntMin = def.IntMin;
    schema.IntMax = def.IntMax;
    if (def.StructSize >= sizeof(VoidcordSettingDef) && def.VisibleWhenKey && def.VisibleWhenValue) {
        schema.VisibleWhenKey = def.VisibleWhenKey;
        schema.VisibleWhenValue = def.VisibleWhenValue;
    }
    if (def.Choices != nullptr && def.ChoiceCount > 0) {
        schema.Choices.reserve(def.ChoiceCount);
        for (std::size_t i = 0; i < def.ChoiceCount; ++i) {
            if (def.Choices[i] != nullptr) {
                schema.Choices.emplace_back(def.Choices[i]);
            }
        }
    }

    // Update existing schema entry if re-defined (e.g. after hot-reload), else append.
    bool replaced = false;
    for (SettingSchema& existing : store.Schema) {
        if (existing.Key == schema.Key) {
            existing = schema;
            replaced = true;
            break;
        }
    }
    if (!replaced) {
        store.Schema.push_back(schema);
    }

    // Seed default value into settings.cfg if missing.
    if (store.Values.find(schema.Key) == store.Values.end()) {
        store.Values[schema.Key] = schema.DefaultValue;
        SaveValuesToDiskLocked(plugin, store);
    }

    SaveSchemaToDiskLocked(plugin, store);
    return true;
}

bool GetBool(const char* pluginName, const char* key, bool defaultVal) {
    if (pluginName == nullptr || key == nullptr) {
        return defaultVal;
    }

    std::lock_guard<std::mutex> lock(g_mutex);
    const std::string plugin(pluginName);
    PluginSettingsStore& store = g_stores[plugin];
    if (!store.Loaded) {
        LoadValuesFromDiskLocked(plugin, store);
    }

    const std::unordered_map<std::string, std::string>::const_iterator it = store.Values.find(key);
    if (it == store.Values.end()) {
        return defaultVal;
    }
    const std::string& val = it->second;
    return val != "0" && val != "false" && val != "FALSE";
}

std::int64_t GetInt(const char* pluginName, const char* key, std::int64_t defaultVal) {
    if (pluginName == nullptr || key == nullptr) {
        return defaultVal;
    }

    std::lock_guard<std::mutex> lock(g_mutex);
    const std::string plugin(pluginName);
    PluginSettingsStore& store = g_stores[plugin];
    if (!store.Loaded) {
        LoadValuesFromDiskLocked(plugin, store);
    }

    const std::unordered_map<std::string, std::string>::const_iterator it = store.Values.find(key);
    if (it == store.Values.end() || it->second.empty()) {
        return defaultVal;
    }

    char* endPtr = nullptr;
    const long long parsed = std::strtoll(it->second.c_str(), &endPtr, 10);
    if (endPtr == it->second.c_str()) {
        return defaultVal;
    }
    return static_cast<std::int64_t>(parsed);
}

std::size_t GetString(const char* pluginName, const char* key, char* outBuf, std::size_t outBufSize) {
    if (pluginName == nullptr || key == nullptr) {
        return 0;
    }

    std::lock_guard<std::mutex> lock(g_mutex);
    const std::string plugin(pluginName);
    PluginSettingsStore& store = g_stores[plugin];
    if (!store.Loaded) {
        LoadValuesFromDiskLocked(plugin, store);
    }

    const std::unordered_map<std::string, std::string>::const_iterator it = store.Values.find(key);
    if (it == store.Values.end()) {
        return 0;
    }

    const std::string& val = it->second;
    if (outBuf != nullptr && outBufSize > val.size()) {
        std::memcpy(outBuf, val.c_str(), val.size() + 1);
    }
    return val.size();
}

bool Set(const char* pluginName, const char* key, const char* value) {
    if (pluginName == nullptr || pluginName[0] == '\0' ||
        key == nullptr || key[0] == '\0' || value == nullptr) {
        return false;
    }

    std::unique_lock lock(g_mutex);
    const std::string plugin(pluginName);
    PluginSettingsStore& store = g_stores[plugin];
    if (!store.Loaded) {
        LoadValuesFromDiskLocked(plugin, store);
    }

    auto [entry, added] = store.Values.try_emplace(key);
    if (!added && entry->second == value) return true;
    std::string previous = std::exchange(entry->second, value);
    if (!SaveValuesToDiskLocked(plugin, store)) {
        if (added) store.Values.erase(entry);
        else entry->second = std::move(previous);
        return false;
    }
    lock.unlock();
    Notify(plugin, key);
    return true;
}

bool Subscribe(std::uint32_t owner, const char* pluginName, VoidcordSettingChangedFn callback, void* userData) {
    if (!owner || !pluginName || !*pluginName || !callback) return false;
    std::lock_guard lock(g_callbackMutex);
    g_subscriptions.push_back({owner, pluginName, callback, userData});
    return true;
}

void UnregisterByOwner(std::uint32_t owner) {
    std::lock_guard lock(g_callbackMutex);
    std::erase_if(g_subscriptions, [owner](const auto& sub) { return sub.owner == owner; });
}

} // namespace voidcord::Settings
