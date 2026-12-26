#include "settings.hpp"

#include "log.hpp"
#include "plugins.hpp"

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

std::mutex g_mutex;
fs::path g_rootDir;
// The file watcher starts with an ID. API calls already have the record.
std::unordered_map<std::string, Store*> g_stores;

struct Subscription {
    VoidcordPluginHandle Owner;
    VoidcordSettingChangedFn Callback;
    void* UserData;
};
// Unloading waits for callbacks in progress. A callback may read settings
// or change another key without holding the store lock.
std::recursive_mutex g_callbackMutex;
std::vector<Subscription> g_subscriptions;

void Notify(const std::string& plugin, const std::string& key) {
    std::lock_guard<std::recursive_mutex> lock(g_callbackMutex);
    for (const Subscription& sub : g_subscriptions) {
        if (sub.Owner->Id == plugin)
            sub.Callback(Plugins::GetHostApi(), sub.Owner, key.c_str(), sub.UserData);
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

bool LoadValuesFromDiskLocked(const std::string& pluginName, Store& store) {
    const fs::path cfgPath = PluginDataDirLocked(pluginName) / L"settings.cfg";
    std::ifstream in(cfgPath);
    if (!in.is_open()) {
        return false;
    }

    SettingValues values;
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
    store.Values = std::move(values);
    return true;
}

bool SaveValuesToDiskLocked(const std::string& pluginName, const Store& store) {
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

void SaveSchemaToDiskLocked(const std::string& pluginName, const Store& store) {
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
        std::lock_guard<std::mutex> lock(g_mutex);
        const std::unordered_map<std::string, Store*>::iterator it = g_stores.find(pluginName);
        if (it == g_stores.end()) return;
        const SettingValues previous = it->second->Values;
        if (!LoadValuesFromDiskLocked(pluginName, *it->second)) return;
        const SettingValues& current = it->second->Values;
        for (const SettingValues::value_type& item : current) {
            const SettingValues::const_iterator old = previous.find(item.first);
            if (old == previous.end() || old->second != item.second) changed.push_back(item.first);
        }
        for (const SettingValues::value_type& item : previous) {
            if (!current.contains(item.first)) changed.push_back(item.first);
        }
    }
    for (const std::string& key : changed) Notify(pluginName, key);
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

void Load(VoidcordPluginHandle hPlugin) {
    std::lock_guard<std::mutex> lock(g_mutex);
    LoadValuesFromDiskLocked(hPlugin->Id, hPlugin->Settings);
}

// Persist the complete schema and fill in missing defaults once, after init.
void Publish(VoidcordPluginHandle hPlugin) {
    std::lock_guard<std::mutex> lock(g_mutex);
    Store* store = &hPlugin->Settings;
    g_stores.emplace(hPlugin->Id, store);
    if (store->Schema.empty()) {
        std::error_code ec;
        fs::remove(PluginDataDirLocked(hPlugin->Id) / L"schema.cfg", ec);
        return;
    }
    bool changed = false;
    for (const SettingSchema& setting : store->Schema) {
        changed |= store->Values.try_emplace(setting.Key, setting.DefaultValue).second;
    }
    if (changed) SaveValuesToDiskLocked(hPlugin->Id, *store);
    SaveSchemaToDiskLocked(hPlugin->Id, *store);
}

void Release(VoidcordPluginHandle hPlugin) {
    std::lock_guard<std::mutex> lock(g_mutex);
    g_stores.erase(hPlugin->Id);
}

bool Define(VoidcordPluginHandle hPlugin, const VoidcordSettingDef* def) {
    if (!def || !def->Key || !*def->Key) return false;

    std::lock_guard<std::mutex> lock(g_mutex);
    Store* store = &hPlugin->Settings;
    SettingSchema schema{};
    schema.Type = def->Type;
    schema.Key = def->Key;
    schema.Label = (def->Label != nullptr) ? def->Label : def->Key;
    schema.Description = (def->Description != nullptr) ? def->Description : "";
    schema.DefaultValue = (def->DefaultValue != nullptr) ? def->DefaultValue : "";
    schema.IntMin = def->IntMin;
    schema.IntMax = def->IntMax;
    if (def->VisibleWhenKey && def->VisibleWhenValue) {
        schema.VisibleWhenKey = def->VisibleWhenKey;
        schema.VisibleWhenValue = def->VisibleWhenValue;
    }
    if (def->Choices != nullptr && def->ChoiceCount > 0) {
        schema.Choices.reserve(def->ChoiceCount);
        for (std::size_t i = 0; i < def->ChoiceCount; ++i) {
            if (def->Choices[i] != nullptr) {
                schema.Choices.emplace_back(def->Choices[i]);
            }
        }
    }

    const std::vector<SettingSchema>::iterator existing = std::find_if(
        store->Schema.begin(), store->Schema.end(),
        [def](const SettingSchema& setting) { return setting.Key == def->Key; });
    if (existing == store->Schema.end()) store->Schema.push_back(std::move(schema));
    else *existing = std::move(schema);

    if (g_stores.contains(hPlugin->Id)) SaveSchemaToDiskLocked(hPlugin->Id, *store);
    return true;
}

static const char* LookupLocked(const Store* store, const char* key) {
    const SettingValues::const_iterator saved = store->Values.find(key);
    if (saved != store->Values.end()) return saved->second.c_str();
    for (const SettingSchema& setting : store->Schema) {
        if (setting.Key == key) return setting.DefaultValue.c_str();
    }
    return "";
}

bool GetBool(VoidcordPluginHandle hPlugin, const char* key) {
    std::lock_guard<std::mutex> lock(g_mutex);
    const char* value = LookupLocked(&hPlugin->Settings, key);
    return *value && std::strcmp(value, "0") != 0 && _stricmp(value, "false") != 0;
}

std::int64_t GetInt(VoidcordPluginHandle hPlugin, const char* key) {
    std::lock_guard<std::mutex> lock(g_mutex);
    return std::strtoll(LookupLocked(&hPlugin->Settings, key), nullptr, 10);
}

std::size_t GetString(VoidcordPluginHandle hPlugin, const char* key, char* outBuf, std::size_t outBufSize) {
    std::lock_guard<std::mutex> lock(g_mutex);
    const char* value = LookupLocked(&hPlugin->Settings, key);
    const std::size_t length = std::strlen(value);
    if (outBuf && outBufSize > length) std::memcpy(outBuf, value, length + 1);
    return length;
}

bool Set(VoidcordPluginHandle hPlugin, const char* key, const char* value) {
    if (!key || !*key || !value) return false;
    std::unique_lock<std::mutex> lock(g_mutex);
    Store* store = &hPlugin->Settings;
    const std::pair<SettingValues::iterator, bool> insertion = store->Values.try_emplace(key);
    const SettingValues::iterator entry = insertion.first;
    const bool added = insertion.second;
    if (!added && entry->second == value) return true;
    std::string previous = std::exchange(entry->second, value);
    if (!SaveValuesToDiskLocked(hPlugin->Id, *store)) {
        if (added) store->Values.erase(entry);
        else entry->second = std::move(previous);
        return false;
    }
    lock.unlock();
    Notify(hPlugin->Id, key);
    return true;
}

bool Subscribe(VoidcordPluginHandle hPlugin, VoidcordSettingChangedFn callback, void* userData) {
    if (!callback) return false;
    std::lock_guard<std::recursive_mutex> lock(g_callbackMutex);
    g_subscriptions.push_back({hPlugin, callback, userData});
    return true;
}

void UnregisterByOwner(VoidcordPluginHandle hPlugin) {
    std::lock_guard<std::recursive_mutex> lock(g_callbackMutex);
    std::erase_if(g_subscriptions, [hPlugin](const Subscription& sub) { return sub.Owner == hPlugin; });
}

} // namespace voidcord::Settings
