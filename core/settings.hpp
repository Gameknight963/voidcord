#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <unordered_map>
#include <vector>

#include "../include/voidcord.h"

namespace voidcord::Settings {

void Init(const std::filesystem::path& rootDir);
void StartWatcher();
void StopWatcher();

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

using SettingValues = std::unordered_map<std::string, std::string>;

struct Store {
    SettingValues Values;
    std::vector<SettingSchema> Schema;
};

void Load(VoidcordPluginHandle hPlugin);
void Publish(VoidcordPluginHandle hPlugin);
void Release(VoidcordPluginHandle hPlugin);
bool Define(VoidcordPluginHandle hPlugin, const VoidcordSettingDef* def);
bool GetBool(VoidcordPluginHandle hPlugin, const char* key);
std::int64_t GetInt(VoidcordPluginHandle hPlugin, const char* key);
std::size_t GetString(VoidcordPluginHandle hPlugin, const char* key, char* outBuf, std::size_t outBufSize);
bool Set(VoidcordPluginHandle hPlugin, const char* key, const char* value);
bool Subscribe(VoidcordPluginHandle hPlugin, VoidcordSettingChangedFn callback, void* userData);
void UnregisterByOwner(VoidcordPluginHandle hPlugin);

} // namespace voidcord::Settings
