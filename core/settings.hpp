#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>

#include "../include/voidcord.h"

namespace voidcord::Settings {

void Init(const std::filesystem::path& rootDir);
void StartWatcher();
void StopWatcher();

bool Define(const char* pluginName, const VoidcordSettingDef& def);
bool GetBool(const char* pluginName, const char* key, bool defaultVal);
std::int64_t GetInt(const char* pluginName, const char* key, std::int64_t defaultVal);
std::size_t GetString(const char* pluginName, const char* key, char* outBuf, std::size_t outBufSize);
bool Set(const char* pluginName, const char* key, const char* value);
bool Subscribe(std::uint32_t owner, const char* pluginName, VoidcordSettingChangedFn callback, void* userData);
void UnregisterByOwner(std::uint32_t owner);

} // namespace voidcord::Settings
