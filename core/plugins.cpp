#include "plugins.hpp"

#include "../include/voidcord.h"
#include "disasm.hpp"
#include "gateway.hpp"
#include "hook.hpp"
#include "http.hpp"
#include "log.hpp"
#include "patch.hpp"
#include "settings.hpp"

#include <algorithm>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace voidcord::Plugins {

namespace {

namespace fs = std::filesystem;

struct PluginFile {
    VoidcordPluginInfo Info{};
    fs::path Path;
    std::string Status = "disabled";
};

using Catalog = std::map<std::string, PluginFile>;

const Pe::Image* g_image;
Cache* g_cache;
fs::path g_rootDir;
std::mutex g_pluginsMutex;
std::map<std::string, VoidcordPlugin> g_loaded;

VoidcordDecodedInsn ToAbiInsn(const Disasm::DecodedInsn& src) {
    VoidcordDecodedInsn dst{};
    dst.Rva = src.Rva;
    dst.Length = src.Length;
    dst.Kind = static_cast<std::uint8_t>(src.Kind);
    if (src.TargetRva.has_value()) {
        dst.HasTarget = 1;
        dst.TargetRva = *src.TargetRva;
    }
    if (src.Immediate.has_value()) {
        dst.HasImmediate = 1;
        dst.Immediate = *src.Immediate;
    }

    std::uint32_t flags = VOIDCORD_INSN_NONE;
    if (src.DstIsAl) flags |= VOIDCORD_INSN_DST_AL;
    if (src.DstIsEax) flags |= VOIDCORD_INSN_DST_EAX;
    if (src.DstIsRax) flags |= VOIDCORD_INSN_DST_RAX;
    if (src.DstIsRcx) flags |= VOIDCORD_INSN_DST_RCX;
    if (src.DstIsRsp) flags |= VOIDCORD_INSN_DST_RSP;
    if (src.SrcIsRax) flags |= VOIDCORD_INSN_SRC_RAX;
    if (src.SrcIsMemRax) flags |= VOIDCORD_INSN_SRC_MEM_RAX;
    if (src.SrcIsMemRcx) flags |= VOIDCORD_INSN_SRC_MEM_RCX;
    if (src.SrcIsMemRdx) flags |= VOIDCORD_INSN_SRC_MEM_RDX;
    dst.Flags = flags;
    dst.MemDisp = src.MemDisp;
    return dst;
}

void ApiLogWrite(const char* message) {
    if (message != nullptr) {
        Log::Write(message);
    }
}

uintptr_t ApiGetHostBase(void) {
    return g_image->Base();
}

const char* ApiGetBuildFingerprint(void) {
    return g_image->BuildFingerprint().c_str();
}

bool ApiIsExecutableRva(uint32_t rva) {
    return g_image->IsExecutableRva(rva);
}

size_t ApiGetSectionCount(void) {
    return g_image->Sections().size();
}

bool ApiGetSection(size_t index, VoidcordSection* outSection) {
    if (outSection == nullptr || index >= g_image->Sections().size()) {
        return false;
    }
    const Pe::Section& sec = g_image->Sections()[index];
    outSection->Rva = sec.Rva;
    outSection->Size = sec.Size;
    outSection->Data = sec.Data;
    outSection->Executable = sec.Executable;
    outSection->Writable = sec.Writable;
    return true;
}

size_t ApiGetFunctionCount(void) {
    return g_image->Functions().size();
}

bool ApiGetFunction(size_t index, VoidcordFunctionRange* outRange) {
    if (outRange == nullptr || index >= g_image->Functions().size()) {
        return false;
    }
    const Pe::FunctionRange& fn = g_image->Functions()[index];
    outRange->BeginRva = fn.BeginRva;
    outRange->EndRva = fn.EndRva;
    return true;
}

bool ApiFindFunction(uint32_t rva, VoidcordFunctionRange* outRange) {
    if (outRange == nullptr) {
        return false;
    }
    const std::optional<Pe::FunctionRange> fn = g_image->FindFunction(rva);
    if (!fn.has_value()) {
        return false;
    }
    outRange->BeginRva = fn->BeginRva;
    outRange->EndRva = fn->EndRva;
    return true;
}

bool ApiFindFunctionExact(uint32_t beginRva, VoidcordFunctionRange* outRange) {
    if (outRange == nullptr) {
        return false;
    }
    const std::optional<Pe::FunctionRange> fn = g_image->FindFunctionExact(beginRva);
    if (!fn.has_value()) {
        return false;
    }
    outRange->BeginRva = fn->BeginRva;
    outRange->EndRva = fn->EndRva;
    return true;
}

size_t ApiFindData(const void* needle, size_t needleLen, uint32_t* outRvas, size_t maxOut) {
    if (needle == nullptr || needleLen == 0) {
        return 0;
    }
    const std::string_view view(static_cast<const char*>(needle), needleLen);
    const std::vector<std::uint32_t> hits = g_image->FindData(view);
    if (outRvas != nullptr && maxOut > 0) {
        const std::size_t count = (std::min)(hits.size(), maxOut);
        std::memcpy(outRvas, hits.data(), count * sizeof(std::uint32_t));
    }
    return hits.size();
}

bool ApiDecodeOne(uint32_t rva, uint32_t maxBytes, VoidcordDecodedInsn* outInsn) {
    if (outInsn == nullptr) {
        return false;
    }
    const std::optional<Disasm::DecodedInsn> decoded = Disasm::DecodeOne(*g_image, rva, maxBytes);
    if (!decoded.has_value()) {
        return false;
    }
    *outInsn = ToAbiInsn(*decoded);
    return true;
}

size_t ApiDecodeRange(uint32_t beginRva, uint32_t endRva, VoidcordInsnCallbackFn cb, void* userData) {
    if (cb == nullptr) {
        return 0;
    }
    const std::vector<Disasm::DecodedInsn> insns = Disasm::DecodeRange(*g_image, beginRva, endRva);
    std::size_t count = 0;
    for (const Disasm::DecodedInsn& insn : insns) {
        const VoidcordDecodedInsn abiInsn = ToAbiInsn(insn);
        ++count;
        if (!cb(&abiInsn, userData)) {
            break;
        }
    }
    return count;
}

bool ApiResolveRva(
    const char* key,
    uint32_t version,
    VoidcordLocateRvaFn locate,
    void* userData,
    uint32_t* outRva) {
    if (key == nullptr || locate == nullptr || outRva == nullptr) {
        return false;
    }
    const std::optional<std::uint32_t> found = g_cache->Resolve(
        *g_image, key, version,
        [locate, userData]() -> std::optional<std::uint32_t> {
            uint32_t rva = 0;
            if (locate(userData, &rva)) {
                return rva;
            }
            return std::nullopt;
        });
    if (!found.has_value()) {
        return false;
    }
    *outRva = *found;
    return true;
}

bool ApiWriteCode(VoidcordPluginHandle hPlugin, uint32_t rva, const uint8_t* bytes, size_t len) {
    if (bytes == nullptr || len == 0 || len > 0xFFFFFFFFu) {
        return false;
    }
    const std::uint32_t len32 = static_cast<std::uint32_t>(len);
    if (Hook::HasOverlap(rva, len32)) {
        Log::Writef("patch: rejected WriteCode at RVA 0x%X (%u bytes) — overlaps an installed hook", rva, len32);
        return false;
    }
    const std::uint8_t* target = g_image->Ptr(rva);
    const std::vector<std::uint8_t> originalBytes(target, target + len);
    if (!Patch::WriteCode(g_image->Ptr(rva), std::span<const std::uint8_t>(bytes, len))) {
        return false;
    }
    Patch::RecordRange(hPlugin, rva, originalBytes);
    return true;
}

size_t ApiGetPluginDataDir(VoidcordPluginHandle hPlugin, wchar_t* outBuf, size_t outBufChars) {
    const fs::path dir = g_rootDir / L"data" / hPlugin->Id;
    std::error_code ec;
    fs::create_directories(dir, ec);
    if (ec) return 0;
    const size_t length = dir.native().size();
    if (outBuf && outBufChars > length) {
        std::memcpy(outBuf, dir.c_str(), (length + 1) * sizeof(wchar_t));
    }
    return length;
}

bool ApiHookFunction(VoidcordPluginHandle hPlugin, uint32_t rva, void* detour, void** outOriginal) {
    if (!Hook::Attach(*g_image, rva, detour, outOriginal)) return false;
    // Native detours keep calling into this DLL until the process exits.
    hPlugin->HasHooks = true;
    return true;
}

bool DefineScalar(VoidcordPluginHandle hPlugin, VoidcordSettingType type, const char* key,
                  const char* label, const char* description, const char* value) {
    VoidcordSettingDef def{};
    def.StructSize = sizeof(def);
    def.Type = type;
    def.Key = key;
    def.Label = label;
    def.Description = description;
    def.DefaultValue = value;
    return Settings::Define(hPlugin, &def);
}

VoidcordHostApi MakeHostApi() {
    VoidcordHostApi api{};
    api.StructSize = sizeof(VoidcordHostApi);
    api.ApiMajor = VOIDCORD_API_MAJOR;
    api.ApiMinor = VOIDCORD_API_MINOR;
    api.LogWrite = &ApiLogWrite;
    api.GetHostBase = &ApiGetHostBase;
    api.GetBuildFingerprint = &ApiGetBuildFingerprint;
    api.IsExecutableRva = &ApiIsExecutableRva;
    api.GetSectionCount = &ApiGetSectionCount;
    api.GetSection = &ApiGetSection;
    api.GetFunctionCount = &ApiGetFunctionCount;
    api.GetFunction = &ApiGetFunction;
    api.FindFunction = &ApiFindFunction;
    api.FindFunctionExact = &ApiFindFunctionExact;
    api.FindData = &ApiFindData;
    api.DecodeOne = &ApiDecodeOne;
    api.DecodeRange = &ApiDecodeRange;
    api.ResolveRva = &ApiResolveRva;
    api.WriteCode = &ApiWriteCode;
    api.GetPluginDataDir = &ApiGetPluginDataDir;
    api.HookFunction = &ApiHookFunction;
    api.RegisterHttpInterceptor = Http::RegisterInterceptor;
    api.RegisterGatewayInterceptor = Gateway::RegisterInterceptor;
    api.DefineBool = [](VoidcordPluginHandle hPlugin, const char* key, const char* label,
                        const char* description, bool value) {
        return DefineScalar(hPlugin, VOIDCORD_SETTING_BOOL, key, label, description, value ? "1" : "0");
    };
    api.DefineInt = [](VoidcordPluginHandle hPlugin, const char* key, const char* label,
                       const char* description, int64_t value) {
        return DefineScalar(hPlugin, VOIDCORD_SETTING_INT, key, label, description, std::to_string(value).c_str());
    };
    api.DefineString = [](VoidcordPluginHandle hPlugin, const char* key, const char* label,
                          const char* description, const char* value) {
        return DefineScalar(hPlugin, VOIDCORD_SETTING_STRING, key, label, description, value);
    };
    api.DefineSetting = Settings::Define;
    api.GetSettingBool = Settings::GetBool;
    api.GetSettingInt = Settings::GetInt;
    api.GetSettingString = Settings::GetString;
    api.SetSetting = Settings::Set;
    api.OnSettingChanged = Settings::Subscribe;
    return api;
}

// Read the on-disk section table. Discovery must never execute a DLL's entry point.
bool ReadMetadata(const fs::path& path, VoidcordPluginInfo* info) {
    std::ifstream file(path, std::ios::binary);
    IMAGE_DOS_HEADER dos{};
    if (!file.read(reinterpret_cast<char*>(&dos), sizeof(dos)) ||
        dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew < 0) return false;

    file.seekg(dos.e_lfanew);
    DWORD signature;
    IMAGE_FILE_HEADER header{};
    if (!file.read(reinterpret_cast<char*>(&signature), sizeof(signature)) ||
        signature != IMAGE_NT_SIGNATURE ||
        !file.read(reinterpret_cast<char*>(&header), sizeof(header)) ||
        header.Machine != IMAGE_FILE_MACHINE_AMD64 || !(header.Characteristics & IMAGE_FILE_DLL)) return false;

    file.seekg(header.SizeOfOptionalHeader, std::ios::cur);
    for (WORD i = 0; i < header.NumberOfSections; ++i) {
        IMAGE_SECTION_HEADER section{};
        if (!file.read(reinterpret_cast<char*>(&section), sizeof(section))) return false;
        if (std::memcmp(section.Name, ".vcinfo", IMAGE_SIZEOF_SHORT_NAME) != 0) continue;
        if (section.SizeOfRawData < sizeof(*info) || section.Misc.VirtualSize < sizeof(*info)) return false;
        file.seekg(section.PointerToRawData);
        if (!file.read(reinterpret_cast<char*>(info), sizeof(*info))) return false;

        if (!std::memchr(info->Id, '\0', sizeof(info->Id)) ||
            !std::memchr(info->Name, '\0', sizeof(info->Name)) ||
            !std::memchr(info->Version, '\0', sizeof(info->Version)) ||
            !std::memchr(info->Description, '\0', sizeof(info->Description))) return false;

        // IDs are also directory names and keys in plugins.cfg.
        const std::string_view id(info->Id);
        return !id.empty() && id.front() != '.' && id.back() != '.' &&
            id.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-") ==
                std::string_view::npos;
    }
    return false;
}

std::string PluginId(std::string id) {
    for (size_t i = 0; i < id.size(); ++i) {
        if (id[i] >= 'A' && id[i] <= 'Z') id[i] += 'a' - 'A';
    }
    return id;
}

Catalog Discover() {
    Catalog files;
    std::error_code ec;
    for (const fs::directory_entry& entry : fs::directory_iterator(g_rootDir / L"plugins", ec)) {
        if (!entry.is_regular_file(ec) || _wcsicmp(entry.path().extension().c_str(), L".dll")) continue;
        PluginFile file;
        file.Path = entry.path();
        if (!ReadMetadata(file.Path, &file.Info)) {
            Log::Writef("plugins: skipping %ls (missing or invalid .vcinfo)", file.Path.filename().c_str());
            continue;
        }
        const std::string id = PluginId(file.Info.Id);
        if (!files.emplace(id, std::move(file)).second) {
            Log::Writef("plugins: duplicate ID '%s', skipping both DLLs", id.c_str());
            files.at(id).Status = "duplicate";
        }
    }
    return files;
}

using EnabledMap = std::map<std::string, bool>;

EnabledMap LoadPluginEnabledMap(const fs::path& rootDir) {
    EnabledMap enabled;
    std::ifstream in(rootDir / L"plugins.cfg");
    if (!in.is_open()) {
        return enabled;
    }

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
        enabled[PluginId(key)] = val != "0" && _stricmp(val.c_str(), "false") != 0;
    }
    return enabled;
}

void SavePluginEnabledMap(
    const fs::path& rootDir,
    const EnabledMap& enabledMap) {
    std::ofstream out(rootDir / L"plugins.cfg", std::ios::out | std::ios::trunc);
    if (!out.is_open()) {
        Log::Write("plugins: failed to write plugins.cfg");
        return;
    }

    for (const EnabledMap::value_type& item : enabledMap) {
        out << item.first << '=' << (item.second ? '1' : '0') << '\n';
    }
}

void WriteStateFile(const Catalog& files) {
    const fs::path tmpPath = g_rootDir / L"voidcord.state.tmp";
    const fs::path finalPath = g_rootDir / L"voidcord.state";

    {
        std::ofstream out(tmpPath, std::ios::out | std::ios::trunc);
        if (!out.is_open()) {
            Log::Write("plugins: failed to write voidcord.state.tmp");
            return;
        }

        out << "pid=" << GetCurrentProcessId() << '\n';
        out << "build=" << g_image->BuildFingerprint() << '\n';
        out << "http_hooked=" << (Http::IsInstalled() ? '1' : '0') << '\n';
        out << "gateway_events=" << Gateway::HookedEventCount() << '\n';

        for (const Catalog::value_type& item : files) {
            out << "plugin." << item.first << ".status=" << item.second.Status << '\n';
        }
    }
    MoveFileExW(tmpPath.c_str(), finalPath.c_str(), MOVEFILE_REPLACE_EXISTING);
}

void RemoveCallbacks(VoidcordPluginHandle hPlugin) {
    Settings::UnregisterByOwner(hPlugin);
    Http::UnregisterByOwner(hPlugin);
    Gateway::UnregisterByOwner(hPlugin);
}

void ReleasePlugin(VoidcordPluginHandle hPlugin) {
    Patch::RestoreByOwner(*g_image, hPlugin);
    Settings::Release(hPlugin);
    FreeLibrary(hPlugin->Module);
    g_loaded.erase(g_loaded.find(hPlugin->Id));
}

bool LoadSinglePlugin(const std::string& id, const PluginFile& file) {
    const HMODULE module = LoadLibraryW(file.Path.c_str());
    if (!module) {
        Log::Writef("plugins: failed to load %s (err=%lu)", id.c_str(), GetLastError());
        return false;
    }

    const VoidcordPluginInitFn initFn = reinterpret_cast<VoidcordPluginInitFn>(
        GetProcAddress(module, "voidcord_plugin_init"));
    if (!initFn) {
        Log::Writef("plugins: %s does not export voidcord_plugin_init", id.c_str());
        FreeLibrary(module);
        return false;
    }

    VoidcordPluginHandle hPlugin = &g_loaded[id];
    hPlugin->Id = id;
    hPlugin->Module = module;
    hPlugin->CanUnload = (file.Info.Flags & VOIDCORD_PLUGIN_CAN_UNLOAD) != 0;
    Settings::Load(hPlugin);
    if (!initFn(GetHostApi(), hPlugin)) {
        RemoveCallbacks(hPlugin);
        if (hPlugin->HasHooks) {
            // A live native detour still needs both the DLL and its API binding.
            hPlugin->Failed = true;
            Log::Writef("plugins: %s failed after installing hooks, restart required", id.c_str());
        } else {
            ReleasePlugin(hPlugin);
            Log::Writef("plugins: %s failed to initialize", id.c_str());
        }
        return false;
    }
    Settings::Publish(hPlugin);
    Log::Writef("plugins: %s loaded", id.c_str());
    return true;
}

void UnloadSinglePlugin(VoidcordPluginHandle hPlugin) {
    RemoveCallbacks(hPlugin);
    const VoidcordPluginShutdownFn shutdown = reinterpret_cast<VoidcordPluginShutdownFn>(
        GetProcAddress(hPlugin->Module, "voidcord_plugin_shutdown"));
    if (shutdown) shutdown(GetHostApi(), hPlugin);
    Log::Writef("plugins: %s unloaded", hPlugin->Id.c_str());
    ReleasePlugin(hPlugin);
}

void ReconcilePluginsConfig() {
    std::lock_guard<std::mutex> lock(g_pluginsMutex);
    EnabledMap enabled = LoadPluginEnabledMap(g_rootDir);
    Catalog files = Discover();
    bool dirty = false;

    for (Catalog::value_type& item : files) {
        PluginFile* file = &item.second;
        const std::pair<EnabledMap::iterator, bool> entry = enabled.try_emplace(item.first, true);
        dirty |= entry.second;
        const bool active = entry.first->second;
        if (active && file->Status == "duplicate") continue;

        const std::map<std::string, VoidcordPlugin>::iterator loaded = g_loaded.find(item.first);
        if (loaded == g_loaded.end()) {
            if (active) file->Status = LoadSinglePlugin(item.first, *file) ? "loaded" : "failed";
            continue;
        }

        VoidcordPluginHandle hPlugin = &loaded->second;
        if (active) {
            file->Status = hPlugin->Failed ? "failed" : "loaded";
        } else if (!hPlugin->CanUnload || hPlugin->HasHooks) {
            file->Status = "pending_restart";
        } else {
            UnloadSinglePlugin(hPlugin);
        }
    }

    if (dirty) SavePluginEnabledMap(g_rootDir, enabled);
    WriteStateFile(files);
}

void WatcherThreadProc() {
    const HANDLE dirHandle = CreateFileW(
        g_rootDir.c_str(),
        FILE_LIST_DIRECTORY,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS,
        nullptr);
    if (dirHandle == INVALID_HANDLE_VALUE) {
        Log::Writef("plugins: watcher failed to open root dir (err=%lu)", GetLastError());
        return;
    }

    alignas(DWORD) std::uint8_t buffer[4096]{};
    DWORD bytesReturned = 0;

    while (ReadDirectoryChangesW(
               dirHandle,
               buffer,
               sizeof(buffer),
               FALSE,
               FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_FILE_NAME,
               &bytesReturned,
               nullptr,
               nullptr)) {
        bool cfgChanged = false;
        std::size_t offset = 0;
        while (offset < bytesReturned) {
            const FILE_NOTIFY_INFORMATION* info =
                reinterpret_cast<const FILE_NOTIFY_INFORMATION*>(buffer + offset);
            const std::wstring_view fileName(info->FileName, info->FileNameLength / sizeof(wchar_t));
            if (fileName == L"plugins.cfg") {
                cfgChanged = true;
                break;
            }
            if (info->NextEntryOffset == 0) {
                break;
            }
            offset += info->NextEntryOffset;
        }

        if (cfgChanged) {
            Sleep(100); // Debounce editor writes
            ReconcilePluginsConfig();
        }
    }

    CloseHandle(dirHandle);
}

} // namespace

const VoidcordHostApi* GetHostApi() {
    static const VoidcordHostApi host = MakeHostApi();
    return &host;
}

void LoadAll(HMODULE selfModule, const Pe::Image& image, Cache& cache) {
    wchar_t pathBuf[MAX_PATH]{};
    const DWORD len = GetModuleFileNameW(selfModule, pathBuf, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) {
        return;
    }

    g_image = &image;
    g_cache = &cache;
    g_rootDir = fs::path(pathBuf).parent_path();
    Settings::Init(g_rootDir);
    ReconcilePluginsConfig();
}

void StartWatcher() {
    if (g_rootDir.empty()) {
        return;
    }
    std::thread watcher(&WatcherThreadProc);
    watcher.detach();
    Settings::StartWatcher();
}

} // namespace voidcord::Plugins
