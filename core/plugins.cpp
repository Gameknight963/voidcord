#include "plugins.hpp"

#include "../include/voidcord.h"
#include "disasm.hpp"
#include "hook.hpp"
#include "http.hpp"
#include "log.hpp"
#include "patch.hpp"

#include <algorithm>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <unordered_map>
#include <vector>

namespace voidcord::Plugins {

namespace {

namespace fs = std::filesystem;

const Pe::Image* g_image = nullptr;
Cache* g_cache = nullptr;
fs::path g_rootDir;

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
    return g_image != nullptr ? g_image->Base() : 0;
}

const char* ApiGetBuildFingerprint(void) {
    return g_image != nullptr ? g_image->BuildFingerprint().c_str() : "";
}

bool ApiIsExecutableRva(uint32_t rva) {
    return g_image != nullptr && g_image->IsExecutableRva(rva);
}

size_t ApiGetSectionCount(void) {
    return g_image != nullptr ? g_image->Sections().size() : 0;
}

bool ApiGetSection(size_t index, VoidcordSection* outSection) {
    if (g_image == nullptr || outSection == nullptr || index >= g_image->Sections().size()) {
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
    return g_image != nullptr ? g_image->Functions().size() : 0;
}

bool ApiGetFunction(size_t index, VoidcordFunctionRange* outRange) {
    if (g_image == nullptr || outRange == nullptr || index >= g_image->Functions().size()) {
        return false;
    }
    const Pe::FunctionRange& fn = g_image->Functions()[index];
    outRange->BeginRva = fn.BeginRva;
    outRange->EndRva = fn.EndRva;
    return true;
}

bool ApiFindFunction(uint32_t rva, VoidcordFunctionRange* outRange) {
    if (g_image == nullptr || outRange == nullptr) {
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
    if (g_image == nullptr || outRange == nullptr) {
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
    if (g_image == nullptr || needle == nullptr || needleLen == 0) {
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
    if (g_image == nullptr || outInsn == nullptr) {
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
    if (g_image == nullptr || cb == nullptr) {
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
    if (g_image == nullptr || g_cache == nullptr || key == nullptr || locate == nullptr || outRva == nullptr) {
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

bool ApiWriteCode(uint32_t rva, const uint8_t* bytes, size_t len) {
    if (g_image == nullptr || bytes == nullptr || len == 0 || len > 0xFFFFFFFFu) {
        return false;
    }
    const std::uint32_t len32 = static_cast<std::uint32_t>(len);
    if (Hook::HasOverlap(rva, len32)) {
        Log::Writef("patch: rejected WriteCode at RVA 0x%X (%u bytes) — overlaps an installed hook", rva, len32);
        return false;
    }
    if (!Patch::WriteCode(g_image->Ptr(rva), std::span<const std::uint8_t>(bytes, len))) {
        return false;
    }
    Patch::RecordRange(rva, len32);
    return true;
}

size_t ApiGetPluginDataDir(const char* pluginName, wchar_t* outBuf, size_t outBufChars) {
    if (pluginName == nullptr || pluginName[0] == '\0' || g_rootDir.empty()) {
        return 0;
    }
    const fs::path dir = g_rootDir / L"data" / pluginName;
    std::error_code ec;
    fs::create_directories(dir, ec);

    const std::wstring str = dir.wstring();
    if (outBuf != nullptr && outBufChars > str.size()) {
        std::memcpy(outBuf, str.c_str(), (str.size() + 1) * sizeof(wchar_t));
    }
    return str.size();
}

bool ApiHookFunction(uint32_t rva, void* detour, void** outOriginal) {
    if (g_image == nullptr) {
        return false;
    }
    return Hook::Attach(*g_image, rva, detour, outOriginal);
}

bool ApiRegisterHttpInterceptor(VoidcordHttpInterceptorFn callback, void* userData) {
    return Http::RegisterInterceptor(callback, userData);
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
    api.RegisterHttpInterceptor = &ApiRegisterHttpInterceptor;
    return api;
}

std::unordered_map<std::string, bool> LoadPluginEnabledMap(const fs::path& rootDir) {
    std::unordered_map<std::string, bool> enabled;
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
        enabled[key] = (val != "0" && val != "false");
    }
    return enabled;
}

void SavePluginEnabledMap(
    const fs::path& rootDir,
    const std::unordered_map<std::string, bool>& enabledMap) {
    std::ofstream out(rootDir / L"plugins.cfg", std::ios::out | std::ios::trunc);
    if (!out.is_open()) {
        Log::Write("plugins: failed to write plugins.cfg");
        return;
    }

    std::vector<std::pair<std::string, bool>> sorted(enabledMap.begin(), enabledMap.end());
    std::sort(sorted.begin(), sorted.end(),
        [](const std::pair<std::string, bool>& a, const std::pair<std::string, bool>& b) {
            return a.first < b.first;
        });

    for (const std::pair<std::string, bool>& item : sorted) {
        out << item.first << '=' << (item.second ? '1' : '0') << '\n';
    }
}

} // namespace

void LoadAll(HMODULE selfModule, const Pe::Image& image, Cache& cache) {
    wchar_t pathBuf[MAX_PATH]{};
    const DWORD len = GetModuleFileNameW(selfModule, pathBuf, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) {
        return;
    }

    g_image = &image;
    g_cache = &cache;
    g_rootDir = fs::path(pathBuf).parent_path();

    const fs::path pluginsDir = g_rootDir / L"plugins";
    std::error_code ec;
    if (!fs::exists(pluginsDir, ec) || !fs::is_directory(pluginsDir, ec)) {
        Log::Write("plugins: no plugins directory found, skipping");
        return;
    }

    std::unordered_map<std::string, bool> enabledMap = LoadPluginEnabledMap(g_rootDir);
    bool configDirty = !fs::exists(g_rootDir / L"plugins.cfg", ec);
    static const VoidcordHostApi hostApi = MakeHostApi();

    std::vector<fs::path> dlls;
    for (const fs::directory_entry& entry : fs::directory_iterator(pluginsDir, ec)) {
        if (entry.is_regular_file(ec) && entry.path().extension() == L".dll") {
            dlls.push_back(entry.path());
        }
    }
    std::sort(dlls.begin(), dlls.end());

    for (const fs::path& dllPath : dlls) {
        const std::string name = dllPath.filename().string();
        const std::string stem = dllPath.stem().string();
        const std::unordered_map<std::string, bool>::const_iterator it = enabledMap.find(stem);
        if (it == enabledMap.end()) {
            enabledMap.emplace(stem, true);
            configDirty = true;
        } else if (!it->second) {
            Log::Writef("plugins: %s -> disabled", name.c_str());
            continue;
        }

        const HMODULE mod = LoadLibraryW(dllPath.c_str());
        if (mod == nullptr) {
            Log::Writef("plugins: failed to load %s (err=%lu)", name.c_str(), GetLastError());
            continue;
        }

        const VoidcordPluginInitFn initFn =
            reinterpret_cast<VoidcordPluginInitFn>(GetProcAddress(mod, "voidcord_plugin_init"));
        if (initFn == nullptr) {
            Log::Writef("plugins: %s does not export voidcord_plugin_init", name.c_str());
            FreeLibrary(mod);
            continue;
        }

        const bool ok = initFn(&hostApi);
        Log::Writef("plugins: %s -> %s", name.c_str(), ok ? "loaded" : "failed");
    }

    if (configDirty) {
        SavePluginEnabledMap(g_rootDir, enabledMap);
    }
}

} // namespace voidcord::Plugins
