#include "http.hpp"

#include "hook.hpp"
#include "log.hpp"
#include "plugins.hpp"

#include <Windows.h>
#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <optional>
#include <string_view>
#include <vector>

namespace voidcord::Http {

namespace {

constexpr std::string_view HostFileAnchor = "a host file body needs the host's transport";
constexpr std::uint32_t LiteralReach = 64;
constexpr std::uint32_t SendLocatorVersion = 1;

// Request::url offset in gd033504 (24-byte Rust String).
constexpr std::size_t UrlFieldOffset = 0xB0;

struct alignas(8) ObserveThunk {
    std::uint8_t Code[24];
    void* ObserveFn;
    void* OriginalFn;
};

static_assert(offsetof(ObserveThunk, ObserveFn) == 0x18);
static_assert(offsetof(ObserveThunk, OriginalFn) == 0x20);

struct InterceptorEntry {
    VoidcordPluginHandle Owner = nullptr;
    VoidcordHttpInterceptorFn Callback = nullptr;
    void* UserData = nullptr;
};

struct InFlightGuard {
    std::atomic<int>& Counter;
    explicit InFlightGuard(std::atomic<int>& counter) noexcept : Counter(counter) {
        Counter.fetch_add(1, std::memory_order_acq_rel);
    }
    ~InFlightGuard() {
        Counter.fetch_sub(1, std::memory_order_acq_rel);
    }
};

std::mutex g_interceptorsMutex;
std::vector<InterceptorEntry> g_interceptors;
std::atomic<int> g_inFlightCalls{0};
bool g_installed = false;

std::int32_t ReadI32(const std::uint8_t* p) {
    std::int32_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

bool TryReadUrlString(void* fieldPtr, std::string_view& outUrl, std::uint64_t*& outLenSlot) {
    std::uint64_t* words = static_cast<std::uint64_t*>(fieldPtr);
    for (int pIdx = 0; pIdx < 3; ++pIdx) {
        const std::uint64_t addr = words[pIdx];
        if (addr < 0x10000ULL || addr > 0x00007FFFFFFFFFFFULL) {
            continue;
        }
        const char* chars = reinterpret_cast<const char*>(addr);
        for (int lIdx = 0; lIdx < 3; ++lIdx) {
            if (lIdx == pIdx) {
                continue;
            }
            const std::uint64_t len = words[lIdx];
            if (len < 8 || len > 4096) {
                continue;
            }
            const int cIdx = 3 - pIdx - lIdx;
            const std::uint64_t cap = words[cIdx];
            if (cap < len || cap > 65536) {
                continue;
            }
            if (std::memcmp(chars, "http", 4) == 0) {
                outUrl = std::string_view(chars, static_cast<std::size_t>(len));
                outLenSlot = &words[lIdx];
                return true;
            }
        }
    }
    return false;
}

void InterceptRequest(void* /*self*/, void* req) {
    if (req == nullptr) {
        return;
    }

    const InFlightGuard guard(g_inFlightCalls);

    std::uint8_t* reqBytes = static_cast<std::uint8_t*>(req);
    std::string_view url;
    std::uint64_t* lenSlot = nullptr;
    if (!TryReadUrlString(reqBytes + UrlFieldOffset, url, lenSlot)) {
        return;
    }

    std::vector<InterceptorEntry> snapshot;
    {
        std::lock_guard<std::mutex> lock(g_interceptorsMutex);
        if (g_interceptors.empty()) {
            return;
        }
        snapshot = g_interceptors;
    }

    VoidcordHttpRequest view{};
    view.StructSize = sizeof(VoidcordHttpRequest);
    view.Method = "";
    view.MethodLen = 0;
    view.Url = url.data();
    view.UrlLen = url.size();

    for (const InterceptorEntry& entry : snapshot) {
        if (entry.Callback(Plugins::GetHostApi(), entry.Owner, &view, entry.UserData) == VOIDCORD_HTTP_DROP) {
            *lenSlot = 0;
            return;
        }
    }
}

std::optional<std::uint32_t> LocateSend(const Pe::Image& image) {
    const std::vector<std::uint32_t> strHits = image.FindData(HostFileAnchor);
    if (strHits.empty()) {
        Log::Write("http: anchor string not found");
        return std::nullopt;
    }

    std::vector<std::uint32_t> candidates;
    for (const std::uint32_t strRva : strHits) {
        const std::uint32_t lo = strRva > LiteralReach ? strRva - LiteralReach : 0;
        const std::uint32_t hi = strRva;

        std::uint32_t bestTarget = 0;
        bool hasBest = false;
        std::vector<std::uint32_t> bestSites;

        for (const Pe::Section& sec : image.Sections()) {
            if (!sec.Executable || sec.Size < 7) {
                continue;
            }
            const std::uint8_t* bytes = sec.Data;
            const std::uint32_t limit = sec.Size - 6;
            for (std::uint32_t i = 1; i < limit; ++i) {
                if (bytes[i] != 0x8D) {
                    continue;
                }
                const std::uint8_t rex = bytes[i - 1];
                const std::uint8_t modrm = bytes[i + 1];
                if ((rex != 0x48 && rex != 0x4C) || (modrm & 0xC7) != 0x05) {
                    continue;
                }
                const std::uint32_t siteRva = sec.Rva + (i - 1);
                const std::int64_t target =
                    static_cast<std::int64_t>(siteRva) + 7 + ReadI32(bytes + i + 2);
                if (target < lo || target > hi) {
                    continue;
                }
                const std::uint32_t targetRva = static_cast<std::uint32_t>(target);
                if (!hasBest || targetRva > bestTarget) {
                    hasBest = true;
                    bestTarget = targetRva;
                    bestSites.clear();
                    bestSites.push_back(siteRva);
                } else if (targetRva == bestTarget) {
                    bestSites.push_back(siteRva);
                }
            }
        }

        for (const std::uint32_t siteRva : bestSites) {
            const std::optional<Pe::FunctionRange> fn = image.FindFunction(siteRva);
            if (fn.has_value()) {
                candidates.push_back(fn->BeginRva);
            }
        }
    }

    std::sort(candidates.begin(), candidates.end());
    candidates.erase(std::unique(candidates.begin(), candidates.end()), candidates.end());
    if (candidates.size() != 1) {
        Log::Writef("http: expected 1 ReqwestTransport::send candidate, matched %zu", candidates.size());
        return std::nullopt;
    }
    return candidates[0];
}

ObserveThunk* AllocObserveThunk() {
    void* mem = VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (mem == nullptr) {
        return nullptr;
    }
    ObserveThunk* thunk = static_cast<ObserveThunk*>(mem);
    const std::uint8_t code[24] = {
        0x51,                               // push rcx
        0x52,                               // push rdx
        0x48, 0x83, 0xEC, 0x28,             // sub rsp, 0x28
        0xFF, 0x15, 0x0C, 0x00, 0x00, 0x00, // call [rip + 0x0C] -> ObserveFn
        0x48, 0x83, 0xC4, 0x28,             // add rsp, 0x28
        0x5A,                               // pop rdx
        0x59,                               // pop rcx
        0xFF, 0x25, 0x08, 0x00, 0x00, 0x00, // jmp  [rip + 0x08] -> OriginalFn
    };
    std::memcpy(thunk->Code, code, sizeof(code));
    thunk->ObserveFn = reinterpret_cast<void*>(&InterceptRequest);
    thunk->OriginalFn = nullptr;
    FlushInstructionCache(GetCurrentProcess(), thunk, sizeof(ObserveThunk));
    return thunk;
}

} // namespace

bool Install(const Pe::Image& image, Cache& cache) {
    const std::optional<std::uint32_t> sendRva = cache.Resolve(
        image, "http.send", SendLocatorVersion,
        [&image]() { return LocateSend(image); });
    if (!sendRva.has_value()) {
        return false;
    }

    ObserveThunk* thunk = AllocObserveThunk();
    if (thunk == nullptr) {
        Log::Write("http: failed to allocate observe thunk");
        return false;
    }

    void* original = nullptr;
    if (!Hook::Attach(image, *sendRva, thunk, &original)) {
        Log::Writef("http: Hook::Attach failed for RVA 0x%X", *sendRva);
        return false;
    }

    thunk->OriginalFn = original;
    g_installed = true;
    Log::Writef("http: hooked ReqwestTransport::send at RVA 0x%X", *sendRva);
    return true;
}

bool IsInstalled() {
    return g_installed;
}

bool RegisterInterceptor(VoidcordPluginHandle hPlugin, VoidcordHttpInterceptorFn callback, void* userData) {
    if (callback == nullptr) {
        return false;
    }
    std::lock_guard<std::mutex> lock(g_interceptorsMutex);
    g_interceptors.push_back(InterceptorEntry{
        .Owner = hPlugin,
        .Callback = callback,
        .UserData = userData,
    });
    return true;
}

void UnregisterByOwner(VoidcordPluginHandle hPlugin) {
    {
        std::lock_guard<std::mutex> lock(g_interceptorsMutex);
        g_interceptors.erase(
            std::remove_if(g_interceptors.begin(), g_interceptors.end(),
                [hPlugin](const InterceptorEntry& entry) {
                    return entry.Owner == hPlugin;
                }),
            g_interceptors.end());
    }

    while (g_inFlightCalls.load(std::memory_order_acquire) > 0) {
        SwitchToThread();
    }
}

} // namespace voidcord::Http
