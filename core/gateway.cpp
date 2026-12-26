#include "gateway.hpp"

#include "log.hpp"
#include "plugins.hpp"
#include "patch.hpp"

#include <Windows.h>
#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace voidcord::Gateway {

namespace {

struct RawStr {
    const char* Ptr;
    std::size_t Len;
};

struct HostGatewayEvent {
    RawStr Name;
    RawStr Data;
    std::uint64_t Rest[4];
};

constexpr std::size_t ResultWords = 12;

struct HandlerResult {
    std::uint64_t Words[ResultWords];
};

using GatewayHandlerFn = void (*)(
    HandlerResult* outResult,
    void* store,
    const HostGatewayEvent* event,
    void* ctx);

struct RegistryRecord {
    const char* NamePtr;
    std::size_t NameLen;
    std::uintptr_t Handler;
};

struct InterceptorEntry {
    VoidcordPluginHandle Owner = nullptr;
    std::string EventName; // empty or "*" matches all events
    VoidcordGatewayInterceptorFn Callback = nullptr;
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

std::unordered_map<std::string, GatewayHandlerFn> g_originals;
std::atomic<bool> g_hasOkWord{false};
std::atomic<std::uint64_t> g_okWord{0};

std::mutex g_interceptorsMutex;
std::vector<InterceptorEntry> g_interceptors;
std::atomic<int> g_inFlightCalls{0};

bool IsEventName(const Pe::Image& image, std::uintptr_t ptr, std::size_t len, std::string& outName) {
    if (len < 2 || len > 64 || ptr < image.Base()) {
        return false;
    }
    const std::uintptr_t rva = ptr - image.Base();
    if (rva > 0xFFFFFFFFULL) {
        return false;
    }
    bool inData = false;
    for (const Pe::Section& sec : image.Sections()) {
        if (!sec.Executable && rva >= sec.Rva && rva + len <= sec.Rva + sec.Size) {
            inData = true;
            break;
        }
    }
    if (!inData) {
        return false;
    }
    const char* chars = reinterpret_cast<const char*>(ptr);
    for (std::size_t i = 0; i < len; ++i) {
        const char c = chars[i];
        const bool valid = (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
        if (!valid) {
            return false;
        }
    }
    outName.assign(chars, len);
    return true;
}

bool IsHandlerPtr(const Pe::Image& image, std::uintptr_t ptr) {
    if (ptr < image.Base()) {
        return false;
    }
    const std::uintptr_t rva = ptr - image.Base();
    return rva <= 0xFFFFFFFFULL && image.IsExecutableRva(static_cast<std::uint32_t>(rva));
}

void GatewayDetour(
    HandlerResult* outResult,
    void* store,
    const HostGatewayEvent* event,
    void* ctx) {

    const InFlightGuard guard(g_inFlightCalls);

    if (event == nullptr || event->Name.Ptr == nullptr || event->Name.Len == 0) {
        return;
    }

    const std::string name(event->Name.Ptr, event->Name.Len);
    const std::unordered_map<std::string, GatewayHandlerFn>::const_iterator origIt =
        g_originals.find(name);
    if (origIt == g_originals.end() || origIt->second == nullptr) {
        return;
    }

    bool shouldDrop = false;
    std::vector<InterceptorEntry> snapshot;
    {
        std::lock_guard<std::mutex> lock(g_interceptorsMutex);
        if (!g_interceptors.empty()) {
            snapshot = g_interceptors;
        }
    }

    if (!snapshot.empty()) {
        VoidcordGatewayEvent view{};
        view.StructSize = sizeof(VoidcordGatewayEvent);
        view.Name = name.c_str();
        view.NameLen = name.size();
        view.Json = event->Data.Ptr != nullptr ? event->Data.Ptr : "";
        view.JsonLen = event->Data.Ptr != nullptr ? event->Data.Len : 0;

        for (const InterceptorEntry& entry : snapshot) {
            const bool matches =
                entry.EventName.empty() || entry.EventName == "*" || entry.EventName == name;
            if (!matches) {
                continue;
            }
            if (entry.Callback(Plugins::GetHostApi(), entry.Owner, &view, entry.UserData) == VOIDCORD_GATEWAY_DROP) {
                shouldDrop = true;
                break;
            }
        }
    }

    if (shouldDrop && g_hasOkWord.load(std::memory_order_acquire) && outResult != nullptr) {
        std::memset(outResult, 0, sizeof(HandlerResult));
        outResult->Words[0] = g_okWord.load(std::memory_order_relaxed);
        return;
    }

    origIt->second(outResult, store, event, ctx);

    if (!g_hasOkWord.load(std::memory_order_acquire) && outResult != nullptr) {
        g_okWord.store(outResult->Words[0], std::memory_order_relaxed);
        g_hasOkWord.store(true, std::memory_order_release);
    }
}

void WalkSlice(
    const Pe::Image& image,
    std::uintptr_t sliceStart,
    std::size_t count,
    std::vector<std::uintptr_t>& handlerSlots) {

    const std::uint8_t* ptr = reinterpret_cast<const std::uint8_t*>(sliceStart);
    for (std::size_t i = 0; i < count; ++i) {
        RegistryRecord rec{};
        std::memcpy(&rec, ptr + i * sizeof(RegistryRecord), sizeof(rec));
        std::string name;
        if (!IsEventName(image, reinterpret_cast<std::uintptr_t>(rec.NamePtr), rec.NameLen, name) ||
            !IsHandlerPtr(image, rec.Handler)) {
            continue;
        }
        if (g_originals.find(name) == g_originals.end()) {
            g_originals.emplace(name, reinterpret_cast<GatewayHandlerFn>(rec.Handler));
        }
        handlerSlots.push_back(sliceStart + i * sizeof(RegistryRecord) + offsetof(RegistryRecord, Handler));
    }
}

bool WalkDomainTableContaining(
    const Pe::Image& image,
    std::uintptr_t seedSliceAddr,
    std::size_t seedSliceLen,
    std::vector<std::uintptr_t>& handlerSlots) {

    // Search non-executable sections for { slice_ptr, slice_len } inside a domain descriptor
    // (either 4-word WithoutId or 5-word WithId descriptor).
    std::uint8_t needle[16]{};
    std::memcpy(needle, &seedSliceAddr, 8);
    std::memcpy(needle + 8, &seedSliceLen, 8);

    for (const Pe::Section& sec : image.Sections()) {
        if (sec.Executable || sec.Size < 40) {
            continue;
        }
        for (std::uint32_t off = 0; off + 16 <= sec.Size; off += 8) {
            if (std::memcmp(sec.Data + off, needle, 16) != 0) {
                continue;
            }
            // Try both 5-word (40B, slice at +24) and 4-word (32B, slice at +16) descriptor strides.
            for (const std::size_t stride : {std::size_t(40), std::size_t(32)}) {
                const std::size_t sliceOff = stride - 16;
                if (off < sliceOff) {
                    continue;
                }
                const std::uint32_t descOff = off - static_cast<std::uint32_t>(sliceOff);

                // Walk backward to start of domain descriptor array.
                std::uint32_t lo = descOff;
                while (lo >= stride) {
                    const std::uint32_t prev = lo - static_cast<std::uint32_t>(stride);
                    std::uintptr_t sp = 0;
                    std::size_t sl = 0;
                    std::memcpy(&sp, sec.Data + prev + sliceOff, 8);
                    std::memcpy(&sl, sec.Data + prev + sliceOff + 8, 8);
                    if (sl == 0 || sl > 64 || sp < image.Base()) {
                        break;
                    }
                    RegistryRecord first{};
                    std::memcpy(&first, reinterpret_cast<const void*>(sp), sizeof(first));
                    std::string tmp;
                    if (!IsEventName(image, reinterpret_cast<std::uintptr_t>(first.NamePtr), first.NameLen, tmp) ||
                        !IsHandlerPtr(image, first.Handler)) {
                        break;
                    }
                    lo = prev;
                }

                // Walk forward through all valid domain descriptors.
                std::size_t domains = 0;
                for (std::uint32_t cur = lo; cur + stride <= sec.Size; cur += static_cast<std::uint32_t>(stride)) {
                    std::uintptr_t sp = 0;
                    std::size_t sl = 0;
                    std::memcpy(&sp, sec.Data + cur + sliceOff, 8);
                    std::memcpy(&sl, sec.Data + cur + sliceOff + 8, 8);
                    if (sl == 0 || sl > 64 || sp < image.Base()) {
                        break;
                    }
                    RegistryRecord first{};
                    std::memcpy(&first, reinterpret_cast<const void*>(sp), sizeof(first));
                    std::string tmp;
                    if (!IsEventName(image, reinterpret_cast<std::uintptr_t>(first.NamePtr), first.NameLen, tmp) ||
                        !IsHandlerPtr(image, first.Handler)) {
                        break;
                    }
                    WalkSlice(image, sp, sl, handlerSlots);
                    ++domains;
                }

                if (domains > 1) {
                    return true;
                }
            }
        }
    }
    return false;
}

void SeedFromEvent(const Pe::Image& image, std::string_view seedName, std::vector<std::uintptr_t>& handlerSlots) {
    const std::vector<std::uint32_t> strHits = image.FindData(seedName);
    for (const std::uint32_t strRva : strHits) {
        const std::uintptr_t strVa = image.Base() + strRva;
        std::uint8_t pairBytes[16]{};
        const std::size_t nameLen = seedName.size();
        std::memcpy(pairBytes, &strVa, 8);
        std::memcpy(pairBytes + 8, &nameLen, 8);

        for (const Pe::Section& sec : image.Sections()) {
            if (sec.Executable || sec.Size < sizeof(RegistryRecord)) {
                continue;
            }
            for (std::uint32_t off = 0; off + sizeof(RegistryRecord) <= sec.Size; off += 8) {
                if (std::memcmp(sec.Data + off, pairBytes, 16) != 0) {
                    continue;
                }
                std::uintptr_t handler = 0;
                std::memcpy(&handler, sec.Data + off + 16, 8);
                if (!IsHandlerPtr(image, handler)) {
                    continue;
                }

                // Find contiguous slice bounds around this record.
                std::uint32_t lo = off;
                while (lo >= sizeof(RegistryRecord)) {
                    RegistryRecord rec{};
                    std::memcpy(&rec, sec.Data + lo - sizeof(RegistryRecord), sizeof(rec));
                    std::string tmp;
                    if (!IsEventName(image, reinterpret_cast<std::uintptr_t>(rec.NamePtr), rec.NameLen, tmp) ||
                        !IsHandlerPtr(image, rec.Handler)) {
                        break;
                    }
                    lo -= static_cast<std::uint32_t>(sizeof(RegistryRecord));
                }

                std::uint32_t hi = off + static_cast<std::uint32_t>(sizeof(RegistryRecord));
                while (hi + sizeof(RegistryRecord) <= sec.Size) {
                    RegistryRecord rec{};
                    std::memcpy(&rec, sec.Data + hi, sizeof(rec));
                    std::string tmp;
                    if (!IsEventName(image, reinterpret_cast<std::uintptr_t>(rec.NamePtr), rec.NameLen, tmp) ||
                        !IsHandlerPtr(image, rec.Handler)) {
                        break;
                    }
                    hi += static_cast<std::uint32_t>(sizeof(RegistryRecord));
                }

                const std::uintptr_t sliceAddr = image.Base() + sec.Rva + lo;
                const std::size_t sliceLen = (hi - lo) / sizeof(RegistryRecord);
                WalkSlice(image, sliceAddr, sliceLen, handlerSlots);
                WalkDomainTableContaining(image, sliceAddr, sliceLen, handlerSlots);
            }
        }
    }
}

} // namespace

bool Install(const Pe::Image& image) {
    std::vector<std::uintptr_t> handlerSlots;
    SeedFromEvent(image, "MESSAGE_CREATE", handlerSlots);
    SeedFromEvent(image, "READY_SUPPLEMENTAL", handlerSlots);

    if (g_originals.empty() || handlerSlots.empty()) {
        Log::Write("gateway: no GatewayRegistry entries found");
        return false;
    }

    std::sort(handlerSlots.begin(), handlerSlots.end());
    handlerSlots.erase(std::unique(handlerSlots.begin(), handlerSlots.end()), handlerSlots.end());

    const std::uintptr_t detourAddr = reinterpret_cast<std::uintptr_t>(&GatewayDetour);
    std::uint8_t detourBytes[8]{};
    std::memcpy(detourBytes, &detourAddr, sizeof(detourBytes));

    std::size_t swapped = 0;
    for (const std::uintptr_t slotAddr : handlerSlots) {
        if (Patch::WriteCode(reinterpret_cast<void*>(slotAddr), detourBytes)) {
            ++swapped;
        }
    }

    Log::Writef("gateway: hooked %zu event(s) across %zu registry slot(s)",
        g_originals.size(), swapped);
    return swapped > 0;
}

std::size_t HookedEventCount() {
    return g_originals.size();
}

bool RegisterInterceptor(
    VoidcordPluginHandle hPlugin,
    const char* eventName,
    VoidcordGatewayInterceptorFn callback,
    void* userData) {
    if (callback == nullptr) {
        return false;
    }
    std::lock_guard<std::mutex> lock(g_interceptorsMutex);
    g_interceptors.push_back(InterceptorEntry{
        .Owner = hPlugin,
        .EventName = eventName != nullptr ? std::string(eventName) : std::string(),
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

} // namespace voidcord::Gateway
