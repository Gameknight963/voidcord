#include "hook.hpp"

#include "log.hpp"
#include "patch.hpp"
#include "../third_party/minhook/MinHook.h"

#include <Windows.h>
#include <cstddef>
#include <cstring>
#include <mutex>
#include <unordered_map>
#include <vector>

namespace voidcord::Hook {

namespace {

// 16-byte aligned indirect jump stub:
//   +0..+5 : FF 25 02 00 00 00   jmp qword ptr [rip + 2]
//   +6..+7 : CC CC               int3 padding
//   +8..+15: <8-byte aligned mutable head pointer>
struct alignas(16) ChainStub {
    std::uint8_t Jmp[6];
    std::uint8_t Pad[2];
    void* volatile Head;
};

static_assert(sizeof(ChainStub) == 16);
static_assert(offsetof(ChainStub, Head) == 8);

constexpr std::size_t StubPageSize = 4096;
constexpr std::size_t StubsPerPage = StubPageSize / sizeof(ChainStub);

struct HookChain {
    ChainStub* Stub = nullptr;
    void* OriginalTrampoline = nullptr;
    std::size_t Depth = 0;
};

std::mutex g_mutex;
bool g_initialized = false;
std::vector<ChainStub*> g_pages;
std::size_t g_nextSlot = StubsPerPage;
std::unordered_map<std::uint32_t, HookChain> g_chains;

ChainStub* AllocStub(void* initialHead) {
    if (g_nextSlot >= StubsPerPage) {
        void* mem = VirtualAlloc(nullptr, StubPageSize, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (mem == nullptr) {
            return nullptr;
        }
        g_pages.push_back(static_cast<ChainStub*>(mem));
        g_nextSlot = 0;
    }

    ChainStub* stub = &g_pages.back()[g_nextSlot++];
    stub->Jmp[0] = 0xFF;
    stub->Jmp[1] = 0x25;
    stub->Jmp[2] = 0x02;
    stub->Jmp[3] = 0x00;
    stub->Jmp[4] = 0x00;
    stub->Jmp[5] = 0x00;
    stub->Pad[0] = 0xCC;
    stub->Pad[1] = 0xCC;
    stub->Head = initialHead;
    FlushInstructionCache(GetCurrentProcess(), stub, sizeof(ChainStub));
    return stub;
}

} // namespace

bool Init() {
    std::lock_guard<std::mutex> lock(g_mutex);
    if (g_initialized) {
        return true;
    }
    const MH_STATUS status = MH_Initialize();
    if (status != MH_OK && status != MH_ERROR_ALREADY_INITIALIZED) {
        Log::Writef("hook: MH_Initialize failed (%s)", MH_StatusToString(status));
        return false;
    }
    g_initialized = true;
    return true;
}

bool Attach(const Pe::Image& image, std::uint32_t rva, void* detour, void** outOriginal) {
    if (detour == nullptr || outOriginal == nullptr || !image.IsExecutableRva(rva)) {
        return false;
    }

    std::lock_guard<std::mutex> lock(g_mutex);
    if (!g_initialized) {
        const MH_STATUS initStatus = MH_Initialize();
        if (initStatus != MH_OK && initStatus != MH_ERROR_ALREADY_INITIALIZED) {
            Log::Writef("hook: MH_Initialize failed (%s)", MH_StatusToString(initStatus));
            return false;
        }
        g_initialized = true;
    }

    const std::unordered_map<std::uint32_t, HookChain>::iterator it = g_chains.find(rva);
    if (it != g_chains.end()) {
        HookChain& chain = it->second;
        void* previousHead = InterlockedExchangePointer(&chain.Stub->Head, detour);
        *outOriginal = previousHead;
        ++chain.Depth;
        Log::Writef("hook: chained RVA 0x%X (depth=%zu)", rva, chain.Depth);
        return true;
    }

    if (Patch::HasOverlap(rva, 5)) {
        Log::Writef("hook: rejected HookFunction at RVA 0x%X — overlaps a WriteCode patch", rva);
        return false;
    }

    ChainStub* stub = AllocStub(detour);
    if (stub == nullptr) {
        Log::Writef("hook: failed to allocate chain stub for RVA 0x%X", rva);
        return false;
    }

    void* target = image.Ptr(rva);
    void* trampoline = nullptr;
    const MH_STATUS createStatus = MH_CreateHook(target, stub, &trampoline);
    if (createStatus != MH_OK) {
        Log::Writef("hook: MH_CreateHook failed at RVA 0x%X (%s)", rva, MH_StatusToString(createStatus));
        return false;
    }

    const MH_STATUS enableStatus = MH_EnableHook(target);
    if (enableStatus != MH_OK) {
        MH_RemoveHook(target);
        Log::Writef("hook: MH_EnableHook failed at RVA 0x%X (%s)", rva, MH_StatusToString(enableStatus));
        return false;
    }

    g_chains.emplace(rva, HookChain{
        .Stub = stub,
        .OriginalTrampoline = trampoline,
        .Depth = 1,
    });
    *outOriginal = trampoline;
    Log::Writef("hook: attached RVA 0x%X (depth=1)", rva);
    return true;
}

bool HasOverlap(std::uint32_t rva, std::uint32_t len) {
    if (len == 0) {
        return false;
    }
    const std::uint32_t endRva = rva + len;
    std::lock_guard<std::mutex> lock(g_mutex);
    for (const std::pair<const std::uint32_t, HookChain>& entry : g_chains) {
        const std::uint32_t hookBegin = entry.first;
        const std::uint32_t hookEnd = hookBegin + 5;
        if (rva < hookEnd && hookBegin < endRva) {
            return true;
        }
    }
    return false;
}

} // namespace voidcord::Hook
