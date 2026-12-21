#ifndef VOIDCORD_H
#define VOIDCORD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define VOIDCORD_API_MAJOR 1u
#define VOIDCORD_API_MINOR 7u

#if defined(_WIN32)
#define VOIDCORD_PLUGIN_EXPORT __declspec(dllexport)
#else
#define VOIDCORD_PLUGIN_EXPORT __attribute__((visibility("default")))
#endif

typedef enum VoidcordOpKind {
    VOIDCORD_OP_OTHER = 0,
    VOIDCORD_OP_CALL  = 1,
    VOIDCORD_OP_CMP   = 2,
    VOIDCORD_OP_LEA   = 3,
    VOIDCORD_OP_MOV   = 4,
    VOIDCORD_OP_ADD   = 5,
    VOIDCORD_OP_SUB   = 6,
    VOIDCORD_OP_PUSH  = 7,
    VOIDCORD_OP_POP   = 8,
    VOIDCORD_OP_XOR   = 9,
    VOIDCORD_OP_RET   = 10,
    VOIDCORD_OP_NOP   = 11,
    VOIDCORD_OP_JMP   = 12
} VoidcordOpKind;

typedef enum VoidcordInsnFlags {
    VOIDCORD_INSN_NONE        = 0u,
    VOIDCORD_INSN_DST_AL      = 1u << 0,
    VOIDCORD_INSN_DST_EAX     = 1u << 1,
    VOIDCORD_INSN_DST_RAX     = 1u << 2,
    VOIDCORD_INSN_DST_RCX     = 1u << 3,
    VOIDCORD_INSN_DST_RSP     = 1u << 4,
    VOIDCORD_INSN_SRC_RAX     = 1u << 5,
    VOIDCORD_INSN_SRC_MEM_RAX = 1u << 6,
    VOIDCORD_INSN_SRC_MEM_RCX = 1u << 7,
    VOIDCORD_INSN_SRC_MEM_RDX = 1u << 8
} VoidcordInsnFlags;

typedef struct VoidcordSection {
    uint32_t Rva;
    uint32_t Size;
    const uint8_t* Data;
    bool Executable;
    bool Writable;
} VoidcordSection;

typedef struct VoidcordFunctionRange {
    uint32_t BeginRva;
    uint32_t EndRva;
} VoidcordFunctionRange;

typedef struct VoidcordDecodedInsn {
    uint32_t Rva;
    uint8_t Length;
    uint8_t Kind;
    uint8_t HasTarget;
    uint8_t HasImmediate;
    uint32_t TargetRva;
    uint64_t Immediate;
    uint32_t Flags;
    int64_t MemDisp;
} VoidcordDecodedInsn;

typedef struct VoidcordHostApi VoidcordHostApi;

typedef enum VoidcordPluginFlags {
    VOIDCORD_PLUGIN_NONE       = 0u,
    VOIDCORD_PLUGIN_CAN_UNLOAD = 1u << 0
} VoidcordPluginFlags;

typedef struct VoidcordPluginInfo {
    uint32_t StructSize;
    const char* Name;
    const char* Version;
    const char* Description;
    uint32_t Flags;
} VoidcordPluginInfo;

/* Plugin entry points:
 *   required: voidcord_plugin_init
 *   optional: voidcord_plugin_info, voidcord_plugin_shutdown
 */
typedef bool (*VoidcordPluginInitFn)(const VoidcordHostApi* api);
typedef void (*VoidcordPluginInfoFn)(VoidcordPluginInfo* outInfo);
typedef void (*VoidcordPluginShutdownFn)(void);

/* Callback typedefs */
typedef bool (*VoidcordLocateRvaFn)(void* userData, uint32_t* outRva);
typedef bool (*VoidcordInsnCallbackFn)(const VoidcordDecodedInsn* insn, void* userData);

/* Host API function pointer typedefs */
typedef void (*VoidcordLogWriteFn)(const char* message);
typedef uintptr_t (*VoidcordGetHostBaseFn)(void);
typedef const char* (*VoidcordGetBuildFingerprintFn)(void);
typedef bool (*VoidcordIsExecutableRvaFn)(uint32_t rva);
typedef size_t (*VoidcordGetSectionCountFn)(void);
typedef bool (*VoidcordGetSectionFn)(size_t index, VoidcordSection* outSection);
typedef size_t (*VoidcordGetFunctionCountFn)(void);
typedef bool (*VoidcordGetFunctionFn)(size_t index, VoidcordFunctionRange* outRange);
typedef bool (*VoidcordFindFunctionFn)(uint32_t rva, VoidcordFunctionRange* outRange);
typedef bool (*VoidcordFindFunctionExactFn)(uint32_t beginRva, VoidcordFunctionRange* outRange);
typedef size_t (*VoidcordFindDataFn)(const void* needle, size_t needleLen, uint32_t* outRvas, size_t maxOut);
typedef bool (*VoidcordDecodeOneFn)(uint32_t rva, uint32_t maxBytes, VoidcordDecodedInsn* outInsn);
typedef size_t (*VoidcordDecodeRangeFn)(uint32_t beginRva, uint32_t endRva, VoidcordInsnCallbackFn cb, void* userData);
typedef enum VoidcordHttpVerdict {
    VOIDCORD_HTTP_KEEP = 0,
    VOIDCORD_HTTP_DROP = 1
} VoidcordHttpVerdict;

typedef struct VoidcordHttpRequest {
    uint32_t StructSize;
    const char* Method;
    size_t MethodLen;
    const char* Url;
    size_t UrlLen;
} VoidcordHttpRequest;

typedef VoidcordHttpVerdict (*VoidcordHttpInterceptorFn)(const VoidcordHttpRequest* request, void* userData);

typedef enum VoidcordGatewayVerdict {
    VOIDCORD_GATEWAY_KEEP = 0,
    VOIDCORD_GATEWAY_DROP = 1
} VoidcordGatewayVerdict;

typedef struct VoidcordGatewayEvent {
    uint32_t StructSize;
    const char* Name;
    size_t NameLen;
    const char* Json;
    size_t JsonLen;
} VoidcordGatewayEvent;

typedef VoidcordGatewayVerdict (*VoidcordGatewayInterceptorFn)(const VoidcordGatewayEvent* event, void* userData);

typedef enum VoidcordSettingType {
    VOIDCORD_SETTING_BOOL   = 1,
    VOIDCORD_SETTING_INT    = 2,
    VOIDCORD_SETTING_STRING = 3,
    VOIDCORD_SETTING_CHOICE = 4,
    VOIDCORD_SETTING_ENUM   = 5, /* Named choices or a decimal/hex uint32 */
    VOIDCORD_SETTING_UINT32 = 6, /* Decimal or hexadecimal */
    VOIDCORD_SETTING_RGBA   = 7  /* #RRGGBBAA or native 0xAABBGGRR */
} VoidcordSettingType;

typedef struct VoidcordSettingDef {
    uint32_t StructSize;
    VoidcordSettingType Type;
    const char* Key;
    const char* Label;
    const char* Description;
    const char* DefaultValue;
    int64_t IntMin;
    int64_t IntMax;
    const char* const* Choices;
    size_t ChoiceCount;
    /* Optional in 1.6. Only display while the specified choice matches. */
    const char* VisibleWhenKey;
    const char* VisibleWhenValue;
} VoidcordSettingDef;

typedef bool (*VoidcordResolveRvaFn)(const char* key, uint32_t version, VoidcordLocateRvaFn locate, void* userData, uint32_t* outRva);
typedef bool (*VoidcordWriteCodeFn)(uint32_t rva, const uint8_t* bytes, size_t len);
typedef size_t (*VoidcordGetPluginDataDirFn)(const char* pluginName, wchar_t* outBuf, size_t outBufChars);
typedef bool (*VoidcordHookFunctionFn)(uint32_t rva, void* detour, void** outOriginal);
typedef bool (*VoidcordRegisterHttpInterceptorFn)(VoidcordHttpInterceptorFn callback, void* userData);
typedef bool (*VoidcordRegisterGatewayInterceptorFn)(const char* eventName, VoidcordGatewayInterceptorFn callback, void* userData);
typedef bool (*VoidcordDefineSettingFn)(const char* pluginName, const VoidcordSettingDef* def);
typedef bool (*VoidcordGetSettingBoolFn)(const char* pluginName, const char* key, bool defaultVal);
typedef int64_t (*VoidcordGetSettingIntFn)(const char* pluginName, const char* key, int64_t defaultVal);
typedef size_t (*VoidcordGetSettingStringFn)(const char* pluginName, const char* key, char* outBuf, size_t outBufSize);
typedef bool (*VoidcordSetSettingFn)(const char* pluginName, const char* key, const char* value);
/* Register during plugin initialization. Called once per changed key after
   committing the settings. May run on the watcher thread or the SetSetting
   caller's thread. Read current values through GetSetting* and defer UI work. */
typedef void (*VoidcordSettingChangedFn)(const char* key, void* userData);
typedef bool (*VoidcordOnSettingChangedFn)(const char* pluginName, VoidcordSettingChangedFn callback, void* userData);

struct VoidcordHostApi {
    uint32_t StructSize;
    uint32_t ApiMajor;
    uint32_t ApiMinor;

    VoidcordLogWriteFn LogWrite;

    VoidcordGetHostBaseFn GetHostBase;
    VoidcordGetBuildFingerprintFn GetBuildFingerprint;
    VoidcordIsExecutableRvaFn IsExecutableRva;
    VoidcordGetSectionCountFn GetSectionCount;
    VoidcordGetSectionFn GetSection;
    VoidcordGetFunctionCountFn GetFunctionCount;
    VoidcordGetFunctionFn GetFunction;
    VoidcordFindFunctionFn FindFunction;
    VoidcordFindFunctionExactFn FindFunctionExact;
    VoidcordFindDataFn FindData;

    VoidcordDecodeOneFn DecodeOne;
    VoidcordDecodeRangeFn DecodeRange;

    VoidcordResolveRvaFn ResolveRva;
    VoidcordWriteCodeFn WriteCode;
    VoidcordGetPluginDataDirFn GetPluginDataDir;
    VoidcordHookFunctionFn HookFunction;
    VoidcordRegisterHttpInterceptorFn RegisterHttpInterceptor;
    VoidcordRegisterGatewayInterceptorFn RegisterGatewayInterceptor;

    VoidcordDefineSettingFn DefineSetting;
    VoidcordGetSettingBoolFn GetSettingBool;
    VoidcordGetSettingIntFn GetSettingInt;
    VoidcordGetSettingStringFn GetSettingString;
    VoidcordSetSettingFn SetSetting;
    VoidcordOnSettingChangedFn OnSettingChanged;
};

#ifdef __cplusplus
}
#endif

#endif /* VOIDCORD_H */
