#ifndef VOIDCORD_H
#define VOIDCORD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define VOIDCORD_API_MAJOR 0u
#define VOIDCORD_API_MINOR 1u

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
typedef struct VoidcordPlugin* VoidcordPluginHandle;

typedef enum VoidcordPluginFlags {
    VOIDCORD_PLUGIN_NONE       = 0u,
    VOIDCORD_PLUGIN_CAN_UNLOAD = 1u << 0
} VoidcordPluginFlags;

/* One NUL-terminated UTF-8 record per DLL. Discovery reads it without loading
   the plugin. Id is case-insensitive and must be unique. Use ASCII letters,
   digits, '-' and '_'. A period is also allowed between characters. */
typedef struct VoidcordPluginInfo {
    char Id[64];          /* Persistent key for settings and data. */
    char Name[64];
    char Version[32];
    char Description[256];
    uint32_t Flags;
} VoidcordPluginInfo;

#ifdef __cplusplus
#define VOIDCORD_C_LINKAGE extern "C"
#else
#define VOIDCORD_C_LINKAGE
#endif

/* Define once at file scope with VOIDCORD_PLUGIN_METADATA = { ... }; */
#if defined(_MSC_VER)
#pragma section(".vcinfo", read)
#if defined(_M_IX86)
#define VOIDCORD_KEEP_METADATA __pragma(comment(linker, "/include:_voidcord_metadata"))
#else
#define VOIDCORD_KEEP_METADATA __pragma(comment(linker, "/include:voidcord_metadata"))
#endif
#define VOIDCORD_PLUGIN_METADATA \
    VOIDCORD_KEEP_METADATA VOIDCORD_C_LINKAGE __declspec(allocate(".vcinfo")) \
    const VoidcordPluginInfo voidcord_metadata
#else
#define VOIDCORD_PLUGIN_METADATA \
    VOIDCORD_C_LINKAGE __attribute__((section(".vcinfo"), used, retain)) \
    const VoidcordPluginInfo voidcord_metadata
#endif

/* Export voidcord_plugin_init with VOIDCORD_PLUGIN_EXPORT. Return false to
   abort loading. The host passes the same handle to registered callbacks and
   the optional voidcord_plugin_shutdown export. Stop any plugin threads before
   returning from shutdown. Native hooks require a restart to disable. */
typedef bool (*VoidcordPluginInitFn)(const VoidcordHostApi* host, VoidcordPluginHandle hPlugin);
typedef void (*VoidcordPluginShutdownFn)(const VoidcordHostApi* host, VoidcordPluginHandle hPlugin);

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

typedef VoidcordHttpVerdict (*VoidcordHttpInterceptorFn)(
    const VoidcordHostApi* host, VoidcordPluginHandle hPlugin,
    const VoidcordHttpRequest* request, void* userData);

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

typedef VoidcordGatewayVerdict (*VoidcordGatewayInterceptorFn)(
    const VoidcordHostApi* host, VoidcordPluginHandle hPlugin,
    const VoidcordGatewayEvent* event, void* userData);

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
    /* Optional. Only display while the specified choice matches. */
    const char* VisibleWhenKey;
    const char* VisibleWhenValue;
} VoidcordSettingDef;

typedef bool (*VoidcordResolveRvaFn)(const char* key, uint32_t version, VoidcordLocateRvaFn locate, void* userData, uint32_t* outRva);
typedef bool (*VoidcordWriteCodeFn)(VoidcordPluginHandle hPlugin, uint32_t rva, const uint8_t* bytes, size_t len);
typedef size_t (*VoidcordGetPluginDataDirFn)(VoidcordPluginHandle hPlugin, wchar_t* outBuf, size_t outBufChars);
typedef bool (*VoidcordHookFunctionFn)(VoidcordPluginHandle hPlugin, uint32_t rva, void* detour, void** outOriginal);
typedef bool (*VoidcordRegisterHttpInterceptorFn)(VoidcordPluginHandle hPlugin, VoidcordHttpInterceptorFn callback, void* userData);
typedef bool (*VoidcordRegisterGatewayInterceptorFn)(VoidcordPluginHandle hPlugin, const char* eventName, VoidcordGatewayInterceptorFn callback, void* userData);
/* DefineSetting copies the descriptor and its strings, including choices.
   Use it for ranges, conditional visibility and other editor options. */
typedef bool (*VoidcordDefineBoolFn)(VoidcordPluginHandle hPlugin, const char* key, const char* label, const char* description, bool defaultValue);
typedef bool (*VoidcordDefineIntFn)(VoidcordPluginHandle hPlugin, const char* key, const char* label, const char* description, int64_t defaultValue);
typedef bool (*VoidcordDefineStringFn)(VoidcordPluginHandle hPlugin, const char* key, const char* label, const char* description, const char* defaultValue);
typedef bool (*VoidcordDefineSettingFn)(VoidcordPluginHandle hPlugin, const VoidcordSettingDef* def);
/* Saved value, then declared default, then false, zero or empty.
   GetSettingString and GetPluginDataDir return lengths excluding the NUL.
   Pass NULL, 0 to measure before supplying a buffer of length + 1. */
typedef bool (*VoidcordGetSettingBoolFn)(VoidcordPluginHandle hPlugin, const char* key);
typedef int64_t (*VoidcordGetSettingIntFn)(VoidcordPluginHandle hPlugin, const char* key);
typedef size_t (*VoidcordGetSettingStringFn)(VoidcordPluginHandle hPlugin, const char* key, char* outBuf, size_t outBufSize);
typedef bool (*VoidcordSetSettingFn)(VoidcordPluginHandle hPlugin, const char* key, const char* value);
/* Register during plugin initialization. Called once per changed key after
   committing the settings. May run on the watcher thread or the SetSetting
   caller's thread. Read current values through GetSetting* and defer UI work. */
typedef void (*VoidcordSettingChangedFn)(
    const VoidcordHostApi* host, VoidcordPluginHandle hPlugin, const char* key, void* userData);
typedef bool (*VoidcordOnSettingChangedFn)(VoidcordPluginHandle hPlugin, VoidcordSettingChangedFn callback, void* userData);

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

    VoidcordDefineBoolFn DefineBool;
    VoidcordDefineIntFn DefineInt;
    VoidcordDefineStringFn DefineString;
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
