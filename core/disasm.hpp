#pragma once

#include <cstdint>
#include <optional>
#include <vector>

#include "pe.hpp"

namespace voidcord::Disasm {

enum class OpKind : std::uint8_t {
    Other,
    Call,
    Cmp,
    Lea,
    Mov,
    Add,
    Sub,
    Push,
    Pop,
    Xor,
    Ret,
    Nop,
    Jmp,
};

struct DecodedInsn {
    std::uint32_t Rva = 0;
    std::uint8_t Length = 0;
    OpKind Kind = OpKind::Other;
    std::optional<std::uint32_t> TargetRva;
    std::optional<std::uint64_t> Immediate;
    bool DstIsAl = false;
    bool DstIsEax = false;
    bool DstIsRax = false;
    bool DstIsRcx = false;
    bool DstIsRsp = false;
    bool SrcIsRax = false;
    bool SrcIsMemRax = false;
    bool SrcIsMemRcx = false;
    bool SrcIsMemRdx = false;
    std::int64_t MemDisp = 0;
};

std::optional<DecodedInsn> DecodeOne(
    const Pe::Image& image,
    std::uint32_t rva,
    std::uint32_t maxBytes);

std::vector<DecodedInsn> DecodeRange(
    const Pe::Image& image,
    std::uint32_t beginRva,
    std::uint32_t endRva);

} // namespace voidcord::Disasm
