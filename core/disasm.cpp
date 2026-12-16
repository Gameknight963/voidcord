#include "disasm.hpp"

#include "../third_party/zydis/Zydis.h"

namespace voidcord::Disasm {

namespace {

OpKind MapMnemonic(ZydisMnemonic mnemonic) {
    switch (mnemonic) {
        case ZYDIS_MNEMONIC_CALL: return OpKind::Call;
        case ZYDIS_MNEMONIC_CMP:  return OpKind::Cmp;
        case ZYDIS_MNEMONIC_LEA:  return OpKind::Lea;
        case ZYDIS_MNEMONIC_MOV:  return OpKind::Mov;
        case ZYDIS_MNEMONIC_ADD:  return OpKind::Add;
        case ZYDIS_MNEMONIC_SUB:  return OpKind::Sub;
        case ZYDIS_MNEMONIC_PUSH: return OpKind::Push;
        case ZYDIS_MNEMONIC_POP:  return OpKind::Pop;
        case ZYDIS_MNEMONIC_XOR:  return OpKind::Xor;
        case ZYDIS_MNEMONIC_RET:  return OpKind::Ret;
        case ZYDIS_MNEMONIC_NOP:  return OpKind::Nop;
        case ZYDIS_MNEMONIC_JMP:  return OpKind::Jmp;
        default:                  return OpKind::Other;
    }
}

ZydisDecoder MakeDecoder() {
    ZydisDecoder decoder{};
    ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
    return decoder;
}

DecodedInsn Translate(
    std::uint32_t rva,
    const ZydisDecodedInstruction& insn,
    const ZydisDecodedOperand* operands) {

    DecodedInsn out;
    out.Rva = rva;
    out.Length = insn.length;
    out.Kind = MapMnemonic(insn.mnemonic);

    if (insn.operand_count_visible >= 1) {
        const ZydisDecodedOperand& op0 = operands[0];
        if (op0.type == ZYDIS_OPERAND_TYPE_REGISTER) {
            out.DstIsAl = (op0.reg.value == ZYDIS_REGISTER_AL);
            out.DstIsEax = (op0.reg.value == ZYDIS_REGISTER_EAX);
            out.DstIsRax = (op0.reg.value == ZYDIS_REGISTER_RAX);
            out.DstIsRcx = (op0.reg.value == ZYDIS_REGISTER_RCX);
            out.DstIsRsp = (op0.reg.value == ZYDIS_REGISTER_RSP);
        } else if (op0.type == ZYDIS_OPERAND_TYPE_IMMEDIATE &&
                   (out.Kind == OpKind::Call || out.Kind == OpKind::Jmp) &&
                   op0.imm.is_relative) {
            ZyanU64 target = 0;
            if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &op0, rva, &target)) &&
                target <= 0xFFFFFFFFULL) {
                out.TargetRva = static_cast<std::uint32_t>(target);
            }
        } else if (op0.type == ZYDIS_OPERAND_TYPE_IMMEDIATE && !op0.imm.is_relative) {
            out.Immediate = op0.imm.value.u;
        } else if (op0.type == ZYDIS_OPERAND_TYPE_MEMORY) {
            out.SrcIsMemRax = (op0.mem.base == ZYDIS_REGISTER_RAX && op0.mem.index == ZYDIS_REGISTER_NONE);
            out.SrcIsMemRcx = (op0.mem.base == ZYDIS_REGISTER_RCX && op0.mem.index == ZYDIS_REGISTER_NONE);
            out.SrcIsMemRdx = (op0.mem.base == ZYDIS_REGISTER_RDX && op0.mem.index == ZYDIS_REGISTER_NONE);
            if (op0.mem.disp.has_displacement) {
                out.MemDisp = op0.mem.disp.value;
            }
        }
    }

    if (insn.operand_count_visible >= 2) {
        const ZydisDecodedOperand& op1 = operands[1];
        if (op1.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
            out.Immediate = op1.imm.value.u;
        } else if (op1.type == ZYDIS_OPERAND_TYPE_REGISTER) {
            out.SrcIsRax = (op1.reg.value == ZYDIS_REGISTER_RAX);
        } else if (op1.type == ZYDIS_OPERAND_TYPE_MEMORY) {
            if (op1.mem.base == ZYDIS_REGISTER_RIP) {
                ZyanU64 target = 0;
                if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &op1, rva, &target)) &&
                    target <= 0xFFFFFFFFULL) {
                    out.TargetRva = static_cast<std::uint32_t>(target);
                }
            } else {
                out.SrcIsMemRax = (op1.mem.base == ZYDIS_REGISTER_RAX && op1.mem.index == ZYDIS_REGISTER_NONE);
                out.SrcIsMemRcx = (op1.mem.base == ZYDIS_REGISTER_RCX && op1.mem.index == ZYDIS_REGISTER_NONE);
                out.SrcIsMemRdx = (op1.mem.base == ZYDIS_REGISTER_RDX && op1.mem.index == ZYDIS_REGISTER_NONE);
                if (op1.mem.disp.has_displacement) {
                    out.MemDisp = op1.mem.disp.value;
                }
            }
        }
    }

    return out;
}

} // namespace

std::optional<DecodedInsn> DecodeOne(
    const Pe::Image& image,
    std::uint32_t rva,
    std::uint32_t maxBytes) {

    const ZydisDecoder decoder = MakeDecoder();
    ZydisDecodedInstruction insn{};
    ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT]{};

    const ZyanStatus status = ZydisDecoderDecodeFull(
        &decoder, image.Ptr(rva), maxBytes, &insn, operands);
    if (!ZYAN_SUCCESS(status)) {
        return std::nullopt;
    }

    return Translate(rva, insn, operands);
}

std::vector<DecodedInsn> DecodeRange(
    const Pe::Image& image,
    std::uint32_t beginRva,
    std::uint32_t endRva) {

    std::vector<DecodedInsn> result;
    if (endRva <= beginRva) {
        return result;
    }

    const ZydisDecoder decoder = MakeDecoder();
    ZydisDecodedInstruction insn{};
    ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT]{};

    std::uint32_t cur = beginRva;
    while (cur < endRva) {
        const std::uint32_t remaining = endRva - cur;
        const ZyanStatus status = ZydisDecoderDecodeFull(
            &decoder, image.Ptr(cur), remaining, &insn, operands);
        if (!ZYAN_SUCCESS(status)) {
            ++cur;
            continue;
        }
        result.push_back(Translate(cur, insn, operands));
        cur += insn.length;
    }

    return result;
}

} // namespace voidcord::Disasm
