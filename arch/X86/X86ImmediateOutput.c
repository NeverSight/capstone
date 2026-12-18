/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#ifdef CAPSTONE_HAS_X86
#include "../../cs_priv.h"

#if !defined(CAPSTONE_DIET) && !defined(CAPSTONE_X86_REDUCE) && \
	defined(CAPSTONE_USE_SYS_DYN_MEM) && \
	!defined(CAPSTONE_HAS_OSXKERNEL) && !defined(_KERNEL_MODE) && \
	!defined(_WIN32_WCE)
#include "X86SimpleOutput.h"

#ifdef X86_MIXED_PUBLIC_ITER_ROUTE
#include "../../MathExtras.h"
#define X86_MIXED_REGISTER_IMMEDIATE
#endif
#include "X86RegisterImmediateOutput.h"
#undef X86_MIXED_REGISTER_IMMEDIATE

#ifdef X86_MIXED_PUBLIC_ITER_ROUTE
/* The generated PUSH row has just an immediate. ALU and shift rows
 * have a register followed by an immediate. Skip the temporary register
 * operand normally written in the last slot. */
static inline void writeImmediateDetail(cs_detail *detail,
					const struct X86SimpleOutput *row,
					uint8_t opcode, uint8_t rex,
					uint8_t modrm, uint16_t reg,
					bool has_reg)
{
	memset(detail, 0, offsetof(cs_detail, x86) + sizeof(cs_x86));
	X86_fillSimpleMetadata(detail, row, opcode, rex, modrm);
	cs_x86_op *ops = detail->x86.operands;
	ops[0].size = row->ops[0].size;
	ops[0].access = (cs_ac_type)row->ops[0].access;
	if (has_reg) {
		ops[0].type = X86_OP_REG;
		ops[0].reg = (x86_reg)reg;
		ops[1].size = row->ops[1].size;
		ops[1].access = (cs_ac_type)row->ops[1].access;
	}
}
#endif

static void writePushImmediate(cs_insn *insn, const uint8_t *code,
			       const struct X86SimpleOutput *row, bool wide,
			       uint16_t *insn_size)
{
	const bool imm8 = code[0] == 0x6a;
	const unsigned length = imm8 ? 2 : 5;
	int64_t value;
	if (imm8)
		value = (int8_t)code[1];
	else {
		uint32_t raw = (uint32_t)code[1] | (uint32_t)code[2] << 8 |
			       (uint32_t)code[3] << 16 |
			       (uint32_t)code[4] << 24;
		value = wide ? (int64_t)(int32_t)raw : (int64_t)raw;
	}
	*insn_size = insn->size = length;
	insn->id = row->id;
#ifdef X86_MIXED_PUBLIC_ITER_ROUTE
	if (imm8)
		memcpy(insn->bytes, code, 2);
	else
		memcpy(insn->bytes, code, 5);
#else
	memcpy(insn->bytes, code, length);
#endif
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	memcpy(insn->mnemonic, row->mnemonic, sizeof(row->mnemonic));
	memset(insn->op_str, 0, sizeof(insn->op_str));
	char *out = insn->op_str;
	if (value < 0)
		*out++ = '-';
	writeUnsignedImmediate(out,
			       value < 0 ? (uint64_t)-value : (uint64_t)value);
	if (insn->detail) {
#ifdef X86_MIXED_PUBLIC_ITER_ROUTE
		writeImmediateDetail(insn->detail, row, code[0], 0, 0, 0,
				     false);
#else
		X86_writeSimpleDetail(insn->detail, row, code[0], 0, 0, 0, 0);
#endif
		cs_x86_op *op = &insn->detail->x86.operands[0];
		op->type = X86_OP_IMM;
		op->imm = value;
	}
}

/* The /digit selects the same flags and register access as the corresponding
 * ALU register pair. The immediate's public width follows the destination. */
static void writeRegisterImmediate(cs_insn *insn,
				   const struct X86SimpleOutput *row,
				   const struct X86SimpleRegister *reg,
				   const uint8_t *code, uint8_t rex,
				   uint8_t modrm, uint8_t opcode,
				   uint16_t *insn_size)
{
	const unsigned offset = 2 + (rex != 0);
	const bool shift = opcode == 0xc1;
	const bool imm32 = opcode == 0x81;
	const unsigned imm_size = imm32 ? 4 : 1;
	int64_t immediate;
	if (imm32) {
		uint32_t raw = (uint32_t)X86_readDisp32(code + offset);
		immediate = (rex & 8) ? (int64_t)(int32_t)raw : (int64_t)raw;
	} else {
		immediate = shift ? code[offset] : (int8_t)code[offset];
	}
	const unsigned group = (modrm >> 3) & 7;
	const bool logical = !shift && (group == 1 || group == 4 || group == 6);
	const bool wide = (rex & 8) != 0;
	const bool negative = !logical && immediate < 0;
	const uint64_t value =
		logical ? (wide ? (uint64_t)(int64_t)immediate :
				  (uint32_t)immediate) :
			  (uint64_t)(negative ? -immediate : immediate);
	insn->id = row->id;
	*insn_size = insn->size = (uint16_t)(offset + imm_size);
#ifdef X86_MIXED_PUBLIC_ITER_ROUTE
	/* All admitted forms have at least three bytes. Without REX,
	 * the last byte of this copy overlaps the immediate. */
	memcpy(insn->bytes, code, 3);
	if (imm32)
		memcpy(insn->bytes + offset, code + offset, 4);
	else
		insn->bytes[offset] = code[offset];
#else
	memcpy(insn->bytes, code, insn->size);
#endif
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	memcpy(insn->mnemonic, row->mnemonic, sizeof(row->mnemonic));
	memset(insn->op_str, 0, sizeof(insn->op_str));
	memcpy(insn->op_str, reg->name, sizeof(reg->name));
	char *out = insn->op_str + reg->length;
	memcpy(out, ", ", 2);
	out += 2;
	if (negative)
		*out++ = '-';
	writeUnsignedImmediate(out, value);
	if (insn->detail) {
#ifdef X86_MIXED_PUBLIC_ITER_ROUTE
		writeImmediateDetail(insn->detail, row, opcode, rex, modrm,
				     reg->reg, true);
#else
		X86_writeSimpleDetail(insn->detail, row, opcode, rex, modrm,
				      reg->reg, 0);
#endif
		cs_x86 *x = &insn->detail->x86;
		x->operands[1].type = X86_OP_IMM;
		x->operands[1].imm = logical && !wide ?
					     (int64_t)(uint32_t)immediate :
					     immediate;
		if (!shift)
			x->operands[1].access = 0;
		x->encoding.imm_offset = (uint8_t)offset;
		x->encoding.imm_size = (uint8_t)imm_size;
	}
}

void X86_writeImmediateOutput(const uint8_t *code, cs_insn *insn,
			      uint16_t *insn_size, uint8_t rex,
			      const struct X86SimpleOutput *row,
			      const struct X86SimpleRegister *reg)
{
	const uint8_t opcode = code[rex != 0];
	if (opcode == 0x68 || opcode == 0x6a)
		writePushImmediate(insn, code, row, row->address_size == 8,
				   insn_size);
	else if ((opcode & 0xf8) == 0xb8)
		writeUnsignedRegisterImmediate(insn, row, reg, code, rex, 0,
					       1 + (rex != 0), 4, insn_size);
	else
		writeRegisterImmediate(insn, row, reg, code, rex,
				       code[1 + (rex != 0)], opcode, insn_size);
}
#endif
#endif
