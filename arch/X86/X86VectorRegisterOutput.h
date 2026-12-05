/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#ifndef CS_X86_VECTOR_REGISTER_OUTPUT_H
#define CS_X86_VECTOR_REGISTER_OUTPUT_H

#include "X86VectorRegisterWriter.h"

#ifdef X86_VECTOR_REGISTER_TOKENS
#include "X86UnsignedImmediate.h"
/* The fixed register rows contain two or three operands. Their spellings
 * and optional immediate fit in the already cleared public operand buffer. */
static inline char *appendVectorRegisterToken(char *out,
					      const struct X86SimpleRegister *reg,
					      bool first)
{
	if (first) {
		memcpy(out, reg->name + 2, sizeof(reg->name) - 2);
		return out + reg->length;
	}
	memcpy(out, reg->name, sizeof(reg->name));
	return out + 2 + reg->length;
}

static inline void setVectorRegisterOperand(cs_x86_op *op,
					    const struct X86SimpleRegister *reg,
					    unsigned width, uint8_t access)
{
	op->type = X86_OP_REG;
	op->reg = (x86_reg)reg->reg;
	op->access = (cs_ac_type)access;
	op->size = (uint8_t)(16 << width);
}
#endif

static inline void setNumberedVectorOperand(cs_x86_op *op, unsigned reg,
					    unsigned width, uint8_t access)
{
	static const x86_reg bases[] = { X86_REG_XMM0, X86_REG_YMM0, X86_REG_ZMM0 };
	op->type = X86_OP_REG;
	op->reg = (x86_reg)(bases[width] + reg);
	op->access = (cs_ac_type)access;
	op->size = (uint8_t)(16 << width);
}

static inline void startVectorRegisters(const uint8_t *code, cs_insn *insn,
		uint16_t *insn_size, const struct VectorOutputRow *row,
		unsigned prefix)
{
	const unsigned len = prefix + 2 + row->immediate;
	*insn_size = insn->size = (uint16_t)len;
	insn->id = row->id;
	memcpy(insn->bytes, code, len);
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	memcpy(insn->mnemonic, row->mnemonic, sizeof(row->mnemonic));
	memset(insn->op_str, 0, sizeof(insn->op_str));
}

static inline cs_x86 *startVectorRegisterDetail(const uint8_t *code, cs_insn *insn,
		const struct VectorOutputRow *row, unsigned prefix, unsigned rex,
		unsigned reg_count)
{
	cs_detail *d = insn->detail;
	memset(d, 0, offsetof(cs_detail, x86) + sizeof(cs_x86));
	memcpy(d->groups, row->groups, sizeof(row->groups));
	d->groups_count = row->group_count;
	cs_x86 *x = &d->x86;
	memcpy(x->opcode, code, prefix);
	x->addr_size = 8;
	x->rex = (uint8_t)rex;
	x->modrm = code[prefix + 1];
	x->encoding.modrm_offset = (uint8_t)(prefix + 1);
	x->op_count = (uint8_t)(reg_count + row->immediate);
	return x;
}

static bool writeVectorRegisters(const uint8_t *code, cs_insn *insn,
				 uint16_t *insn_size,
				 const struct VectorOutputRow *row,
				 unsigned prefix, unsigned ll, unsigned rex,
				 unsigned first_ll, const unsigned *regs,
				 unsigned reg_count)
{
	startVectorRegisters(code, insn, insn_size, row, prefix);
#ifdef X86_VECTOR_REGISTER_TOKENS
	/* Every admitted row has two registers and may have a third. */
	const struct X86SimpleRegister *bank = vector_register_tokens[ll];
	const struct X86SimpleRegister *first =
		&vector_register_tokens[first_ll][regs[0]];
	const struct X86SimpleRegister *second = &bank[regs[1]];
	const struct X86SimpleRegister *third = reg_count == 3 ? &bank[regs[2]] : NULL;
	char *out = appendVectorRegisterToken(insn->op_str, first, true);
	out = appendVectorRegisterToken(out, second, false);
	if (third)
		out = appendVectorRegisterToken(out, third, false);
#else
	char *out = writeVectorRegister(insn->op_str, first_ll, regs[0]);
	for (unsigned n = 1; n != reg_count; ++n) {
		memcpy(out, ", ", 2);
		out = writeVectorRegister(out + 2, ll, regs[n]);
	}
#endif
#ifndef X86_VECTOR_REGISTER_TOKENS
	if (row->immediate) {
		const unsigned value = code[prefix + 2];
		memcpy(out, ", ", 2);
		out += 2;
		if (value <= HEX_THRESHOLD) {
			*out = (char)('0' + value);
		} else {
			static const char digits[] = "0123456789abcdef";
			memcpy(out, "0x", 2);
			out += 2;
			if (value >= 16)
				*out++ = digits[value >> 4];
			*out = digits[value & 15];
		}
	}
#endif
	if (insn->detail) {
		cs_x86 *x = startVectorRegisterDetail(code, insn, row, prefix, rex, reg_count);
#ifdef X86_VECTOR_REGISTER_TOKENS
		setVectorRegisterOperand(&x->operands[0], first, first_ll, row->access[0]);
		setVectorRegisterOperand(&x->operands[1], second, ll, row->access[1]);
		if (third)
			setVectorRegisterOperand(&x->operands[2], third, ll, row->access[2]);
#else
		for (unsigned n = 0; n != reg_count; ++n)
			setNumberedVectorOperand(&x->operands[n], regs[n],
						n == 0 ? first_ll : ll, row->access[n]);
#endif
		if (row->immediate) {
			x->operands[reg_count].type = X86_OP_IMM;
			x->operands[reg_count].imm = code[prefix + 2];
			x->operands[reg_count].access =
				(cs_ac_type)row->access[reg_count];
			x->operands[reg_count].size = 1;
			x->encoding.imm_offset = (uint8_t)(prefix + 2);
			x->encoding.imm_size = 1;
		}
	}
#ifdef X86_VECTOR_REGISTER_TOKENS
	if (row->immediate) {
		memcpy(out, ", ", 2);
		writeUnsignedImmediate(out + 2, code[prefix + 2]);
	}
#endif
	return true;
}

#ifdef CAPSTONE_X86_MIXED_ITERATOR
#include "X86UnsignedImmediate.h"

static inline bool writeAttVectorRegisters(const uint8_t *code, cs_insn *insn,
		uint16_t *insn_size, const struct VectorOutputRow *row,
		unsigned prefix, unsigned ll, unsigned rex, unsigned first_ll,
		const unsigned *regs, unsigned reg_count)
{
	startVectorRegisters(code, insn, insn_size, row, prefix);
	char *out = insn->op_str;
	if (row->immediate) {
		*out++ = '$';
		out = writeUnsignedImmediate(out, code[prefix + 2]);
		memcpy(out, ", ", 2);
		out += 2;
	}
	for (unsigned n = reg_count; n; --n) {
		*out++ = '%';
		out = writeVectorRegister(out, n == 1 ? first_ll : ll, regs[n - 1]);
		if (n > 1) {
			memcpy(out, ", ", 2);
			out += 2;
		}
	}
	if (insn->detail) {
		cs_x86 *x = startVectorRegisterDetail(code, insn, row, prefix, rex, reg_count);
		for (unsigned i = 0; i < reg_count; ++i) {
			const unsigned width = i ? ll : first_ll;
#ifdef X86_VECTOR_REGISTER_TOKENS
			const struct X86SimpleRegister *reg = &vector_register_tokens[width][regs[i]];
			setVectorRegisterOperand(&x->operands[x->op_count - 1 - i],
						 reg, width, row->access[i]);
#else
			setNumberedVectorOperand(&x->operands[x->op_count - 1 - i],
						 regs[i], width, row->access[i]);
#endif
		}
		if (row->immediate) {
			cs_x86_op *imm = &x->operands[0];
			imm->type = X86_OP_IMM;
			imm->imm = code[prefix + 2];
			imm->access = (cs_ac_type)row->access[reg_count];
			imm->size = 1;
			x->encoding.imm_offset = (uint8_t)(prefix + 2);
			x->encoding.imm_size = 1;
		}
	}
	return true;
}

#endif

#endif
