/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#ifndef CS_X86_VECTOR_REGISTER_OUTPUT_H
#define CS_X86_VECTOR_REGISTER_OUTPUT_H

#include "X86VectorRegisterWriter.h"

#ifdef X86_VECTOR_REGISTER_TOKENS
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

#include "X86VectorImmediate.h"

static inline void appendVectorImmediate(char *out, uint8_t value)
{
	memcpy(out, ", ", 2);
	writeVectorImmediateByte(out + 2, value);
}

#ifdef X86_MIXED_EVEX_REGISTER_WIDTHS
static inline __attribute__((always_inline)) bool
writeVectorRegisterWidths(const uint8_t *code, cs_insn *insn,
#else
#ifdef X86_VECTOR_TOKENS_ONLY
static inline __attribute__((always_inline)) bool
#else
static bool
#endif
writeVectorRegisters(const uint8_t *code, cs_insn *insn,
#endif
				 uint16_t *insn_size,
				 const struct VectorOutputRow *row,
				 unsigned prefix, unsigned ll, unsigned rex,
				 unsigned first_ll, const unsigned *regs,
				 unsigned reg_count
#ifdef X86_MIXED_EVEX_REGISTER_WIDTHS
				 , unsigned last_ll
#endif
)
{
	const unsigned len = prefix + 2 + row->immediate;
	*insn_size = insn->size = (uint16_t)len;
	insn->id = row->id;
#ifdef X86_VECTOR_REGISTER_TOKENS
	/* The VEX and EVEX register forms contain 4 to 7 bytes. Copy the
	 * leading and trailing words without reading beyond the instruction. */
	memcpy(insn->bytes, code, 4);
	memcpy(insn->bytes + len - 4, code + len - 4, 4);
#else
	memcpy(insn->bytes, code, len);
#endif
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	memcpy(insn->mnemonic, row->mnemonic, sizeof(row->mnemonic));
	memset(insn->op_str, 0, sizeof(insn->op_str));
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
#ifdef X86_MIXED_EVEX_REGISTER_WIDTHS
		const unsigned width = n == reg_count - 1 ? last_ll : ll;
#else
		const unsigned width = ll;
#endif
		out = writeVectorRegister(out + 2, width, regs[n]);
	}
#endif
#ifndef X86_VECTOR_REGISTER_TOKENS
	if (row->immediate)
		appendVectorImmediate(out, code[prefix + 2]);
#endif
	if (insn->detail) {
		cs_detail *d = insn->detail;
#if defined(X86_VECTOR_TOKENS_ONLY) && defined(__clang__) && \
	__clang_major__ >= 16
		/* Keep the decoded operands live across the fixed-size clear. */
		__builtin_memset_inline(
			d, 0, offsetof(cs_detail, x86) + sizeof(cs_x86));
#else
		memset(d, 0, offsetof(cs_detail, x86) + sizeof(cs_x86));
#endif
		memcpy(d->groups, row->groups, sizeof(row->groups));
		d->groups_count = row->group_count;
		cs_x86 *x = &d->x86;
#ifdef X86_VECTOR_REGISTER_TOKENS
		/* The prefix has 2 to 4 bytes. The rest of opcode stays zero. */
		memcpy(x->opcode, code, 2);
		memcpy(x->opcode + prefix - 2, code + prefix - 2, 2);
#else
		memcpy(x->opcode, code, prefix);
#endif
		x->addr_size = 8;
		x->rex = (uint8_t)rex;
		x->modrm = code[prefix + 1];
		x->encoding.modrm_offset = (uint8_t)(prefix + 1);
		x->op_count = (uint8_t)(reg_count + row->immediate);
#ifdef X86_VECTOR_REGISTER_TOKENS
		setVectorRegisterOperand(&x->operands[0], first, first_ll, row->access[0]);
		setVectorRegisterOperand(&x->operands[1], second, ll, row->access[1]);
		if (third)
			setVectorRegisterOperand(&x->operands[2], third, ll, row->access[2]);
#else
		static const x86_reg bases[] = { X86_REG_XMM0, X86_REG_YMM0,
						 X86_REG_ZMM0 };
		for (unsigned n = 0; n != reg_count; ++n) {
			cs_x86_op *op = &x->operands[n];
			op->type = X86_OP_REG;
#ifdef X86_MIXED_EVEX_REGISTER_WIDTHS
			const unsigned width = n == 0 ? first_ll :
					       n == reg_count - 1 ? last_ll : ll;
#else
			const unsigned width = n == 0 ? first_ll : ll;
#endif
			op->reg = (x86_reg)(bases[width] + regs[n]);
			op->access = (cs_ac_type)row->access[n];
			op->size = (uint8_t)(16 << width);
		}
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
	if (row->immediate)
		appendVectorImmediate(out, code[prefix + 2]);
#endif
	return true;
}


#endif
