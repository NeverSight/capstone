/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#ifndef CS_X86_SIMPLE_OUTPUT_H
#define CS_X86_SIMPLE_OUTPUT_H

#include <stddef.h>
#include <string.h>
#include <capstone/capstone.h>
#include "../../utils.h"

/* The generated records describe the same register operands and implicit
 * effects as the ordinary Intel printer. Only the public x86 prefix of the
 * detail allocation belongs to this decoder. */
struct X86SimpleOperand {
	uint16_t reg;
	uint8_t size;
	uint8_t access;
};

/* All generated operand spellings, including their terminator, fit here. */
enum { X86_SIMPLE_OPERAND_CAPACITY = 12 };

struct X86SimpleOutput {
	unsigned int id;
	char mnemonic[12];
#ifdef CAPSTONE_X86_COMPACT_SCALAR_ROWS
	char operands[X86_SIMPLE_OPERAND_CAPACITY];
	uint8_t groups[4];
#else
	char operands[20];
#endif
	uint64_t flags;
	uint16_t reads[4];
	uint16_t writes[4];
#ifndef CAPSTONE_X86_COMPACT_SCALAR_ROWS
	uint8_t groups[4];
#endif
	uint8_t read_count, write_count, group_count, operand_count;
	uint8_t address_size, modrm_offset, imm_offset, imm_size;
	struct X86SimpleOperand ops[2];
};

struct VectorOutputRow {
	uint16_t id;
	char mnemonic[16];
	uint8_t group_count, groups[4], access[4], immediate;
};

struct X86SimpleRegister {
	uint16_t reg;
	uint8_t length;
	char name[8];
};

enum X86SimpleForm {
	X86_SIMPLE_FIXED,
	X86_SIMPLE_RM_REG,
	X86_SIMPLE_REG_RM,
	X86_SIMPLE_RELATIVE,
};

/* This plan gets its ALU row from ModR/M.reg. Its low bits select the
 * same register-only operand check as a register pair. */
#ifdef X86_AMD64_MODRM_PLANS
#define X86_SCALAR_PLAN_MASK 0x07ffu
#else
#define X86_SCALAR_PLAN_MASK UINT16_MAX
#endif
#define X86_PLAN_GROUP1_IMMEDIATE ((X86_SCALAR_PLAN_MASK & ~3u) | X86_SIMPLE_REG_RM)

/* The vector escape uses the next reserved plan and has no register-pair ModR/M. */
#define X86_PLAN_PUSH_IMMEDIATE ((X86_SCALAR_PLAN_MASK & ~7u) | X86_SIMPLE_FIXED)
#define X86_PLAN_VECTOR X86_SCALAR_PLAN_MASK
#define X86_PLAN_SHIFT_IMM8 ((X86_SCALAR_PLAN_MASK & ~3u) | X86_SIMPLE_RM_REG)
#define X86_PLAN_MOV_REG_IMM32 ((X86_SCALAR_PLAN_MASK & ~3u) | X86_SIMPLE_FIXED)

CAPSTONE_INTERNAL bool
X86_writeMemoryOutput(const uint8_t *code, size_t size, cs_insn *insn,
		      uint16_t *insn_size, const struct X86SimpleOutput *row,
		      const struct X86SimpleRegister regs[4][16]);

CAPSTONE_INTERNAL void X86_writeImmediateOutput(
	const uint8_t *code, cs_insn *insn, uint16_t *insn_size, uint8_t rex,
	const struct X86SimpleOutput *row, const struct X86SimpleRegister *reg);

CAPSTONE_INTERNAL bool
X86_writeVectorOutput(const uint8_t *code, size_t size, cs_insn *insn,
		      uint16_t *insn_size, const struct X86SimpleRegister *regs,
		      bool wide);

/* The caller has identified a three-byte VEX prefix in the fixed-mode iterator. */
CAPSTONE_INTERNAL bool
X86_writeVexRegisterImmediate(cs_struct *handle, const uint8_t *code,
			      size_t size, cs_insn *insn, uint16_t *insn_size,
			      const struct X86SimpleRegister regs[4][16],
			      bool wide);

CAPSTONE_INTERNAL bool
X86_writeVex3Output(cs_struct *handle, const uint8_t *code, size_t size,
		    cs_insn *insn, uint16_t *insn_size,
		    const struct X86SimpleRegister regs[4][16], bool wide);

/* Six bytes, bare EVEX, register ModR/M and 64-bit mode were checked by the iterator. */
CAPSTONE_INTERNAL bool X86_writePlainEvexRegisters(cs_struct *handle,
						   const uint8_t *code,
						   size_t size, cs_insn *insn,
						   uint16_t *insn_size);
/* The iterator checked the ten-byte RIP-relative encoding and 64-bit mode. */
CAPSTONE_INTERNAL bool X86_writeEvexRipMemory(cs_struct *handle,
					      const uint8_t *code,
					      cs_insn *insn,
					      uint16_t *insn_size);
/* Externalizing the broadcast reader preserves Clang's surrounding code.
 * Other compilers retain the established static reader. */
#if defined(__clang__)
#define CAPSTONE_X86_EVEX_MEMORY_OUTPUT
CAPSTONE_INTERNAL bool
X86_writeEvexMemoryOutput(const uint8_t *code, size_t size, cs_insn *insn,
			  uint16_t *insn_size,
			  const struct X86SimpleRegister *regs);

/* These private entries require six bytes, checked by writeEvexOutput. */
CAPSTONE_INTERNAL bool
X86_writeEvexMemoryDispatch(const uint8_t *code, size_t size, cs_insn *insn,
			    uint16_t *insn_size,
			    const struct X86SimpleRegister *regs);
CAPSTONE_INTERNAL bool
X86_writeEvexBroadcastPrechecked(const uint8_t *code, size_t size,
				 cs_insn *insn, uint16_t *insn_size,
				 const struct X86SimpleRegister *regs);

#endif

static inline char *X86_writeDisp8(char *out, int displacement)
{
	if (displacement) {
		const unsigned magnitude = displacement < 0 ? -displacement :
							      displacement;
		memcpy(out, displacement < 0 ? " - " : " + ", 3);
		out += 3;
		if (magnitude <= HEX_THRESHOLD) {
			*out++ = (char)('0' + magnitude);
		} else {
			static const char digits[] = "0123456789abcdef";
			memcpy(out, "0x", 2);
			out += 2;
			if (magnitude >= 16)
				*out++ = digits[magnitude >> 4];
			*out++ = digits[magnitude & 15];
		}
	}
	return out;
}

/* The caller owns index admission, including the public EIZ/RIZ spelling. */
static inline char *X86_writeScaledIndex(char *out,
					 const struct X86SimpleRegister *index,
					 unsigned scale_bits)
{
	memcpy(out, " + ", 3);
	out += 3;
	memcpy(out, index->name, sizeof(index->name));
	out += index->length;
	if (scale_bits) {
		*out++ = '*';
		*out++ = (char)('0' + (1u << scale_bits));
	}
	return out;
}

static inline int32_t X86_readDisp32(const uint8_t *p)
{
	return (int32_t)((uint32_t)p[0] | (uint32_t)p[1] << 8 |
			 (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24);
}

static inline char *X86_writeDisplacement(char *out, int32_t displacement)
{
	if (displacement >= -128 && displacement <= 127)
		return X86_writeDisp8(out, displacement);
	memcpy(out, displacement < 0 ? " - 0x" : " + 0x", 5);
	out += 5;
	uint32_t magnitude = displacement < 0 ? 0u - (uint32_t)displacement :
						(uint32_t)displacement;
	char digits[8], *start = digits + sizeof(digits);
	do {
		*--start = "0123456789abcdef"[magnitude & 15];
		magnitude >>= 4;
	} while (magnitude);
	const size_t length = (size_t)(digits + sizeof(digits) - start);
	memcpy(out, start, length);
	return out + length;
}

static inline void X86_writeSimpleDetail(cs_detail *detail,
					 const struct X86SimpleOutput *row,
					 uint8_t opcode, uint8_t rex,
					 uint8_t modrm, uint16_t first,
					 uint16_t second)
{
	memset(detail, 0, offsetof(cs_detail, x86) + sizeof(cs_x86));
	memcpy(detail->regs_read, row->reads, sizeof(row->reads));
	memcpy(detail->regs_write, row->writes, sizeof(row->writes));
	memcpy(detail->groups, row->groups, sizeof(row->groups));
	detail->regs_read_count = row->read_count;
	detail->regs_write_count = row->write_count;
	detail->groups_count = row->group_count;
	cs_x86 *x86 = &detail->x86;
	x86->addr_size = row->address_size;
	x86->opcode[0] = opcode;
	x86->eflags = row->flags;
	x86->rex = rex;
	x86->modrm = modrm;
	x86->encoding.modrm_offset = row->modrm_offset;
	x86->encoding.imm_offset = row->imm_offset;
	x86->encoding.imm_size = row->imm_size;
	x86->op_count = row->operand_count;
	for (unsigned i = 0; i < x86->op_count; ++i) {
		cs_x86_op *op = &x86->operands[i];
		op->type = X86_OP_REG;
		op->reg = (x86_reg)(i ? second : first);
		op->size = row->ops[i].size;
		op->access = (cs_ac_type)row->ops[i].access;
	}
}

#endif
