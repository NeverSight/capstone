/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#ifndef CS_X86_INTEL32_SSE_OUTPUT_H
#define CS_X86_INTEL32_SSE_OUTPUT_H

#include "X86LegacyVectorRow32.h"

CAPSTONE_INTERNAL char *X86_writeVex32Absolute(char *out, uint32_t value);

enum X86Legacy32Form {
	X86_LEGACY32_GENERAL,
	X86_LEGACY32_MEMORY,
	X86_LEGACY32_PAIR,
};

static inline __attribute__((always_inline)) bool
writeLegacy32VectorRecordForBank(const uint8_t *code, size_t size, cs_insn *insn,
				 uint16_t *length, unsigned header, unsigned plan,
				 const struct X86LegacyVectorRow32 rows[][2], bool vex,
				 unsigned bank, enum X86Legacy32Form form)
{
	const bool primary = form != X86_LEGACY32_GENERAL;
	const unsigned opcode = code[header - 2];
	if (!plan)
		return false;
	const unsigned modrm = code[header - 1];
	const unsigned mod = modrm >> 6, rm = modrm & 7;
	const bool memory = mod != 3, sib = memory && rm == 4;
	/* writeIntel32Vector selects the form from this same ModR/M byte
	 * after checking the entire header. Other callers use GENERAL. */
	if (primary)
		__builtin_assume((form == X86_LEGACY32_PAIR) != memory);
	const bool absolute = !mod && rm == 5;
	const struct X86LegacyVectorRow32 *row = &rows[plan][memory];
	const unsigned offset = header + sib;
	const unsigned disp_size = !memory ? 0 : mod == 2 || absolute ? 4 : mod;
	const unsigned imm_offset = offset + disp_size;
	const unsigned extent = imm_offset + row->immediate;
	if (size < extent)
		return false;
	const unsigned address = sib ? code[header] : 0;
	const unsigned base_n = sib ? address & 7 : rm;
	const unsigned index_n = (address >> 3) & 7;
	if (sib && ((!mod && base_n == 5) || (index_n == 4 && address != 0x24)))
		return false;
	const unsigned scale = address >> 6;
	const int32_t disp = disp_size == 4 ? X86_readDisp32(code + offset) :
			     disp_size == 1 ? (int8_t)code[offset] : 0;
	const uint8_t immediate = row->immediate ? code[imm_offset] : 0;
	const unsigned field = (modrm >> 3) & 7;
	const unsigned memory_operand = !row->store;
	const unsigned regs[] = { row->store ? rm : field, row->store ? field : rm };

	const struct X86SimpleRegister *base = &x86_simple_registers[2][base_n];
	const struct X86SimpleRegister *index =
		sib && index_n != 4 ? &x86_simple_registers[2][index_n] : NULL;

	insn->id = row->id;
	*length = insn->size = (uint16_t)extent;
	if (primary) {
		if (extent >= 8) {
			memcpy(insn->bytes, code, 8);
			memcpy(insn->bytes + extent - 8, code + extent - 8, 8);
		} else if (extent >= 4) {
			memcpy(insn->bytes, code, 4);
			memcpy(insn->bytes + extent - 4, code + extent - 4, 4);
		} else {
			memcpy(insn->bytes, code, 2);
			insn->bytes[2] = code[2];
		}
	} else {
		memcpy(insn->bytes, code, extent);
	}

	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	memcpy(insn->mnemonic, row->mnemonic, sizeof(row->mnemonic));
	char *out = insn->op_str;
	if (primary && !memory) {
		/* Two legacy XMM operands always have single-digit names. */
		static const char operands[] = "xmm0, xmm0";
		uint64_t first;
		uint16_t last;
		memcpy(&first, operands, sizeof(first));
		memcpy(&last, operands + sizeof(first), sizeof(last));
		first |= (uint64_t)regs[0] << 24;
		last |= (uint16_t)(regs[1] << 8);
		memcpy(out, &first, sizeof(first));
		memcpy(out + sizeof(first), &last, sizeof(last));
		out += sizeof(first) + sizeof(last);
		memset(out, 0, sizeof(insn->op_str) - sizeof(first) - sizeof(last));
	} else {
		memset(out, 0, sizeof(insn->op_str));
		for (unsigned i = 0; i < 2; ++i) {
			if (i) {
				memcpy(out, ", ", 2);
				out += 2;
			}
			if (!memory || i != memory_operand) {
				if (bank == X86_REG_MM0) {
					const char name[3] = { 'm', 'm', (char)('0' + regs[i]) };
					memcpy(out, name, sizeof(name));
					out += sizeof(name);
				} else if (primary) {
					/* In both memory orders the XMM operand is
					 * ModR/M.reg, always a single digit. */
					uint32_t name;
					memcpy(&name, "xmm0", sizeof(name));
					name |= (uint32_t)field << 24;
					memcpy(out, &name, sizeof(name));
					out += sizeof(name);
				} else {
					out = writeVectorRegister(out, 0, regs[i]);
				}
				continue;
			}
			const unsigned bytes = row->sizes[i];
			if (bytes == 16) {
				memcpy(out, "xmmword ptr [", 13);
				out += 13;
			} else {
				memcpy(out, bytes == 8 ? "qword ptr [" : "dword ptr [", 11);
				out += 11;
			}
			if (absolute) {
				/* op_str is already clear, including the unused digits
				 * after a short absolute address. */
				out = primary ? X86_writeVex32Absolute(out, (uint32_t)disp) :
						writeUnsignedImmediate(out, (uint32_t)disp);
			} else {
				memcpy(out, base->name, sizeof(base->name));
				out += base->length;
				if (index)
					out = X86_writeScaledIndex(out, index, scale);
				out = primary ? X86_writePaddedDisplacement(out, disp) :
						X86_writeDisplacement(out, disp);
			}
			*out++ = ']';
		}
	}
	if (row->immediate) {
		memcpy(out, ", ", 2);
		writeUnsignedImmediate(out + 2, immediate);
	}

	if (insn->detail) {
		cs_detail *detail = insn->detail;
		memset(detail, 0, offsetof(cs_detail, x86) + sizeof(cs_x86));
		detail->groups_count = row->group_count;
		memcpy(detail->groups, row->groups, sizeof(row->groups));
		cs_x86 *x86 = &detail->x86;
		if (vex) {
			memcpy(x86->opcode, code, 2);
		} else {
			x86->prefix[2] = code[0] == 0x66 ? 0x66 : 0;
			x86->opcode[0] = 0x0f;
			x86->opcode[1] = (uint8_t)opcode;
		}
		x86->addr_size = 4;
		x86->modrm = (uint8_t)modrm;
		x86->encoding.modrm_offset = (uint8_t)(header - 1);
		x86->op_count = 2 + row->immediate;
		const unsigned immediate_operand = 2;
		const unsigned first_register = 0;

		if (disp_size) {
			x86->encoding.disp_offset = (uint8_t)offset;
			x86->encoding.disp_size = (uint8_t)disp_size;
		}
		if (row->immediate) {
			x86->encoding.imm_offset = (uint8_t)imm_offset;
			x86->encoding.imm_size = 1;
			cs_x86_op *imm = &x86->operands[immediate_operand];
			imm->type = X86_OP_IMM;
			imm->imm = immediate;
			imm->size = row->sizes[immediate_operand];
			imm->access = (cs_ac_type)row->access[immediate_operand];
		}
		for (unsigned i = 0; i < 2; ++i) {
			const unsigned pos = i + first_register;
			cs_x86_op *op = &x86->operands[pos];
			op->size = row->sizes[pos];
			op->access = (cs_ac_type)row->access[pos];
			if (memory && i == memory_operand) {
				op->type = X86_OP_MEM;
				op->mem.base = absolute ? X86_REG_INVALID : (x86_reg)base->reg;
				op->mem.index = index ? (x86_reg)index->reg : X86_REG_INVALID;
				op->mem.scale = 1u << scale;
				op->mem.disp = x86->disp = disp;
				if (sib) {
					x86->sib = (uint8_t)address;
					x86->sib_base = op->mem.base;
					x86->sib_index = op->mem.index;
					x86->sib_scale = (int8_t)op->mem.scale;
				}
			} else {
				op->type = X86_OP_REG;
				op->reg = (x86_reg)(bank + regs[i]);
			}
		}
	}
	return true;
}
static inline __attribute__((always_inline)) bool
writeLegacy32VectorRecord(const uint8_t *code, size_t size, cs_insn *insn,
			  uint16_t *length, unsigned header, unsigned plan,
			  const struct X86LegacyVectorRow32 rows[][2], bool vex)
{
	return writeLegacy32VectorRecordForBank(code, size, insn, length, header, plan,
						rows, vex, X86_REG_XMM0,
						X86_LEGACY32_GENERAL);
}

#define X86_INTEL32_VECTOR_ROWS __attribute__((section(".cs_x86_intel32_vector_rodata")))
#include "X86GenIntel32PlainRows.inc"
#include "X86GenIntel32LegacyRows.inc"
#include "X86GenIntel32ScalarRows.inc"
#undef X86_INTEL32_VECTOR_ROWS

#define X86_SSE32_EXTRA_ROWS __attribute__((section(".cs_x86_intel32_legacy_memory_rodata")))
#include "X86GenIntel32PlainMemoryRows.inc"
#include "X86GenIntel32MMXRows.inc"
#include "X86GenIntel32LegacyMemoryRows.inc"
#undef X86_SSE32_EXTRA_ROWS

/* Reuse the canonical SSE2 rows shared with the AMD64 immediate writer. */
#pragma clang section rodata = ".cs_x86_intel32_legacy_memory_rodata"
#include "X86GenLegacyRegisterImmediates.inc"
#pragma clang section rodata = ".cs_x86_intel32_vector_rodata"

/* The caller checked 66 0F, a register ModR/M and the opcode range. */
static __attribute__((noinline, section(".cs_x86_intel32_legacy_memory_text"))) bool
writeIntel32ShiftImmediate(const uint8_t *code, size_t size, cs_insn *insn,
			   uint16_t *length)
{
	if (size < 5)
		return false;
	const unsigned opcode = code[2], modrm = code[3];
	const unsigned plan = legacy_immediate_plans[opcode - 0x70][(modrm >> 3) & 7];
	if (!plan)
		return false;
	const struct VectorOutputRow *row = &legacy_immediate_rows[plan - 1];
	const unsigned rm = modrm & 7, value = code[4];

	*length = insn->size = 5;
	insn->id = row->id;
	memcpy(insn->bytes, code, 5);
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	memcpy(insn->mnemonic, row->mnemonic, sizeof(row->mnemonic));
	memset(insn->op_str, 0, sizeof(insn->op_str));
	const char reg[4] = { 'x', 'm', 'm', (char)('0' + rm) };
	memcpy(insn->op_str, reg, sizeof(reg));
	memcpy(insn->op_str + 4, ", ", 2);
	writeUnsignedImmediate(insn->op_str + 6, value);

	if (insn->detail) {
		cs_detail *d = insn->detail;
		memset(d, 0, offsetof(cs_detail, x86) + sizeof(cs_x86));
		d->groups_count = row->group_count;
		memcpy(d->groups, row->groups, sizeof(row->groups));
		cs_x86 *x86 = &d->x86;
		x86->prefix[2] = 0x66;
		x86->opcode[0] = 0x0f;
		x86->opcode[1] = (uint8_t)opcode;
		x86->addr_size = 4;
		x86->modrm = (uint8_t)modrm;
		x86->encoding.modrm_offset = 3;
		x86->encoding.imm_offset = 4;
		x86->encoding.imm_size = 1;
		x86->op_count = 2;
		x86->operands[0].type = X86_OP_REG;
		x86->operands[0].reg = (x86_reg)(X86_REG_XMM0 + rm);
		x86->operands[0].size = 16;
		x86->operands[0].access = (cs_ac_type)row->access[0];
		x86->operands[1].type = X86_OP_IMM;
		x86->operands[1].imm = value;
		x86->operands[1].size = 1;
		x86->operands[1].access = (cs_ac_type)row->access[1];
	}
	return true;
}

static __attribute__((noinline, section(".cs_x86_intel32_legacy_memory_text"))) bool
writeIntel32MMX(const uint8_t *code, size_t size, cs_insn *insn, uint16_t *length,
		unsigned plan)
{
	return writeLegacy32VectorRecordForBank(code, size, insn, length, 3, plan,
						intel32_mmx_rows, false, X86_REG_MM0,
						X86_LEGACY32_GENERAL);
}

#define X86_INTEL32_WORD_SHUFFLE_ROWS __attribute__((section(".cs_x86_intel32_word_shuffle_rodata")))
#include "X86GenIntel32WordShuffleRows.inc"
#undef X86_INTEL32_WORD_SHUFFLE_ROWS

/* The caller checked F2/F3 0F 70 and the ModR/M extent. */
static __attribute__((noinline, section(".cs_x86_intel32_word_shuffle_text"))) bool
writeIntel32WordShuffle(const uint8_t *code, size_t size, cs_insn *insn,
			uint16_t *length, unsigned lead)
{
	return writeLegacy32VectorRecord(code, size, insn, length, 4,
					1 + (lead & 1), intel32_word_shuffle_rows, false);
}

CAPSTONE_INTERNAL bool X86_writeIntel32LegacyMiss(
	const uint8_t *code, size_t size, cs_insn *insn, uint16_t *length,
	unsigned lead);

/* The ordinary table missed. Try one of the remaining admitted forms. */
__attribute__((noinline, section(".cs_x86_intel32_legacy_memory_text")))
CAPSTONE_INTERNAL bool X86_writeIntel32LegacyMissBase(const uint8_t *code, size_t size, cs_insn *insn,
				   uint16_t *length, unsigned lead)
{
	if (lead != 0x0f && lead != 0x66) {
		if ((lead & 0xfe) == 0xf2 && code[2] == 0x70) {
			__attribute__((musttail)) return writeIntel32WordShuffle(
				code, size, insn, length, lead);
		}
		return false;
	}
	const bool plain = lead == 0x0f;
	const unsigned header = plain ? 3 : 4;
	const unsigned opcode = code[header - 2];
	if (plain) {
		const unsigned mmx = intel32_mmx_plans[0][opcode];
		if (mmx)
			return writeIntel32MMX(code, size, insn, length, mmx);
	}
	if (code[header - 1] >= 0xc0)
		return !plain && opcode - 0x71 < 3 &&
		       writeIntel32ShiftImmediate(code, size, insn, length);
	const unsigned plan = plain ? intel32_plain_memory_plans[0][opcode] :
				      intel32_legacy_memory_plans[0][opcode];
	const struct X86LegacyVectorRow32 (*rows)[2] = plain ?
		intel32_plain_memory_rows : intel32_legacy_memory_rows;
	return writeLegacy32VectorRecord(code, size, insn, length, header, plan, rows, false);
}

/* These map entries validate both the mandatory prefix and the opcode. */
__attribute__((noinline, section(".cs_x86_i386_sse_leaf_text")))
static bool writeIntel32Vector(const uint8_t *code, size_t size, cs_insn *insn,
			      uint16_t *length, unsigned lead)
{
	const unsigned header = lead == 0x0f ? 3 : 4;
	if (size < header || (header == 4 && code[1] != 0x0f))
		return false;

	const unsigned opcode = code[header - 2];
	const struct X86LegacyVectorRow32 (*rows)[2];
	const uint8_t *plans;
	if (lead == 0x0f) {
		/* 0F 12/16 use different rows for an XMM or memory source. */
		if ((opcode & 0xfb) == 0x12) {
			rows = intel32_plain_memory_rows;
			plans = intel32_plain_memory_plans[0];
		} else {
			rows = intel32_plain_rows;
			plans = intel32_plain_plans[0];
		}
	} else if (lead == 0x66 ||
		   (lead == 0xf3 && (opcode == 0x6f || (opcode & 0xfe) == 0x7e))) {
		rows = intel32_legacy_rows;
		plans = intel32_legacy_plans[lead == 0xf3];
	} else {
		rows = intel32_scalar_rows;
		plans = intel32_scalar_plans[lead == 0xf3];
	}
	const unsigned plan = plans[opcode];
	const unsigned modrm = code[header - 1];
	if (lead == 0x0f && opcode == 0x28 && modrm < 0xc0 &&
	    (modrm & 7) != 4 && (modrm & 0xc7) != 5)
		return X86_writeMovapsBase32(code, size, insn, length, &rows[plan][1]);
	if (!plan) {
		__attribute__((musttail)) return X86_writeIntel32LegacyMiss(
			code, size, insn, length, lead);
	}
	/* Specialize the same writer for each form so a register pair
	 * never has to plan a SIB or displacement. */
	if (modrm < 0xc0)
		return writeLegacy32VectorRecordForBank(
			code, size, insn, length, header, plan, rows, false,
			X86_REG_XMM0, X86_LEGACY32_MEMORY);
	return writeLegacy32VectorRecordForBank(code, size, insn, length, header,
						plan, rows, false, X86_REG_XMM0,
						X86_LEGACY32_PAIR);
}

#endif
