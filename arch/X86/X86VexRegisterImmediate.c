/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */
#ifdef CAPSTONE_HAS_X86
#include "../../cs_priv.h"
#if !defined(CAPSTONE_DIET) && !defined(CAPSTONE_X86_REDUCE) && \
	defined(CAPSTONE_USE_SYS_DYN_MEM) && \
	!defined(CAPSTONE_HAS_OSXKERNEL) && !defined(_KERNEL_MODE) && \
	!defined(_WIN32_WCE)
#if defined(__ELF__) && defined(__clang__)
#pragma clang section text = ".cs_x86_vex_immediate_text" rodata = \
	".cs_x86_vex_immediate_rodata"
#endif
#include "X86OutputOptions.h"
#include "X86SimpleOutput.h"
#include "X86UnsignedImmediate.h"
#ifndef X86_VEX3_SIGN_MASK_RECORD
#include "X86VectorRegisterWriter.h"
#endif

struct VexRegisterImmediateRow {
	struct VectorOutputRow instruction;
	/* Each register selects ModR/M.reg, vvvv or ModR/M.r/m, then
     * XMM, YMM, a 32-bit GPR or a 64-bit GPR. */
	uint8_t operands[3], register_count;
	bool uses_vvvv;
#ifdef X86_VEX3_SIGN_MASK_RECORD
	uint8_t implicit_read;
#endif
};
#include "X86GenVexRegisterImmediates.inc"

/* The fixed iterator identified a VEX prefix. The two-byte form uses
 * map 0F and has no W, X or B extensions. */
bool X86_writeVexRegisterImmediate(cs_struct *handle, const uint8_t *code,
				   size_t size, cs_insn *insn,
				   uint16_t *insn_size,
				   const struct X86SimpleRegister regs[4][16],
				   bool wide)
{
#ifdef X86_VEX3_SIGN_MASK_RECORD
	(void)regs;
	if (size < 4)
		return false;
	const unsigned prefix = code[0] == 0xc5 ? 2 : 3;
	if (size < prefix + 2 || code[prefix + 1] < 0xc0)
#else
	enum { prefix = 3 };
	if (size < 6 || (code[1] & 31) != 3 || code[4] < 0xc0)
#endif
		return false;
	const unsigned flags = code[prefix - 1];
	const unsigned src = (~flags >> 3) & 15;
	if (!wide && (prefix != 3 || code[1] != 0xe3 || src >= 8))
		return false;
	const unsigned form = vex_immediate_opcodes[wide][code[prefix]];
	const unsigned w = prefix == 3 ? (flags >> 4) & 8 : 0;
	const unsigned key = w | (flags & 7);
#ifdef X86_VEX3_SIGN_MASK_RECORD
	const unsigned map = prefix == 2 ? 1 : code[1] & 31;
	if ((form >> 6) != map)
		return false;
	const unsigned index = vex_immediate_prefixes[form & 63][key];
#else
	const unsigned index = vex_immediate_prefixes[form][key];
#endif
	if (!index)
		return false;
	const struct VexRegisterImmediateRow *row =
		&vex_immediate_rows[index - 1];
#ifdef X86_VEX3_SIGN_MASK_RECORD
	/* Map 0F3A has one payload byte. The two other maps end at ModR/M. */
	const bool immediate = map == 3;
	if (size < prefix + 2 + immediate)
		return false;
#else
	const bool immediate = true;
#endif
	if ((!row->uses_vvvv && src) || X86_OUTPUT_UNSUPPORTED(handle, false))
		return false;
	const struct VectorOutputRow *record = &row->instruction;
#ifdef X86_VEX3_SIGN_MASK_RECORD
	const bool immediate_operand = record->immediate;
#else
	const bool immediate_operand = true;
#endif
	const unsigned rxb = (~(unsigned)code[1] >> 5) & (prefix == 2 ? 4 : 7);
	const unsigned mr = code[prefix + 1];
	const unsigned numbers[] = { ((mr >> 3) & 7) | ((rxb & 4) << 1), src,
				     (mr & 7) | ((rxb & 1) << 3) };
	insn->id = record->id;
	*insn_size = insn->size = (uint16_t)(prefix + 2 + immediate);
	if (immediate)
		memcpy(insn->bytes, code, 6);
	else if (prefix == 2)
		memcpy(insn->bytes, code, 4);
	else
		memcpy(insn->bytes, code, 5);
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	memcpy(insn->mnemonic, record->mnemonic, sizeof(record->mnemonic));
	memset(insn->op_str, 0, sizeof(insn->op_str));
	cs_x86 *x = NULL;
	if (insn->detail) {
		cs_detail *detail = insn->detail;
		memset(detail, 0, offsetof(cs_detail, x86) + sizeof(cs_x86));
#ifdef X86_VEX3_SIGN_MASK_RECORD
		if (row->implicit_read) {
			detail->regs_read_count = 1;
			detail->regs_read[0] = row->implicit_read;
		}
#endif
		detail->groups_count = record->group_count;
		memcpy(detail->groups, record->groups, sizeof(record->groups));
		x = &detail->x86;
		memcpy(x->opcode, code, prefix);
		x->rex = wide ? (uint8_t)(0x40 | w | rxb) : 0;
		x->addr_size = wide ? 8 : 4;
		x->modrm = (uint8_t)mr;
		x->encoding.modrm_offset = (uint8_t)(prefix + 1);
		if (immediate) {
			x->encoding.imm_offset = 5;
			x->encoding.imm_size = 1;
		}
		x->op_count = row->register_count + immediate;
		if (immediate_operand) {
			cs_x86_op *imm = &x->operands[row->register_count];
			imm->type = X86_OP_IMM;
			imm->imm = code[5];
			imm->size = 1;
			imm->access = (cs_ac_type)record->access[row->register_count];
		}
	}
	char *out = insn->op_str;
	for (unsigned i = 0; i < row->register_count; ++i) {
		const unsigned operand = row->operands[i], bank = operand & 3;
		const unsigned number = numbers[operand >> 2];
		x86_reg reg;
#ifdef X86_VEX3_SIGN_MASK_RECORD
		const struct X86SimpleRegister *entry =
			&vex_register_names[bank][number];
		memcpy(out, entry->name, sizeof(entry->name));
		out += entry->length;
		reg = (x86_reg)entry->reg;
#else
		if (bank < 2) {
			out = writeVectorRegister(out, bank, number);
			reg = (x86_reg)((bank ? X86_REG_YMM0 : X86_REG_XMM0) +
					number);
		} else {
			const struct X86SimpleRegister *gpr =
				&regs[bank][number];
			memcpy(out, gpr->name, sizeof(gpr->name));
			out += gpr->length;
			reg = (x86_reg)gpr->reg;
		}
#endif
		if (x) {
			static const uint8_t widths[] = { 16, 32, 4, 8 };
			cs_x86_op *op = &x->operands[i];
			op->type = X86_OP_REG;
			op->reg = reg;
			op->size = widths[bank];
			op->access = (cs_ac_type)record->access[i];
		}
#ifndef X86_VEX3_SIGN_MASK_RECORD
		memcpy(out, ", ", 2);
		out += 2;
#endif
	}
	if (immediate_operand)
		writeUnsignedImmediate(out, code[5]);
#ifdef X86_VEX3_SIGN_MASK_RECORD
	else if (immediate) {
		/* The /is4 high nibble names the last XMM or YMM register. */
		const unsigned bank = (flags >> 2) & 1;
		const struct X86SimpleRegister *mask =
			&vex_register_names[bank][code[5] >> 4];
		memcpy(out, mask->name, sizeof(mask->name));
		memset(out + mask->length - 2, 0, 2);
		if (x) {
			cs_x86_op *last = &x->operands[row->register_count];
			last->type = X86_OP_REG;
			last->reg = (x86_reg)mask->reg;
			last->size = (uint8_t)(16U << bank);
			last->access = (cs_ac_type)record->access[row->register_count];
		}
	}
	else
		/* The last register's separator is padding in the public record. */
		memset(out - 2, 0, 2);
#endif
	return true;
}
#endif
#endif
