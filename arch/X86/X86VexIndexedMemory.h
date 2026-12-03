/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#ifndef CS_X86_VEX_INDEXED_MEMORY_H
#define CS_X86_VEX_INDEXED_MEMORY_H

#include "X86SimpleOutput.h"
#include "X86VectorRegisterWriter.h"

/* VEX packed loads and FMA with an ordinary base, index and optional disp8.
 * Prefix, ModR/M and SIB also supply all register IDs used in detail. */
#if defined(_MSC_VER)
__declspec(noinline)
#elif defined(__GNUC__)
__attribute__((noinline))
#endif
static bool writeVexIndexedOutput(const uint8_t *code, size_t size,
				  cs_insn *insn, uint16_t *insn_size,
				  const struct X86SimpleRegister *regs)
{
#ifdef X86_VEX3_ALIGNED_INDEXED_LOADS
	const bool fma = false;
	const unsigned prefix = 3;
	if (size < prefix + 3)
		return false;
	const uint8_t flags = code[prefix - 1];
	/* The fixed reader selected VEX3 map 0F, opcode 28. */
	if ((flags & 0x7a) != 0x78)
		return false;
#else
	const bool fma = code[0] == 0xc4;
	const unsigned prefix = fma ? 3 : 2;
	if (size < prefix + 3)
		return false;
	const uint8_t flags = code[prefix - 1];
	if (fma) {
		if ((code[1] & 0x1f) != 2 || (flags & 0x83) != 1 ||
		    code[prefix] != 0xa8)
			return false;
	} else if ((flags & 0x7b) != 0x78 || code[prefix] != 0x28) {
		return false;
	}
#endif
	const unsigned modrm = code[prefix + 1];
	const unsigned sib = code[prefix + 2];
	const bool has_disp = (modrm & 0x40) != 0;
	const unsigned len = prefix + 3 + has_disp;
	if ((modrm & 0x87) != 4 || len > size || (!has_disp && (sib & 7) == 5))
		return false;
	const unsigned rxb = (~(unsigned)code[1] >> 5) & (prefix == 3 ? 7 : 4);
	const unsigned index = ((rxb & 2) << 2) | ((sib >> 3) & 7);
	if (index == 4)
		return false;
	const unsigned base = ((rxb & 1) << 3) | (sib & 7);
	const unsigned scale = 1u << (sib >> 6);
	const int disp = has_disp ? (int8_t)code[len - 1] : 0;
	const unsigned ll = (flags >> 2) & 1;
	const unsigned dst = ((rxb & 4) << 1) | ((modrm >> 3) & 7);
	const unsigned src = (~(unsigned)flags >> 3) & 15;
#ifdef X86_VEX3_ALIGNED_INDEXED_LOADS
	const struct VectorOutputRow *row = &vex_aligned_load_rows[flags & 1][ll];
	const unsigned rex = 0x40 | rxb | ((flags >> 4) & 8);
#else
	const struct VectorOutputRow *row = &vex_indexed_rows[fma][ll];
	const unsigned rex = 0x40 | rxb;
#endif
	*insn_size = insn->size = (uint16_t)len;
	insn->id = row->id;
	memcpy(insn->bytes, code, len);
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	memcpy(insn->mnemonic, row->mnemonic, sizeof(row->mnemonic));
	memset(insn->op_str, 0, sizeof(insn->op_str));
	char *out = writeVectorRegister(insn->op_str, ll, dst);
	if (fma) {
		memcpy(out, ", ", 2);
		out = writeVectorRegister(out + 2, ll, src);
	}
	memcpy(out, ", xmmword ptr [", 15);
	out[2] = "xy"[ll];
	out += 15;
	memcpy(out, regs[base].name, sizeof(regs[base].name));
	out += regs[base].length;
	memcpy(out, " + ", 3);
	out += 3;
	memcpy(out, regs[index].name, sizeof(regs[index].name));
	out += regs[index].length;
	if (scale != 1) {
		*out++ = '*';
		*out++ = (char)('0' + scale);
	}
	out = X86_writeDisp8(out, disp);
	*out = ']';
	if (insn->detail) {
		cs_detail *d = insn->detail;
		memset(d, 0, offsetof(cs_detail, x86) + sizeof(cs_x86));
		memcpy(d->groups, row->groups, sizeof(row->groups));
		d->groups_count = row->group_count;
		cs_x86 *x = &d->x86;
		memcpy(x->opcode, code, prefix);
		x->addr_size = 8;
		x->rex = (uint8_t)rex;
		x->modrm = (uint8_t)modrm;
		x->sib = (uint8_t)sib;
		x->sib_base = (x86_reg)regs[base].reg;
		x->sib_index = (x86_reg)regs[index].reg;
		x->sib_scale = (int8_t)scale;
		x->disp = disp;
		x->encoding.modrm_offset = (uint8_t)(prefix + 1);
		if (has_disp) {
			x->encoding.disp_offset = (uint8_t)(len - 1);
			x->encoding.disp_size = 1;
		}
		x->op_count = (uint8_t)(2 + fma);
		const x86_reg first = ll ? X86_REG_YMM0 : X86_REG_XMM0;
		const unsigned reg_count = 1u + fma;
		for (unsigned i = 0; i < reg_count; ++i) {
			cs_x86_op *op = &x->operands[i];
			op->type = X86_OP_REG;
			op->reg = (x86_reg)(first + (i ? src : dst));
			op->size = (uint8_t)(16u << ll);
			op->access = (cs_ac_type)row->access[i];
		}
		cs_x86_op *op = &x->operands[reg_count];
		op->type = X86_OP_MEM;
		op->mem.base = x->sib_base;
		op->mem.index = x->sib_index;
		op->mem.scale = (int)scale;
		op->mem.disp = disp;
		op->size = (uint8_t)(16u << ll);
		op->access = (cs_ac_type)row->access[reg_count];
	}
	return true;
}
#endif
