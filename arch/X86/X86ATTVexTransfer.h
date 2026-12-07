/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#ifndef CS_X86_ATT_VEX_TRANSFER_H
#define CS_X86_ATT_VEX_TRANSFER_H

#include "X86ATTMemoryOutput.h"
#include "X86GenATTVexTransfers.inc"

static bool writeATTVexTransfer(const uint8_t *code, size_t size, cs_insn *insn,
				uint16_t *length)
{
	const bool vex2 = code[0] == 0xc5;
	const unsigned prefix = vex2 ? 2 : 3;
	if (size < prefix + 2 || (!vex2 && (code[1] & 31) != 1))
		return false;
	const unsigned flags = code[prefix - 1];
	const unsigned plan = att_vex_transfer_plans[code[prefix]][flags & 3];
	if (!plan || (flags & 0x78) != 0x78 || (!vex2 && (flags & 0x80)))
		return false;
	const uint8_t modrm = code[prefix + 1];
	const unsigned mod = modrm >> 6, rm = modrm & 7;
	if (mod == 3)
		return false;
	const unsigned rxb = (~(unsigned)code[1] >> 5) & (vex2 ? 4 : 7);
	const unsigned number = ((modrm >> 3) & 7) | ((rxb & 4) << 1);
	const bool rip = !mod && rm == 5, sib = rm == 4;
	const unsigned offset = prefix + 2 + sib;
	const unsigned disp_size = mod == 2 || rip ? 4 : mod;
	const unsigned extent = offset + disp_size;
	if (size < extent)
		return false;
	const unsigned address = sib ? code[offset - 1] : 0;
	const unsigned base_reg = sib ? address & 7 : rm;
	const unsigned index_reg = ((address >> 3) & 7) | ((rxb & 2) << 2);
	if (sib &&
	    ((!mod && base_reg == 5) || (index_reg == 4 && address != 0x24)))
		return false;
	const struct X86SimpleRegister *regs = x86_simple_registers[3];
	const struct X86SimpleRegister *base =
		&regs[base_reg | ((rxb & 1) << 3)];
	const struct X86SimpleRegister *index =
		sib && index_reg != 4 ? &regs[index_reg] : NULL;
	const unsigned scale_bits = address >> 6;
	const int32_t disp = disp_size == 4 ? X86_readDisp32(code + offset) :
			     disp_size == 1 ? (int8_t)code[offset] :
					      0;
	const unsigned ll = (flags >> 2) & 1, store = plan & 1;
	const struct VectorOutputRow *row =
		&att_vex_transfer_rows[plan >> 1][store][ll];

	insn->id = row->id;
	*length = insn->size = (uint16_t)extent;
	memcpy(insn->bytes, code, extent);
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	memcpy(insn->mnemonic, row->mnemonic, sizeof(row->mnemonic));
	memset(insn->op_str, 0, sizeof(insn->op_str));
	char *out = insn->op_str;
	if (store) {
		*out++ = '%';
		out = writeVectorRegister(out, ll, number);
		memcpy(out, ", ", 2);
		out += 2;
	}
	out = writeATTMemoryAddress(out, base, index, scale_bits, rip, disp);
	if (!store) {
		memcpy(out, ", ", 2);
		out[2] = '%';
		writeVectorRegister(out + 3, ll, number);
	}
	if (insn->detail) {
		cs_detail *d = insn->detail;
		memset(d, 0, offsetof(cs_detail, x86) + sizeof(cs_x86));
		d->groups_count = row->group_count;
		memcpy(d->groups, row->groups, sizeof(row->groups));
		cs_x86 *x86 = &d->x86;
		memcpy(x86->opcode, code, prefix);
		x86->addr_size = 8;
		x86->rex = (uint8_t)(0x40 | rxb);
		x86->modrm = modrm;
		x86->encoding.modrm_offset = (uint8_t)(prefix + 1);
		if (disp_size) {
			x86->encoding.disp_offset = (uint8_t)offset;
			x86->encoding.disp_size = (uint8_t)disp_size;
		}
		x86->op_count = 2;
		const uint8_t width = (uint8_t)(16u << ll);
		cs_x86_op *reg = &x86->operands[!store];
		reg->type = X86_OP_REG;
		reg->reg =
			(x86_reg)((ll ? X86_REG_YMM0 : X86_REG_XMM0) + number);
		reg->size = width;
		reg->access = (cs_ac_type)row->access[!store];
		cs_x86_op *memory = &x86->operands[store];
		memory->type = X86_OP_MEM;
		memory->size = width;
		memory->access = (cs_ac_type)row->access[store];
		memory->mem.base = rip ? X86_REG_RIP : (x86_reg)base->reg;
		memory->mem.index = index ? (x86_reg)index->reg :
					    X86_REG_INVALID;
		memory->mem.scale = (int)(1u << scale_bits);
		memory->mem.disp = x86->disp = disp;
		if (sib) {
			x86->sib = (uint8_t)address;
			x86->sib_index = memory->mem.index;
			x86->sib_base = memory->mem.base;
			x86->sib_scale = (int8_t)memory->mem.scale;
		}
	}
	return true;
}

#endif
