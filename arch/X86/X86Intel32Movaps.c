/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#pragma clang section text = ".cs_x86_i386_movaps_text" rodata = ".cs_x86_i386_movaps_rodata"
#include "X86OutputOptions.h"
#define X86_SSE32_PADDED_HEX
#define X86_AMD64_OUTLINE_PACKED_HEX
#include "X86SimpleOutput.h"
#include "X86GenSimpleOutput.inc"

#include "X86LegacyVectorRow32.h"

CAPSTONE_INTERNAL bool
X86_writeMovapsBase32(const uint8_t *code, size_t size, cs_insn *insn,
		  uint16_t *length, const struct X86LegacyVectorRow32 *row)
{
	const unsigned modrm = code[2], mod = modrm >> 6, rm = modrm & 7;
	const unsigned displacement = mod == 2 ? 4 : mod;
	const unsigned extent = 3 + displacement;
	if (size < extent)
		return false;
	const int32_t disp = displacement == 4 ? X86_readDisp32(code + 3) :
			     displacement == 1 ? (int8_t)code[3] : 0;
	insn->id = row->id;
	*length = insn->size = (uint16_t)extent;
	memcpy(insn->bytes, code, 2);
	insn->bytes[2] = code[2];
	if (displacement == 4)
		memcpy(insn->bytes + 3, code + 3, 4);
	else if (displacement)
		insn->bytes[3] = code[3];
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	memcpy(insn->mnemonic, row->mnemonic, sizeof(row->mnemonic));
	memset(insn->op_str, 0, sizeof(insn->op_str));
	char *out = insn->op_str;
	const unsigned number = (modrm >> 3) & 7;
	memcpy(out, "xmm0, xmmword ptr [", 19);
	out[3] += (char)number;
	const struct X86SimpleRegister *base = &x86_simple_registers[2][rm];
	memcpy(out + 19, base->name, sizeof(base->name));
	*X86_writePaddedDisplacement(out + 19 + base->length, disp) = ']';
	if (insn->detail) {
		cs_detail *d = insn->detail;
		memset(d, 0, offsetof(cs_detail, x86) + sizeof(cs_x86));
		d->groups_count = row->group_count;
		memcpy(d->groups, row->groups, sizeof(row->groups));
		cs_x86 *x = &d->x86;
		x->opcode[0] = 0x0f;
		x->opcode[1] = 0x28;
		x->addr_size = 4;
		x->modrm = (uint8_t)modrm;
		x->disp = disp;
		x->encoding.modrm_offset = 2;
		x->encoding.disp_size = (uint8_t)displacement;
		x->encoding.disp_offset = displacement ? 3 : 0;
		x->op_count = 2;
		x->operands[0].type = X86_OP_REG;
		x->operands[0].reg = (x86_reg)(X86_REG_XMM0 + number);
		x->operands[1].type = X86_OP_MEM;
		x->operands[1].mem.base = (x86_reg)base->reg;
		x->operands[1].mem.scale = 1;
		x->operands[1].mem.disp = disp;
		x->operands[0].size = row->sizes[0];
		x->operands[1].size = row->sizes[1];
		x->operands[0].access = (cs_ac_type)row->access[0];
		x->operands[1].access = (cs_ac_type)row->access[1];
	}
	return true;
}
