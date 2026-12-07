/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#pragma clang section text = ".cs_x86_scalar64_miss_text" rodata = ".cs_x86_scalar64_miss_rodata"

#include "X86AMD64ScalarMiss.h"
#include "X86ATTMemoryOutput.h"
#include "X86GenSimpleOutput.inc"

/* The caller checked the output options and at least two input bytes.
 * The alignment NOPs use the ordinary 64-bit base, SIB or RIP address. */
CAPSTONE_INTERNAL bool
X86_writeNopMemory64(const uint8_t *code, size_t size, cs_insn *insn,
		     uint16_t *length, bool att)
{
	const bool word = code[0] == 0x66;
	unsigned escape = word ? 1 + (code[1] == 0x66) : 0;
	const bool cs = size > escape && code[escape] == 0x2e;
	escape += cs;
	const unsigned header = escape + 3;
	if (size < header || code[escape] != 0x0f || code[escape + 1] != 0x1f)
		return false;
	const unsigned modrm = code[header - 1], mod = modrm >> 6, rm = modrm & 7;
	if (mod == 3 || (modrm & 0x38))
		return false;
	const bool sib = rm == 4, rip = !mod && rm == 5;
	const unsigned offset = header + sib;
	const unsigned disp_size = rip || mod == 2 ? 4 : mod;
	const unsigned extent = offset + disp_size;
	if (size < extent)
		return false;
	const unsigned address = sib ? code[header] : 0;
	const unsigned base_n = sib ? address & 7 : rm, index_n = (address >> 3) & 7;
	if (sib && ((!mod && base_n == 5) || (index_n == 4 && address != 0x24)))
		return false;
	const bool indexed = sib && index_n != 4;
	const unsigned scale_bits = address >> 6;
	const unsigned scale = 1u << scale_bits;
	const struct X86SimpleRegister *base = &x86_simple_registers[3][base_n];
	const struct X86SimpleRegister *index = indexed ? &x86_simple_registers[3][index_n] : NULL;
	const int32_t disp = disp_size == 4 ? X86_readDisp32(code + offset) :
			     disp_size == 1 ? (int8_t)code[offset] : 0;

	insn->id = X86_INS_NOP;
	*length = insn->size = (uint16_t)extent;
	memcpy(insn->bytes, code, extent);
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	memcpy(insn->mnemonic, "nop", 3);
	memset(insn->op_str, 0, sizeof(insn->op_str));
	char *out = insn->op_str;
	if (att) {
		insn->mnemonic[3] = word ? 'w' : 'l';
		writeATTMemoryAddress(out, base, index, scale_bits, rip, disp);
	} else {
		if (word) {
			memcpy(out, "word ptr [", 10);
			out += 10;
		} else {
			memcpy(out, "dword ptr [", 11);
			out += 11;
		}
		if (rip) {
			memcpy(out, "rip", 3);
			out += 3;
		} else {
			memcpy(out, base->name, sizeof(base->name));
			out += base->length;
		}
		if (index)
			out = X86_writeScaledIndex(out, index, scale_bits);
		out = X86_writeDisplacement(out, disp);
		*out = ']';
	}

	if (insn->detail) {
		cs_detail *detail = insn->detail;
		memset(detail, 0, offsetof(cs_detail, x86) + sizeof(cs_x86));
		cs_x86 *x86 = &detail->x86;
		x86->prefix[1] = cs ? 0x2e : 0;
		x86->prefix[2] = word ? 0x66 : 0;
		x86->opcode[0] = 0x0f;
		x86->opcode[1] = 0x1f;
		x86->addr_size = 8;
		x86->modrm = modrm;
		x86->disp = disp;
		x86->encoding.modrm_offset = header - 1;
		if (disp_size) {
			x86->encoding.disp_offset = offset;
			x86->encoding.disp_size = disp_size;
		}
		x86->op_count = 1;
		cs_x86_op *operand = &x86->operands[0];
		operand->type = X86_OP_MEM;
		operand->access = CS_AC_READ;
		operand->size = word ? 2 : 4;
		operand->mem.base = rip ? X86_REG_RIP : (x86_reg)base->reg;
		operand->mem.index = index ? (x86_reg)index->reg : X86_REG_INVALID;
		operand->mem.scale = scale;
		operand->mem.disp = disp;
		if (sib) {
			x86->sib = address;
			x86->sib_base = operand->mem.base;
			x86->sib_index = operand->mem.index;
			x86->sib_scale = scale;
		}
	}
	return true;
}
