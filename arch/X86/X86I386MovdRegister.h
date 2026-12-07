/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#ifndef CS_X86_I386_MOVD_REGISTER_H
#define CS_X86_I386_MOVD_REGISTER_H

struct X86I386MovdRegisterRow {
	uint16_t id;
	char mnemonic[8];
	uint8_t group_count, groups[4], vector_size, integer_size;
};
#define X86_MOVD_REGISTER_DATA __attribute__((section(".cs_x86_i386_movd_rodata")))
#include "X86GenI386MovdRegister.inc"
#undef X86_MOVD_REGISTER_DATA

/* C5 F9 has the reserved vvvv field set and L=0. The caller still owns
 * the handle and detail policy. */
static inline bool isI386VexMovdRegister(const uint8_t *code, size_t size)
{
	return size >= 4 && code[0] == 0xc5 && code[1] == 0xf9 &&
	       (code[2] & 0xef) == 0x6e && code[3] >= 0xc0;
}

/* The caller checked 6E/7E and a complete register ModR/M. */
static inline __attribute__((always_inline)) bool
writeI386MovdRegister(const uint8_t *code, cs_insn *insn, uint16_t *length, bool att, bool vex)
{
	const bool store = code[2] == 0x7e;
	const struct X86I386MovdRegisterRow *row = &movd_register[vex];
	const unsigned modrm = code[3];
	const unsigned vector = (modrm >> 3) & 7;
	const struct X86SimpleRegister *integer = &x86_simple_registers[2][modrm & 7];
	const unsigned xmm_pos = store != att;
	const char vector_name[] = { 'x', 'm', 'm', (char)('0' + vector) };
	insn->id = row->id;
	*length = insn->size = 4;
	memcpy(insn->bytes, code, 4);
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	memcpy(insn->mnemonic, row->mnemonic, sizeof(row->mnemonic));
	memset(insn->op_str, 0, sizeof(insn->op_str));
	char *out = insn->op_str;
	for (unsigned i = 0; i < 2; ++i) {
		if (i) {
			memcpy(out, ", ", 2);
			out += 2;
		}
		if (att)
			*out++ = '%';
		if (i == xmm_pos) {
			memcpy(out, vector_name, sizeof(vector_name));
			out += sizeof(vector_name);
		} else {
			/* All eight ordinary 32-bit GPR names have three bytes. */
			memcpy(out, integer->name, 3);
			out += 3;
		}
	}
	if (insn->detail) {
		cs_detail *detail = insn->detail;
		memset(detail, 0, offsetof(cs_detail, x86) + sizeof(cs_x86));
		detail->groups_count = row->group_count;
		memcpy(detail->groups, row->groups, sizeof(row->groups));
		cs_x86 *x86 = &detail->x86;
		x86->prefix[2] = vex ? 0 : 0x66;
		memcpy(x86->opcode, code + !vex, 2);
		x86->addr_size = 4;
		x86->modrm = (uint8_t)modrm;
		x86->encoding.modrm_offset = 3;
		x86->op_count = 2;
		cs_x86_op *vec = &x86->operands[xmm_pos], *gpr = &x86->operands[1 - xmm_pos];
		vec->type = gpr->type = X86_OP_REG;
		vec->reg = (x86_reg)(X86_REG_XMM0 + vector);
		gpr->reg = (x86_reg)integer->reg;
		vec->size = row->vector_size;
		gpr->size = row->integer_size;
		vec->access = store ? CS_AC_READ : CS_AC_WRITE;
		gpr->access = store ? CS_AC_WRITE : CS_AC_READ;
	}
	return true;
}

#endif
