/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

/* The caller checked a VEX header, a memory ModR/M, the mode and output
 * options. Both dialects consume the same generated operand-access rows. */
#ifdef X86_ATT_VECTOR_MEMORY
#include "X86ATTAddress.h"
#include "X86GenAttVexMemory.inc"
bool X86_writeAttVexMemory(const uint8_t *code, size_t size, unsigned prefix,
			   bool wide, cs_insn *insn, uint16_t *insn_size)
{
	const unsigned flags = code[prefix - 1], opcode = code[prefix];
	const unsigned modrm = code[prefix + 1], mod = modrm >> 6, rm = modrm & 7;
	/* The i386 two-byte map covers full-width packed arithmetic as well
	 * as transfers. The other encodings share the packed transfer rows. */
	if (wide || prefix == 3) {
		if (prefix == 3 && ((code[1] & 31) != 1 || (flags & 0x80)))
			return false;
		const unsigned pp = flags & 3;
		if (!(((opcode & 0xfe) == 0x10 || (opcode & 0xfe) == 0x28) && pp < 2) &&
		    !((opcode & 0xef) == 0x6f && (pp == 1 || pp == 2)))
			return false;
	}
	const unsigned plan = vex32_memory_plans[flags & 7][opcode];
	if (vex_att_memory_suffix[plan] == UINT8_MAX)
		return false;
	const struct Vex32MemoryRow *row = &vex32_memory_rows[plan];
	const unsigned src = (~flags >> 3) & 15;
	if (row->form && src)
		return false;

	const unsigned rxb = (~(unsigned)code[1] >> 5) & (prefix == 2 ? 4 : 7);
	const unsigned ll = (flags >> 2) & 1, number = ((modrm >> 3) & 7) | ((rxb & 4) << 1);
	const bool sib = rm == 4, rip = !mod && rm == 5;
	const unsigned offset = prefix + 2 + sib;
	const unsigned disp_size = mod == 2 || rip ? 4 : mod;
	const unsigned length = offset + disp_size;
	if (size < length || (rip && !wide))
		return false;
	const struct X86SimpleRegister *regs = x86_simple_registers[wide ? 3 : 2];
	unsigned base_number = rm, scale_bits = 0;
	const struct X86SimpleRegister *index = NULL;
	if (sib) {
		const unsigned v = code[offset - 1];
		base_number = v & 7;
		const unsigned idx = ((v >> 3) & 7) | ((rxb & 2) << 2);
		if ((!mod && base_number == 5) || (idx == 4 && v != 0x24))
			return false;
		if (idx != 4) {
			index = &regs[idx];
			scale_bits = v >> 6;
		}
	}
	const struct X86SimpleRegister *base = &regs[base_number | ((rxb & 1) << 3)];
	const int32_t disp = disp_size == 4 ? X86_readDisp32(code + offset) :
			     disp_size == 1 ? (int8_t)code[offset] : 0;
	const bool store = row->form == 2;
	const unsigned memory = row->form == 0 ? 2 : !store;
#else
/* Bare VEX2, ordinary 32-bit base and a generated full-width memory record. */
static bool writeVex32Memory(const uint8_t *code, size_t size, cs_insn *insn,
			     uint16_t *insn_size)
{
	const unsigned flags = code[1], modrm = code[3];
	const unsigned mod = modrm >> 6, rm = modrm & 7;
	if (rm == 4 || (!mod && rm == 5))
		return false;
	const unsigned plan = vex32_memory_plans[flags & 7][code[2]];
	if (!plan)
		return false;
	const struct Vex32MemoryRow *row = &vex32_memory_rows[plan];
	const unsigned src = (~flags >> 3) & 7;
	if (row->form && src)
		return false;
	const unsigned disp_size = mod == 2 ? 4 : mod, length = 4 + disp_size;
	if (size < length)
		return false;
	const int32_t disp = mod == 2 ? X86_readDisp32(code + 4) :
			     mod      ? (int8_t)code[4] :
					0;
	const unsigned ll = (flags >> 2) & 1, number = (modrm >> 3) & 7;
	const bool store = row->form == 2;
	const unsigned memory = row->form == 0 ? 2 : !store;
	const struct X86SimpleRegister *base = &vex32_base_registers[rm];
#endif
	insn->id = row->id;
	*insn_size = insn->size = (uint16_t)length;
#ifdef X86_ATT_VECTOR_MEMORY
	memcpy(insn->bytes, code, length);
#else
	memcpy(insn->bytes, code, 4);
	if (disp_size == 4)
		memcpy(insn->bytes + 4, code + 4, 4);
	else if (disp_size)
		insn->bytes[4] = code[4];
#endif
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	memcpy(insn->mnemonic, row->mnemonic, sizeof(row->mnemonic));
#ifdef X86_ATT_VECTOR_MEMORY
	if (vex_att_memory_suffix[plan])
		insn->mnemonic[strlen(row->mnemonic)] = (char)vex_att_memory_suffix[plan];
#endif
	memset(insn->op_str, 0, sizeof(insn->op_str));
	char *out = insn->op_str;
#ifdef X86_ATT_VECTOR_MEMORY
	if (store) {
		*out++ = '%';
		out = writeVectorRegister(out, ll, number);
		memcpy(out, ", ", 2);
		out += 2;
	}
	out = writeATTAddress(out, rip ? NULL : base, index, scale_bits, disp);
	if (!store) {
		if (!row->form) {
			memcpy(out, ", %", 3);
			out = writeVectorRegister(out + 3, ll, src);
		}
		memcpy(out, ", %", 3);
		writeVectorRegister(out + 3, ll, number);
	}
#else
	if (!store) {
		out = writeVectorRegister(out, ll, number);
		memcpy(out, ", ", 2);
		out += 2;
		if (!row->form) {
			out = writeVectorRegister(out, ll, src);
			memcpy(out, ", ", 2);
			out += 2;
		}
	}
	memcpy(out, "xmmword ptr [", 13);
	out[0] = ll ? 'y' : 'x';
	out += 13;
	memcpy(out, base->name, sizeof(base->name));
	out += base->length;
	out = X86_writeDisplacement(out, disp);
	*out++ = ']';
	if (store) {
		memcpy(out, ", ", 2);
		writeVectorRegister(out + 2, ll, number);
	}
#endif
	if (insn->detail) {
		cs_detail *d = insn->detail;
		memset(d, 0, offsetof(cs_detail, x86) + sizeof(cs_x86));
		memcpy(d->groups, row->groups, sizeof(row->groups));
		d->groups_count = row->group_count;
		cs_x86 *x = &d->x86;
#ifdef X86_ATT_VECTOR_MEMORY
		memcpy(x->opcode, code, prefix);
		x->addr_size = wide ? 8 : 4;
		x->rex = wide ? (uint8_t)(0x40 | rxb) : 0;
		x->modrm = (uint8_t)modrm;
		x->encoding.modrm_offset = (uint8_t)(prefix + 1);
		if (sib) {
			x->sib = code[offset - 1];
			x->sib_base = (x86_reg)base->reg;
			x->sib_index = index ? (x86_reg)index->reg : X86_REG_INVALID;
			x->sib_scale = (int8_t)(1 << scale_bits);
		}
#else
		memcpy(x->opcode, code, 2);
		x->addr_size = 4;
		x->modrm = (uint8_t)modrm;
		x->encoding.modrm_offset = 3;
#endif
		x->disp = disp;
		if (disp_size) {
#ifdef X86_ATT_VECTOR_MEMORY
			x->encoding.disp_offset = (uint8_t)offset;
#else
			x->encoding.disp_offset = 4;
#endif
			x->encoding.disp_size = (uint8_t)disp_size;
		}
		x->op_count = (uint8_t)(2 + !row->form);
		for (unsigned i = 0; i < x->op_count; ++i) {
#ifdef X86_ATT_VECTOR_MEMORY
			cs_x86_op *op = &x->operands[x->op_count - 1 - i];
#else
			cs_x86_op *op = &x->operands[i];
#endif
			op->size = (uint8_t)(16u << ll);
			op->access = (cs_ac_type)row->access[i];
			if (i == memory) {
				op->type = X86_OP_MEM;
#ifdef X86_ATT_VECTOR_MEMORY
				op->mem.base = rip ? X86_REG_RIP : (x86_reg)base->reg;
				op->mem.index = index ? (x86_reg)index->reg : X86_REG_INVALID;
				op->mem.scale = 1 << scale_bits;
#else
				op->mem.base = (x86_reg)base->reg;
				op->mem.scale = 1;
#endif
				op->mem.disp = disp;
			} else {
				op->type = X86_OP_REG;
				op->reg = (x86_reg)((ll ? X86_REG_YMM0 :
							  X86_REG_XMM0) +
						    (!row->form && i == 1 ?
							     src :
							     number));
			}
		}
	}
	return true;
}
