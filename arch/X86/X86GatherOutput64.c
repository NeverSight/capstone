/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#pragma clang section text = ".cs_x86_amd64_gather_text" rodata = ".cs_x86_amd64_gather_rodata"

#include "X86OutputOptions.h"
#include "X86SimpleOutput.h"
#define X86_AMD64_PACKED_VECTOR_REGISTER_NAME
#define X86_AMD64_PACKED_HEX
#include "X86VectorRegisterWriter.h"
#undef X86_AMD64_PACKED_HEX
#undef X86_AMD64_PACKED_VECTOR_REGISTER_NAME

CAPSTONE_INTERNAL char *X86_writeCommonDisplacement(char *out, int32_t disp);

struct VSIBRecord {
	uint16_t id;
	char name[12];
};

/* The direction fixes both the operand order and the access rights.
 * Specialize it once per family, keeping address validation shared. */
static inline __attribute__((always_inline)) bool
writeVSIB(cs_struct *handle, const uint8_t *code, size_t size, cs_insn *insn,
	  uint16_t *length, const struct X86SimpleRegister *regs, bool scatter,
	  const struct VSIBRecord rows[4][2])
{
	const unsigned p0 = code[1], p1 = code[2], p2 = code[3];
	const unsigned ll = p2 >> 5, k = p2 & 7;
	if ((p1 & 0x7f) != 0x7d || ll >= 3 || (p2 & 0x10) || !k ||
	    X86_OUTPUT_UNSUPPORTED(handle, false))
		return false;

	const unsigned modrm = code[5], sib = code[6], mod = modrm >> 6;
	const unsigned rxb = (~p0 >> 5) & 7;
	const unsigned base_number = sib & 7;
	if (!mod && base_number == 5)
		return false; /* The legacy printer owns the no-base spelling. */
	const unsigned disp_size = mod == 2 ? 4 : mod;
	const unsigned extent = 7 + disp_size;
	if (size < extent)
		return false;

	const unsigned vector_number = ((modrm >> 3) & 7) |
				     ((rxb & 4) << 1) | (~p0 & 16);
	const unsigned index = ((sib >> 3) & 7) | ((rxb & 2) << 2) | ((~p2 & 8) << 1);
	if (!scatter && vector_number == index)
		return false;
	const unsigned opcode = code[4] & 3, w = p1 >> 7;
	const unsigned vector_bank = ll - (ll && (opcode & 1) && !w);
	const unsigned index_bank = ll - (ll && !(opcode & 1) && w);
	const unsigned scale = sib >> 6;
	const bool qword_memory = !ll && (opcode & 1) && !w;
	const unsigned width = 16u << vector_bank;
	const unsigned memory_size = qword_memory ? 8 : width;
	const struct X86SimpleRegister *base = &regs[base_number | ((rxb & 1) << 3)];
	const int32_t disp = disp_size == 4 ? X86_readDisp32(code + 7) :
			     disp_size == 1 ? (int8_t)code[7] * (int)(4u << w) : 0;
	*length = insn->size = (uint16_t)extent;
	insn->id = rows[opcode][w].id;
	memcpy(insn->bytes, code, 7);
	if (disp_size == 4)
		memcpy(insn->bytes + 7, code + 7, 4);
	else if (disp_size == 1)
		insn->bytes[7] = code[7];
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	memcpy(insn->mnemonic, rows[opcode][w].name, sizeof(rows[opcode][w].name));
	memset(insn->op_str, 0, sizeof(insn->op_str));

	char *out = insn->op_str;
	if (!scatter) {
		out = writeVectorRegister(out, vector_bank, vector_number);
		memcpy(out, " {k0}, ", 7);
		out[3] += (char)k;
		out += 7;
	}
	if (qword_memory) {
		memcpy(out, "qword ptr [", 11);
		out += 11;
	} else {
		memcpy(out, "xmmword ptr [", 13);
		out[0] = "xyz"[vector_bank];
		out += 13;
	}
	memcpy(out, base->name, sizeof(base->name));
	out += base->length;
	memcpy(out, " + ", 3);
	out = writeVectorRegister(out + 3, index_bank, index);
	if (scale) {
		*out++ = '*';
		*out++ = (char)('0' + (1u << scale));
	}
	out = X86_writeCommonDisplacement(out, disp);
	*out++ = ']';
	if (scatter) {
		memcpy(out, " {k0}, ", 7);
		out[3] += (char)k;
		writeVectorRegister(out + 7, vector_bank, vector_number);
	}

	if (insn->detail) {
		cs_detail *detail = insn->detail;
		memset(detail, 0, offsetof(cs_detail, x86) + sizeof(cs_x86));
		if (ll == 2) {
			detail->groups[0] = X86_GRP_AVX512;
			detail->groups_count = 1;
		}
		cs_x86 *x = &detail->x86;
		static const x86_reg bank[] = { X86_REG_XMM0, X86_REG_YMM0, X86_REG_ZMM0 };
		const x86_reg index_reg = (x86_reg)(bank[index_bank] + index);
		memcpy(x->opcode, code, sizeof(x->opcode));
		x->rex = (uint8_t)(0x40 | (w << 3) | rxb);
		x->addr_size = 8;
		x->modrm = (uint8_t)modrm;
		x->sib = (uint8_t)sib;
		x->sib_base = (x86_reg)base->reg;
		x->sib_index = index_reg;
		x->sib_scale = (int8_t)(1u << scale);
		x->disp = disp;
		x->encoding.modrm_offset = 5;
		x->encoding.disp_offset = disp_size ? 7 : 0;
		x->encoding.disp_size = (uint8_t)disp_size;
		x->op_count = 3;
		cs_x86_op *op = x->operands;
		cs_x86_op *vector = &op[scatter ? 2 : 0];
		cs_x86_op *memory = &op[scatter ? 0 : 2];
		vector->type = op[1].type = X86_OP_REG;
		vector->reg = (x86_reg)(bank[vector_bank] + vector_number);
		vector->size = (uint8_t)width;
		vector->access = scatter ? CS_AC_READ : CS_AC_READ_WRITE;
		op[1].reg = (x86_reg)(X86_REG_K0 + k);
		op[1].size = (uint8_t)(1 + (!w && !(opcode & 1) && ll == 2));
		op[1].access = CS_AC_READ_WRITE;
		memory->type = X86_OP_MEM;
		memory->size = (uint8_t)memory_size;
		memory->access = scatter ? CS_AC_WRITE : CS_AC_READ;
		memory->mem.base = x->sib_base;
		memory->mem.index = index_reg;
		memory->mem.scale = (int)(1u << scale);
		memory->mem.disp = disp;
	}
	return true;
}

CAPSTONE_INTERNAL __attribute__((noinline)) bool X86_writeGatherOutput64(
	cs_struct *handle, const uint8_t *code, size_t size, cs_insn *insn,
	uint16_t *length, const struct X86SimpleRegister *regs)
{
	static const struct VSIBRecord gather[4][2] = {
		{{ X86_INS_VPGATHERDD, "vpgatherdd" }, { X86_INS_VPGATHERDQ, "vpgatherdq" }},
		{{ X86_INS_VPGATHERQD, "vpgatherqd" }, { X86_INS_VPGATHERQQ, "vpgatherqq" }},
		{{ X86_INS_VGATHERDPS, "vgatherdps" }, { X86_INS_VGATHERDPD, "vgatherdpd" }},
		{{ X86_INS_VGATHERQPS, "vgatherqps" }, { X86_INS_VGATHERQPD, "vgatherqpd" }},
	};
	return writeVSIB(handle, code, size, insn, length, regs, false, gather);
}

#pragma clang section text = ".cs_x86_amd64_scatter_text" rodata = ".cs_x86_amd64_scatter_rodata"

/* The caller selected EVEX 0F38 opcode 90-93 or A0-A3 with a memory VSIB. */
CAPSTONE_INTERNAL bool X86_writeVSIBOutput64(
	cs_struct *handle, const uint8_t *code, size_t size, cs_insn *insn,
	uint16_t *length, const struct X86SimpleRegister *regs)
{
	static const struct VSIBRecord scatter[4][2] = {
		{{ X86_INS_VPSCATTERDD, "vpscatterdd" }, { X86_INS_VPSCATTERDQ, "vpscatterdq" }},
		{{ X86_INS_VPSCATTERQD, "vpscatterqd" }, { X86_INS_VPSCATTERQQ, "vpscatterqq" }},
		{{ X86_INS_VSCATTERDPS, "vscatterdps" }, { X86_INS_VSCATTERDPD, "vscatterdpd" }},
		{{ X86_INS_VSCATTERQPS, "vscatterqps" }, { X86_INS_VSCATTERQPD, "vscatterqpd" }},
	};
	if (code[4] < 0xa0)
		return X86_writeGatherOutput64(handle, code, size, insn, length, regs);
	return writeVSIB(handle, code, size, insn, length, regs, true, scatter);
}
