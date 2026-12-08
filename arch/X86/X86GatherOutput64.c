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

/* The caller selected EVEX 0F38 opcode 90-93 with a memory VSIB. */
CAPSTONE_INTERNAL bool X86_writeGatherOutput64(
	cs_struct *handle, const uint8_t *code, size_t size, cs_insn *insn,
	uint16_t *length, const struct X86SimpleRegister *regs)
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

	const unsigned destination = ((modrm >> 3) & 7) |
				     ((rxb & 4) << 1) | (~p0 & 16);
	const unsigned index = ((sib >> 3) & 7) | ((rxb & 2) << 2) | ((~p2 & 8) << 1);
	if (destination == index)
		return false;
	const unsigned opcode = code[4] & 3, w = p1 >> 7;
	const unsigned dest_bank = ll - (ll && (opcode & 1) && !w);
	const unsigned index_bank = ll - (ll && !(opcode & 1) && w);
	const unsigned scale = sib >> 6;
	const bool qword_memory = !ll && (opcode & 1) && !w;
	const unsigned width = 16u << dest_bank;
	const unsigned memory_size = qword_memory ? 8 : width;
	const struct X86SimpleRegister *base = &regs[base_number | ((rxb & 1) << 3)];
	const int32_t disp = disp_size == 4 ? X86_readDisp32(code + 7) :
			     disp_size == 1 ? (int8_t)code[7] * (int)(4u << w) : 0;
	static const struct {
		uint16_t id;
		char name[12];
	} rows[4][2] = {
		{{ X86_INS_VPGATHERDD, "vpgatherdd" }, { X86_INS_VPGATHERDQ, "vpgatherdq" }},
		{{ X86_INS_VPGATHERQD, "vpgatherqd" }, { X86_INS_VPGATHERQQ, "vpgatherqq" }},
		{{ X86_INS_VGATHERDPS, "vgatherdps" }, { X86_INS_VGATHERDPD, "vgatherdpd" }},
		{{ X86_INS_VGATHERQPS, "vgatherqps" }, { X86_INS_VGATHERQPD, "vgatherqpd" }},
	};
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

	char *out = writeVectorRegister(insn->op_str, dest_bank, destination);
	memcpy(out, " {k0}, ", 7);
	out[3] += (char)k;
	out += 7;
	if (qword_memory) {
		memcpy(out, "qword ptr [", 11);
		out += 11;
	} else {
		memcpy(out, "xmmword ptr [", 13);
		out[0] = "xyz"[dest_bank];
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
	*X86_writeCommonDisplacement(out, disp) = ']';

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
		op[0].type = op[1].type = X86_OP_REG;
		op[0].reg = (x86_reg)(bank[dest_bank] + destination);
		op[0].size = (uint8_t)width;
		op[0].access = op[1].access = CS_AC_READ_WRITE;
		op[1].reg = (x86_reg)(X86_REG_K0 + k);
		op[1].size = (uint8_t)(1 + (!w && !(opcode & 1) && ll == 2));
		op[2].type = X86_OP_MEM;
		op[2].size = (uint8_t)memory_size;
		op[2].access = CS_AC_READ;
		op[2].mem.base = x->sib_base;
		op[2].mem.index = index_reg;
		op[2].mem.scale = (int)(1u << scale);
		op[2].mem.disp = disp;
	}
	return true;
}
