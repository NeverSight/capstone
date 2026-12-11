/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#ifndef CS_X86_ATT32_VEX3_LANES_H
#define CS_X86_ATT32_VEX3_LANES_H

#include "X86ATTMemoryOutput.h"

struct X86ATT32LaneRow {
	uint16_t id;
	char mnemonic[16];
	uint8_t group_count, groups[4], size[4], access[4];
};

#ifdef X86_INTEL32_LANE_OUTPUT
#define X86_ATT32_LANE_DATA __attribute__((section(".cs_x86_intel32_vector_rodata")))
#else
#define X86_ATT32_LANE_DATA __attribute__((section(".cs_x86_att_vex3_output_rodata")))
#endif
#ifdef X86_INTEL32_LANE_OUTPUT
#include "X86GenIntel32Vex3NarrowRows.inc"
#include "X86GenIntel32ExtractRows.inc"
#else
#include "X86GenATT32Vex3Lanes.inc"
#endif
#undef X86_ATT32_LANE_DATA

#ifdef X86_INTEL32_LANE_OUTPUT
__attribute__((section(".cs_x86_intel32_vector_text"), noinline))
static bool writeIntel32Vex3Lane(cs_struct *handle, const uint8_t *code, size_t size,
				 cs_insn *insn, uint16_t *length)
#else
__attribute__((section(".cs_x86_att_vex3_output_text"), noinline))
static bool writeATT32Vex3Lane(cs_struct *handle, const uint8_t *code, size_t size,
			       cs_insn *insn, uint16_t *length)
#endif
{
	if (size < 5 || (code[2] & 0x83) != 1)
		return false;
	const unsigned map = code[1], opcode = code[3], flags = code[2];
#ifdef X86_INTEL32_LANE_OUTPUT
	const bool extract = map == 0xe3 && (opcode & 0xdf) == 0x19;
#else
	const bool extract = false;
#endif
#ifdef X86_INTEL32_LANE_OUTPUT
	const bool insert = map == 0xe3 && !extract;
	const bool has_immediate = insert || extract;
	const unsigned form = insert ? (opcode == 0x38 ? 1 : 0) :
				      map == 0xe2 ? att32_lane_plan[opcode] : 0;
	if ((!form && !extract) ||
	    (insert ? (flags & 0x44) != 0x44 : (flags & 0x78) != 0x78) ||
	    (extract && !(flags & 4)))
		return false;
#else
	const bool lanes = map == 0xe3 && !extract;
	const bool align = lanes && opcode == 0x0f;
	const bool packed = map == 0xe2 && (opcode == 0x00 || opcode == 0x3a);
	const unsigned form = lanes ? (opcode == 0x38 ? 1 : align ? 9 : 0) :
				      map == 0xe2 ? att32_lane_plan[opcode] : 0;
	const bool has_vvvv = lanes || packed;
	const bool has_immediate = lanes || extract;
	if ((!form && !extract) ||
	    (has_vvvv ? !(flags & 0x40) : (flags & 0x78) != 0x78) ||
	    ((extract || (lanes && !align)) && !(flags & 4)))
		return false;
#endif
	const unsigned modrm = code[4], mod = modrm >> 6, rm = modrm & 7;
	const bool memory = mod != 3, sib = memory && rm == 4;
	const unsigned wide = (flags >> 2) & 1;
	const struct X86ATT32LaneRow *row = &att32_lane_rows[form][wide][memory];
#ifdef X86_INTEL32_LANE_OUTPUT
	if (extract)
		row = &intel32_lane_extract[(opcode >> 5) & 1];
#endif
	if (!row->id || (sib && size < 6))
		return false;
	const unsigned address = sib ? code[5] : 0;
	const unsigned base_n = sib ? address & 7 : rm;
	const unsigned index_n = (address >> 3) & 7;
	if (sib && ((!mod && base_n == 5) || (index_n == 4 && address != 0x24)))
		return false;
	const bool absolute = !mod && base_n == 5;
	const unsigned offset = 5 + sib;
	const unsigned disp_size = !memory ? 0 : mod == 2 || absolute ? 4 : mod;
	const unsigned immediate = offset + disp_size;
	const unsigned extent = immediate + has_immediate;
	if (size < extent)
		return false;

	const int32_t disp = disp_size == 4 ? X86_readDisp32(code + offset) :
			     disp_size == 1 ? (int8_t)code[offset] : 0;
	const unsigned value = has_immediate ? code[immediate] : 0;
	const unsigned scale = address >> 6;
	const unsigned src = (~flags >> 3) & 7, dst = (modrm >> 3) & 7;
	const struct X86SimpleRegister *base = &x86_simple_registers[2][base_n];
	const struct X86SimpleRegister *index =
		sib && index_n != 4 ? &x86_simple_registers[2][index_n] : NULL;

	insn->id = row->id;
	*length = insn->size = (uint16_t)extent;
	memcpy(insn->bytes, code, extent);
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	memcpy(insn->mnemonic, row->mnemonic, sizeof(row->mnemonic));
	memset(insn->op_str, 0, sizeof(insn->op_str));
#ifdef X86_INTEL32_LANE_OUTPUT
	/* Intel presents the same decoded operands in reverse order. */
	char *out = insn->op_str;
	if (!extract) {
		out = writeVectorRegister(out, wide, dst);
		memcpy(out, ", ", 2);
		out += 2;
	}
	if (insert) {
		out = writeVectorRegister(out, wide, src);
		memcpy(out, ", ", 2);
		out += 2;
	}
	if (memory) {
		const unsigned width = row->size[extract ? 2 : insert];
		const char *kind = width == 16 ? "xmmword ptr [" :
				   width == 8  ? "qword ptr [" :
				   width == 4  ? "dword ptr [" :
				   width == 2  ? "word ptr [" : "byte ptr [";
		const unsigned kind_len = width == 16 ? 13 : width >= 4 ? 11 : 10;
		memcpy(out, kind, kind_len);
		out += kind_len;
		if (absolute) {
			out = writeUnsignedImmediate(out, (uint32_t)disp);
		} else {
			memcpy(out, base->name, sizeof(base->name));
			out += base->length;
			if (index)
				out = X86_writeScaledIndex(out, index, scale);
			out = X86_writeDisplacement(out, disp);
		}
		*out++ = ']';
	} else {
		out = writeVectorRegister(out, 0, rm);
	}
	if (extract) {
		memcpy(out, ", ", 2);
		out = writeVectorRegister(out + 2, wide, dst);
	}
	if (has_immediate) {
		memcpy(out, ", ", 2);
		writeUnsignedImmediate(out + 2, value);
	}
#else
	char *out = insn->op_str;
	if (has_immediate) {
		*out++ = '$';
		out = writeUnsignedImmediate(out, value);
		memcpy(out, ", ", 2);
		out += 2;
	}
	if (memory) {
		out = absolute ? writeUnsignedImmediate(out, (uint32_t)disp) :
				 writeATTMemoryAddress(out, base, index, scale, false, disp);
	} else {
		*out++ = '%';
		out = writeVectorRegister(out, (packed || align) ? wide : 0, rm);
	}
	out[0] = ',';
	out[1] = ' ';
	out[2] = '%';
	out += 3;
	if (has_vvvv) {
		out = writeVectorRegister(out, wide, src);
		out[0] = ',';
		out[1] = ' ';
		out[2] = '%';
		out += 3;
	}
	writeVectorRegister(out, wide, dst);
#endif

	if (insn->detail) {
		cs_detail *detail = insn->detail;
		memset(detail, 0, offsetof(cs_detail, x86) + sizeof(cs_x86));
		if (!(handle->detail_opt & CS_OPT_ON))
			return true;
		detail->groups_count = row->group_count;
		memcpy(detail->groups, row->groups, sizeof(row->groups));
		cs_x86 *x86 = &detail->x86;
		memcpy(x86->opcode, code, 3);
		x86->addr_size = 4;
		x86->modrm = modrm;
		x86->encoding.modrm_offset = 4;
#ifdef X86_INTEL32_LANE_OUTPUT
		x86->op_count = insert ? 4 : (extract ? 3 : 2);
#else
		x86->op_count = 2 + has_vvvv + has_immediate;
#endif
		for (unsigned i = 0; i < x86->op_count; ++i) {
#ifdef X86_INTEL32_LANE_OUTPUT
			const unsigned meta = x86->op_count - i - 1;
#else
			const unsigned meta = i;
#endif
			x86->operands[i].size = row->size[meta];
			x86->operands[i].access = (cs_ac_type)row->access[meta];
		}
		const unsigned vector = wide ? X86_REG_YMM0 : X86_REG_XMM0;
#ifdef X86_INTEL32_LANE_OUTPUT
		if (has_immediate) {
			x86->encoding.imm_offset = immediate;
			x86->encoding.imm_size = 1;
			cs_x86_op *imm = &x86->operands[x86->op_count - 1], *src1 = &x86->operands[1];
			imm->type = X86_OP_IMM;
			imm->imm = value;
			if (insert) {
				src1->type = X86_OP_REG;
				src1->reg = (x86_reg)(vector + src);
			}
		}
		cs_x86_op *source = &x86->operands[extract ? 0 : 1 + insert];

#else
		if (has_immediate) {
			x86->encoding.imm_offset = immediate;
			x86->encoding.imm_size = 1;
			cs_x86_op *imm = &x86->operands[0];
			imm->type = X86_OP_IMM;
			imm->imm = value;
		}
		cs_x86_op *source = &x86->operands[has_immediate];
		cs_x86_op *src1 = source + 1;
		if (has_vvvv) {
			src1->type = X86_OP_REG;
			src1->reg = (x86_reg)(vector + src);
		}
#endif
		if (memory) {
			source->type = X86_OP_MEM;
			source->mem.base = absolute ? X86_REG_INVALID : (x86_reg)base->reg;
			source->mem.index = index ? (x86_reg)index->reg : X86_REG_INVALID;
			source->mem.scale = 1u << scale;
			source->mem.disp = x86->disp = disp;
			if (disp_size) {
				x86->encoding.disp_offset = offset;
				x86->encoding.disp_size = disp_size;
			}
			if (sib) {
				x86->sib = address;
				x86->sib_base = source->mem.base;
				x86->sib_index = source->mem.index;
				x86->sib_scale = source->mem.scale;
			}
		} else {
			source->type = X86_OP_REG;
#ifdef X86_INTEL32_LANE_OUTPUT
			source->reg = (x86_reg)(X86_REG_XMM0 + rm);
#else
			source->reg = (x86_reg)((packed || align ? vector : X86_REG_XMM0) + rm);
#endif
		}
#ifdef X86_INTEL32_LANE_OUTPUT
		cs_x86_op *dest = &x86->operands[extract];
#else
		cs_x86_op *dest = &x86->operands[x86->op_count - 1];
#endif
		dest->type = X86_OP_REG;
		dest->reg = (x86_reg)(vector + dst);
	}
	return true;
}

#endif
