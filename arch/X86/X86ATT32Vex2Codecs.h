/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#ifndef CS_X86_ATT32_VEX2_CODECS_H
#define CS_X86_ATT32_VEX2_CODECS_H

struct X86ATT32CodecRow {
	uint16_t id;
	char mnemonic[16];
	uint8_t group_count, groups[4], size[4], access[4];
};

#define X86_ATT32_CODEC_DATA __attribute__((section(".cs_x86_att_vex2_codecs_rodata")))
#include "X86GenATT32Vex2Codecs.inc"
#undef X86_ATT32_CODEC_DATA

static inline int32_t read_att32_codec_disp(const uint8_t *code)
{
	int32_t disp;
	memcpy(&disp, code, sizeof(disp));
	return disp;
}

__attribute__((section(".cs_x86_att_vex2_codecs_text"), noinline))
static bool writeATT32Vex2Codec(cs_struct *handle, const uint8_t *code, size_t size,
			       cs_insn *insn, uint16_t *length)
{
	const unsigned flags = code[1], modrm = code[3], opcode = code[2];
	const unsigned mod = modrm >> 6, rm = modrm & 7;
	const bool memory = mod != 3, sib = memory && rm == 4;
	const unsigned wide = (flags >> 2) & 1;
	const unsigned form = att32_codec_plan[opcode];
	if (!form || (sib && size < 5))
		return false;
	const struct X86ATT32CodecRow *row = &att32_codec_rows[form][wide][memory];
	if (!row->id)
		return false;
	const unsigned address = sib ? code[4] : 0;
	const unsigned base_n = sib ? address & 7 : rm;
	const unsigned index_n = (address >> 3) & 7;
	if (sib && ((!mod && base_n == 5) || (index_n == 4 && address != 0x24)))
		return false;
	const bool absolute = !mod && base_n == 5;
	const unsigned offset = 4 + sib;
	const unsigned disp_size = !memory ? 0 : mod == 2 || absolute ? 4 : mod;
	const unsigned extent = offset + disp_size;
	if (size < extent)
		return false;

	const int32_t disp = disp_size == 4 ? read_att32_codec_disp(code + offset) :
			     disp_size == 1 ? (int8_t)code[offset] : 0;
	const unsigned scale = address >> 6;
	const unsigned src = (~flags >> 3) & 7, dst = (modrm >> 3) & 7;
	const bool indexed = sib && index_n != 4;
	const unsigned vector_base = wide ? 8 : 0;

	insn->id = row->id;
	*length = insn->size = (uint16_t)extent;
	memcpy(insn->bytes, code, extent);
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	memcpy(insn->mnemonic, row->mnemonic, sizeof(row->mnemonic));
	memset(insn->op_str, 0, sizeof(insn->op_str));
	char *out = insn->op_str;
	if (memory) {
		if (disp || absolute)
			out = write_att32_displacement(out, disp, absolute);
		if (!absolute) {
			*out++ = '(';
			out = write_register(out, 16 + base_n);
			if (indexed) {
				memcpy(out, ", ", 2);
				out = write_register(out + 2, 16 + index_n);
				if (scale) {
					memcpy(out, ", ", 2);
					out[2] = '0' + (1u << scale);
					out += 3;
				}
			}
			*out++ = ')';
		}
	} else {
		out = write_register(out, vector_base + rm);
	}
	memcpy(out, ", ", 2);
	out = write_register(out + 2, vector_base + src);
	memcpy(out, ", ", 2);
	write_register(out + 2, vector_base + dst);

	if (insn->detail) {
		cs_detail *detail = insn->detail;
		memset(detail, 0, offsetof(cs_detail, x86) + sizeof(cs_x86));
		if (!(handle->detail_opt & CS_OPT_ON))
			return true;
		detail->groups_count = row->group_count;
		memcpy(detail->groups, row->groups, sizeof(row->groups));
		cs_x86 *x86 = &detail->x86;
		memcpy(x86->opcode, code, 2);
		x86->addr_size = 4;
		x86->modrm = modrm;
		x86->encoding.modrm_offset = 3;
		x86->op_count = 3;
		for (unsigned i = 0; i < x86->op_count; ++i) {
			x86->operands[i].size = row->size[i];
			x86->operands[i].access = (cs_ac_type)row->access[i];
		}
		const unsigned vector = wide ? X86_REG_YMM0 : X86_REG_XMM0;
		x86->operands[1].type = X86_OP_REG;
		x86->operands[1].reg = (x86_reg)(vector + src);
		cs_x86_op *source = &x86->operands[0];
		if (memory) {
			source->type = X86_OP_MEM;
			source->mem.base = absolute ? X86_REG_INVALID : att_registers[16 + base_n].reg;
			source->mem.index = indexed ? att_registers[16 + index_n].reg : X86_REG_INVALID;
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
			source->reg = (x86_reg)(vector + rm);
		}
		cs_x86_op *dest = &x86->operands[x86->op_count - 1];
		dest->type = X86_OP_REG;
		dest->reg = (x86_reg)(vector + dst);
	}
	return true;
}

#endif
