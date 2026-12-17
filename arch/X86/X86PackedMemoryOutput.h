/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#ifndef CS_X86_PACKED_MEMORY_OUTPUT_H
#define CS_X86_PACKED_MEMORY_OUTPUT_H

struct X86SseRegisterOutput {
	struct X86SimpleOutput output;
	bool reverse;
	bool base_memory;
};
#ifndef X86_PACKED_MEMORY_TYPE_ONLY

#if defined(X86_AMD64_PACKED_HEX) || defined(X86_SCALAR_TRANSFER64)
/* The caller has checked the entire encoding. Two overlapping copies preserve
 * the bytes outside the admitted record, including at an input page boundary. */
static inline void copyPackedEncoding(uint8_t *out, const uint8_t *code,
				      unsigned length)
{
	if (length >= 8) {
		uint64_t first, last;
		unsigned tail = length - 8;
		memcpy(&first, code, sizeof(first));
		memcpy(&last, code + tail, sizeof(last));
		memcpy(out, &first, sizeof(first));
		memcpy(out + tail, &last, sizeof(last));
	} else if (length >= 4) {
		uint32_t first, last;
		unsigned tail = length - 4;
		memcpy(&first, code, sizeof(first));
		memcpy(&last, code + tail, sizeof(last));
		memcpy(out, &first, sizeof(first));
		memcpy(out + tail, &last, sizeof(last));
	} else {
		/* The shortest packed encoding is the three-byte SSE form. */
		memcpy(out, code, 2);
		out[2] = code[2];
	}
}
#endif
#if defined(X86_AMD64_PACKED_VECTOR_REGISTER_NAME) && defined(X86_AMD64_PACKED_HEX)
#define X86_WRITE_PACKED_VECTOR_REGISTER writePackedVectorRegister
#else
#define X86_WRITE_PACKED_VECTOR_REGISTER writeVectorRegister
#endif

#ifdef X86_SCALAR_TRANSFER64
static inline char *writeMemoryMask(char *out, unsigned mask, bool zero)
{
	out[0] = ' ';
	out[1] = '{';
	out[2] = 'k';
	out[4] = '}';
	out[3] = (char)('0' + mask);
	if (zero)
		memcpy(out + 5, " {z}", 4);
	return out + (zero ? 9 : 5);
}

/* Transfer records omit the optional mask and implicit effects.
 * Vector loads can have a 15-character mnemonic. */
struct X86TransferOutput {
	unsigned id;
	char mnemonic[16];
	uint8_t group, width, element;
	bool reverse;
};
__attribute__((always_inline))
#endif
static bool writePackedMemory(const uint8_t *code, cs_insn *insn,
			      uint16_t *insn_size,
#ifdef X86_SCALAR_TRANSFER64
			      const struct X86TransferOutput *entry,
			      uint8_t rex, bool vex_lanes,
#else
			      const struct X86SseRegisterOutput *entry,
			      uint8_t rex,
#endif
			      unsigned offset, size_t size, bool vex)
{
#ifdef X86_SCALAR_TRANSFER64
	const uint8_t mr = code[offset - 1];
	const unsigned field = ((mr >> 3) & 7) | ((rex & 4) << 1);
	const bool evex = offset == 6;
	const unsigned mask = evex ? code[3] & 7 : 0;
	const bool zero = evex && (code[3] & 128);
	const unsigned number = field | (evex ? (~(unsigned)code[1] & 16) : 0);
	/* The VEX3 lane reader supplies either a map 0F3A imm8 or
	 * indexed packed arithmetic in 0F38. Only the insertion and
	 * arithmetic forms consume vvvv. */
	const bool immediate = vex_lanes && (code[1] & 31) == 3;
	const bool fused = vex_lanes ? !immediate : evex && code[4] >= 0xa6;
	const bool has_source = fused || (immediate && code[3] == 0x18);
	const unsigned vex_width = vex_lanes ? (16u << ((code[2] >> 2) & 1)) :
					       0;
	const bool broadcast = !vex_lanes && fused && (code[3] & 0x10);
	/* Permutes and arithmetic load the whole vector. INSERT/EXTRACT
	 * transfer a fixed 128-bit lane regardless of the YMM register. */
	const unsigned lane_width = immediate && entry->element ?
					    entry->element : vex_width;
	const unsigned element = vex_lanes ? lane_width :
				 broadcast ? 4u << (code[2] >> 7) :
					     entry->element;
	const unsigned tuple = evex ? element : 1;
	const unsigned source =
		has_source ?
			((~(unsigned)code[2] >> 3) & 15) |
				(evex ? ((~(unsigned)code[3] & 8) << 1) : 0) :
			0;
#else
	const uint8_t mr = code[offset - 1], opcode = code[offset - 2];
	const unsigned number = ((mr >> 3) & 7) | ((rex & 4) << 1);
#endif
	const unsigned mod = mr >> 6, rm = mr & 7;
	const bool rip = !mod && rm == 5, sib = rm == 4;
	const unsigned disp_size = mod == 2 || rip ? 4 : mod;
	const unsigned disp_offset = offset + sib;
#ifdef X86_SCALAR_TRANSFER64
	const unsigned length = disp_offset + disp_size + immediate;
#else
	const unsigned length = disp_offset + disp_size;
#endif
#ifdef X86_LEGACY_INDEXED_MEMORY
	if (size < length)
		return false;
	unsigned base_number = rm, scale_bits = 0;
	const struct X86SimpleRegister *index = NULL;
	if (sib) {
		const uint8_t encoding = code[offset];
		const unsigned index_number = ((rex & 2) << 2) |
					      ((encoding >> 3) & 7);
		base_number = encoding & 7;
		/* The ordinary decoder prints base-less SIB and explicit RIZ. */
		if ((!mod && base_number == 5) ||
		    (index_number == 4 && encoding != 0x24))
			return false;
		if (index_number != 4) {
			index = &x86_simple_registers[3][index_number];
			scale_bits = encoding >> 6;
		}
	}
#else
	if (size < length || (sib && ((rex & 2) || code[offset] != 0x24)))
		return false;
#endif
#ifdef X86_SCALAR_TRANSFER64
	const int32_t disp =
		disp_size == 4 ? X86_readDisp32(code + disp_offset) :
		disp_size == 1 ? (int8_t)code[disp_offset] * (int)tuple :
				 0;
#else
	const int32_t disp = disp_size == 4 ?
				     X86_readDisp32(code + disp_offset) :
			     disp_size == 1 ? (int8_t)code[disp_offset] :
					      0;
#endif
#ifdef X86_LEGACY_INDEXED_MEMORY
	const struct X86SimpleRegister *base =
		&x86_simple_registers[3][((rex & 1) << 3) | base_number];
#else
	const struct X86SimpleRegister *base =
		&x86_simple_registers[3][((rex & 1) << 3) | rm];
#endif
#ifdef X86_SCALAR_TRANSFER64
	const struct X86TransferOutput *row = entry;
#else
	const struct X86SimpleOutput *row = &entry->output;
#endif
	insn->size = *insn_size = (uint16_t)length;
	insn->id = row->id;
#if defined(X86_AMD64_PACKED_HEX) || defined(X86_SCALAR_TRANSFER64)
	copyPackedEncoding(insn->bytes, code, length);
#else
	memcpy(insn->bytes, code, insn->size);
#endif
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	memcpy(insn->mnemonic, row->mnemonic, sizeof(row->mnemonic));
	memset(insn->op_str, 0, sizeof(insn->op_str));
#ifdef X86_SCALAR_TRANSFER64
	const unsigned ll = !vex ? 0 :
			    evex ? (code[3] >> 5) & 3 :
				   (code[offset - 3] >> 2) & 1;
#else
	const unsigned ll = vex && (code[1] & 4);
#endif
	char *out = insn->op_str;
	if (!entry->reverse) {
		out = X86_WRITE_PACKED_VECTOR_REGISTER(out, ll, number);
#ifdef X86_SCALAR_TRANSFER64
		if (mask)
			out = writeMemoryMask(out, mask, zero);
		if (has_source) {
			memcpy(out, ", ", 2);
			out = X86_WRITE_PACKED_VECTOR_REGISTER(out + 2, ll,
							       source);
		}
#endif
		memcpy(out, ", ", 2);
		out += 2;
	}
#ifdef X86_SCALAR_TRANSFER64
	if (element < 16) {
		memcpy(out, "dword ptr [", 11);
		if (element == 8)
			*out = 'q';
		out += 11;
	} else {
		static const char vector_ptr[] __attribute__((
			section(".cs_x86_amd64_vex_rows"))) = "xmmword ptr [";
		memcpy(out, vector_ptr, sizeof(vector_ptr) - 1);
		*out = element == 64 ? 'z' : element == 32 ? 'y' : 'x';
		out += sizeof(vector_ptr) - 1;
	}
#elif defined(X86_LEGACY_PACKED_MEMORY)
	const unsigned width = row->ops[entry->reverse ? 0 : 1].size;
	if (width < 16) {
		memcpy(out, "dword ptr [", 11);
		if (width == 8)
			*out = 'q';
		out += 11;
	} else {
		memcpy(out, "xmmword ptr [", 13);
		out += 13;
	}
#else
	memcpy(out, "xmmword ptr [", 13);
	if (ll)
		*out = 'y';
	out += 13;
#endif
	if (rip) {
		memcpy(out, "rip", 3);
		out += 3;
	} else {
#ifdef X86_AMD64_PACKED_HEX
		/* The register table pads the name with zeroes. */
		memcpy(out, base->name, sizeof(base->name));
#else
		memcpy(out, base->name, base->length);
#endif
		out += base->length;
	}
#ifdef X86_LEGACY_INDEXED_MEMORY
	if (index)
		out = X86_writeScaledIndex(out, index, scale_bits);
#endif
#ifdef X86_SCALAR_TRANSFER64
	out = X86_writeCommonDisplacement(out, disp);
#elif defined(X86_AMD64_PACKED_HEX)
	out = X86_writePaddedDisplacement(out, disp);
#else
	out = X86_writeDisplacement(out, disp);
#endif
	*out++ = ']';
#ifdef X86_SCALAR_TRANSFER64
	if (broadcast) {
		memcpy(out, "{1to", 4);
		if (element == 8)
			memcpy(out + 4, "8}", 2);
		else {
			memcpy(out + 4, "16", 2);
			out[6] = '}';
		}
	}
#endif
	if (entry->reverse) {
#ifdef X86_SCALAR_TRANSFER64
		if (mask)
			out = writeMemoryMask(out, mask, false);
#endif
		memcpy(out, ", ", 2);
#ifdef X86_SCALAR_TRANSFER64
		out = X86_WRITE_PACKED_VECTOR_REGISTER(out + 2, ll, number);
#else
		X86_WRITE_PACKED_VECTOR_REGISTER(out + 2, ll, number);
#endif
	}
#ifdef X86_SCALAR_TRANSFER64
	if (immediate)
		appendVectorImmediate(out, code[length - 1]);
#endif
	if (insn->detail) {
#ifdef X86_SCALAR_TRANSFER64
		const unsigned bank = ll == 2 ? X86_REG_ZMM0 :
				      ll      ? X86_REG_YMM0 :
						X86_REG_XMM0;
		const uint16_t reg = (uint16_t)(bank + number);
		cs_detail *detail = insn->detail;
		memset(detail, 0, offsetof(cs_detail, x86) + sizeof(cs_x86));
		detail->groups_count = row->group != 0;
		detail->groups[0] = row->group;
		if (mask && ll < 2) {
			detail->groups_count = 2;
			detail->groups[1] = X86_GRP_VLX;
		} else if (!evex && (row->id == X86_INS_VMOVUPS ||
				     row->id == X86_INS_VMOVUPD)) {
			detail->groups_count = 2;
			detail->groups[1] = X86_GRP_NOVLX;
		}
		cs_x86 *x = &detail->x86;
		x->addr_size = 8;
		x->rex = rex;
		x->modrm = mr;
		const unsigned last = 1 + (mask != 0 || has_source);
		x->op_count = (uint8_t)(last + 1 + immediate);
		if (immediate) {
			cs_x86_op *imm = &x->operands[last + 1];
			imm->type = X86_OP_IMM;
			imm->size = 1;
			imm->imm = code[length - 1];
			x->encoding.imm_offset = (uint8_t)(length - 1);
			x->encoding.imm_size = 1;
		}
		cs_x86_op *vec = &x->operands[entry->reverse ? last : 0];
		cs_x86_op *mem = &x->operands[entry->reverse ? 0 : last];
		vec->type = X86_OP_REG;
		vec->reg = (x86_reg)reg;
		vec->size = (uint8_t)(vex_lanes ? vex_width : row->width);
		mem->size = element;
		x->operands[0].access = CS_AC_WRITE;
		x->operands[last].access = CS_AC_READ;
		if (has_source) {
			cs_x86_op *src = &x->operands[1];
			src->type = X86_OP_REG;
			src->reg = (x86_reg)(bank + source);
			src->size = vec->size;
			src->access = CS_AC_READ;
			if (fused)
				vec->access =
					(cs_ac_type)(CS_AC_READ | CS_AC_WRITE);
			if (broadcast)
				mem->avx_bcast = element == 8 ?
							 X86_AVX_BCAST_8 :
							 X86_AVX_BCAST_16;
		} else if (mask) {
			cs_x86_op *k = &x->operands[1];
			k->type = X86_OP_REG;
			k->reg = (x86_reg)(X86_REG_K0 + mask);
			k->size = row->width == 64 &&
						  row->id == X86_INS_VMOVUPS ?
					  2 :
					  1;
			k->access = CS_AC_READ;
			k->avx_zero_opmask = zero;
			if (!entry->reverse && !zero)
				vec->access =
					(cs_ac_type)(CS_AC_READ | CS_AC_WRITE);
		}
		if (vex)
			memcpy(x->opcode, code, offset - 2);
		else {
			x->opcode[0] = 0x0f;
			x->opcode[1] = code[offset - 2];
			if (!entry->reverse)
				vec->access =
					(cs_ac_type)(CS_AC_READ | CS_AC_WRITE);
		}
#else
		const uint16_t reg =
			(uint16_t)((ll ? X86_REG_YMM0 : X86_REG_XMM0) + number);
		X86_writeSimpleDetail(insn->detail, row, 0x0f, rex, mr,
				      entry->reverse ? 0 : reg,
				      entry->reverse ? reg : 0);
		cs_x86 *x = &insn->detail->x86;
		if (vex) {
			memcpy(x->opcode, code, 2);
		} else {
			x->opcode[1] = opcode;
#ifdef X86_LEGACY_PACKED_MEMORY
			if (code[0] == 0x66)
				x->prefix[2] = 0x66;
#endif
		}
#endif
		x->encoding.modrm_offset = (uint8_t)(offset - 1);
		if (disp_size) {
			x->encoding.disp_offset = (uint8_t)disp_offset;
			x->encoding.disp_size = (uint8_t)disp_size;
		}
		if (sib) {
#ifdef X86_LEGACY_INDEXED_MEMORY
			x->sib = code[offset];
			x->sib_base = (x86_reg)base->reg;
			x->sib_scale = (int8_t)(1u << scale_bits);
			if (index)
				x->sib_index = (x86_reg)index->reg;
#else
			x->sib = 0x24;
			x->sib_base = (x86_reg)base->reg;
			x->sib_scale = 1;
#endif
		}
		x->disp = disp;
#ifdef X86_SCALAR_TRANSFER64
		cs_x86_op *op = mem;
#else
		cs_x86_op *op = &x->operands[entry->reverse ? 0 : 1];
#endif
		op->type = X86_OP_MEM;
		op->mem.base = rip ? X86_REG_RIP : (x86_reg)base->reg;
#ifdef X86_LEGACY_INDEXED_MEMORY
		op->mem.scale = 1 << scale_bits;
		op->mem.index = x->sib_index;
#else
		op->mem.scale = 1;
#endif
		op->mem.disp = disp;
	}
	return true;
}

#undef X86_WRITE_PACKED_VECTOR_REGISTER

#endif

#endif
