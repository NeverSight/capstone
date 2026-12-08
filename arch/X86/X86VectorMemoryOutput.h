/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */
#if !defined(CS_X86_VECTOR_MEMORY_OUTPUT_H) || defined(X86_VECTOR_MEMORY_INSERT)
#define CS_X86_VECTOR_MEMORY_OUTPUT_H

/* Two vector registers followed by a full-width memory source.
 * The encoding reader has checked the full extent and the semantic row. */
#ifdef X86_VECTOR_MEMORY_INSERT
static inline __attribute__((always_inline)) bool writeVectorInsertMemory(
#else
static bool writeVectorMemory(
#endif
				 const uint8_t *code, cs_insn *insn,
				 uint16_t *insn_size,
				 const struct VectorOutputRow *row,
				 unsigned prefix, unsigned ll, unsigned rex,
				 unsigned dst, unsigned src,
				 const struct X86SimpleRegister *base,
				 unsigned disp_size, int32_t displacement
#ifdef X86_VECTOR_MEMORY_INSERT
			 , unsigned tuple
#endif
			 )
{
	const unsigned offset = prefix + 2 + disp_size;
#ifdef X86_VECTOR_MEMORY_INSERT
	const unsigned length = offset + 1;
#else
	const unsigned length = offset;
#endif
	insn->id = row->id;
	*insn_size = insn->size = (uint16_t)length;
#if defined(X86_VECTOR_MEMORY_INSERT)
	/* Displacement and immediate are separate fields following the header.
	 * Copy all three even when the disp32 leaves a gap between the ends. */
	memcpy(insn->bytes, code, 6);
	if (disp_size == 4)
		memcpy(insn->bytes + 6, code + 6, 4);
	else if (disp_size == 1)
		insn->bytes[6] = code[6];
	insn->bytes[offset] = code[offset];
#elif defined(X86_VECTOR_MEMORY_EVEX)
	/* The EVEX header is six bytes and only its displacement varies. */
	memcpy(insn->bytes, code, 6);
	if (disp_size == 4)
		memcpy(insn->bytes + 6, code + 6, 4);
	else if (disp_size == 1)
		insn->bytes[6] = code[6];
#else
	memcpy(insn->bytes, code, length);
#endif
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	memcpy(insn->mnemonic, row->mnemonic, sizeof(row->mnemonic));
	memset(insn->op_str, 0, sizeof(insn->op_str));
	char *out = writeVectorRegister(insn->op_str, ll, dst);
	memcpy(out, ", ", 2);
	out = writeVectorRegister(out + 2, ll, src);
	memcpy(out, ", xmmword ptr [", 15);
#ifdef X86_VECTOR_MEMORY_INSERT
	out[2] = "xy"[tuple >> 5];
#else
	out[2] = "xyz"[ll];
#endif
	out += 15;
	memcpy(out, base->name, sizeof(base->name));
	out =
#ifdef X86_VECTOR_MEMORY_INSERT
		X86_writeCommonDisplacement(out + base->length, displacement);
#elif defined(X86_VECTOR_MEMORY_PACKED_FP)
		X86_writePaddedDisplacement(out + base->length, displacement);
#else
		X86_writeDisplacement(out + base->length, displacement);
#endif
	*out++ = ']';
#ifdef X86_VECTOR_MEMORY_INSERT
	if (row->immediate)
		appendVectorImmediate(out, code[offset]);
#endif
	if (insn->detail) {
		cs_detail *d = insn->detail;
#ifdef X86_VECTOR_MEMORY_EVEX
		__builtin_memset_inline(d, 0, offsetof(cs_detail, x86) + sizeof(cs_x86));
#else
		memset(d, 0, offsetof(cs_detail, x86) + sizeof(cs_x86));
#endif
		d->groups_count = row->group_count;
		memcpy(d->groups, row->groups, sizeof(row->groups));
		cs_x86 *x = &d->x86;
#ifdef X86_VECTOR_MEMORY_EVEX
		memcpy(x->opcode, code, 4);
#else
#ifdef X86_VECTOR_MEMORY_INSERT
		memcpy(x->opcode, code, 4);
#else
		/* VEX has two or three prefix bytes. */
		memcpy(x->opcode, code, 2);
		x->opcode[prefix - 1] = code[prefix - 1];
#endif
#endif
		x->rex = (uint8_t)rex;
		x->addr_size = 8;
		x->modrm = code[prefix + 1];
		x->encoding.modrm_offset = (uint8_t)(prefix + 1);
		if (disp_size) {
			x->encoding.disp_offset = (uint8_t)(prefix + 2);
			x->encoding.disp_size = (uint8_t)disp_size;
		}
		x->disp = displacement;
		x->op_count = 3;
#ifdef X86_VECTOR_MEMORY_INSERT
		x->op_count += row->immediate;
		x->encoding.imm_offset = (uint8_t)offset;
		x->encoding.imm_size = 1;
		if (row->immediate) {
			cs_x86_op *imm = &x->operands[3];
			imm->type = X86_OP_IMM;
			imm->size = 1;
			imm->imm = code[offset];
			imm->access = (cs_ac_type)row->access[3];
		}
#endif
		static const x86_reg bases[] = { X86_REG_XMM0, X86_REG_YMM0,
						 X86_REG_ZMM0 };
		for (unsigned i = 0; i < 2; ++i) {
			cs_x86_op *op = &x->operands[i];
			op->type = X86_OP_REG;
			op->reg = (x86_reg)(bases[ll] + (i ? src : dst));
			op->size = (uint8_t)(16 << ll);
			op->access = (cs_ac_type)row->access[i];
		}
		cs_x86_op *mem = &x->operands[2];
		mem->type = X86_OP_MEM;
		mem->mem.base = (x86_reg)base->reg;
		mem->mem.scale = 1;
		mem->mem.disp = displacement;
#ifdef X86_VECTOR_MEMORY_INSERT
		mem->size = (uint8_t)tuple;
#else
		mem->size = (uint8_t)(16 << ll);
#endif
		mem->access = (cs_ac_type)row->access[2];
	}
	return true;
}

#endif
