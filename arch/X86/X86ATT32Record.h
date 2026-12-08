/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

/* Instantiated for ordinary ModR/M and for the previously rejected SIB form. */
#if X86_ATT32_INDEXED
#define X86_ATT32_ADDRESS_BASE base
#define X86_ATT32_DISP_OFFSET 5
#define X86_ATT32_HEADER_END 5u
#else
#define X86_ATT32_ADDRESS_BASE rm
#define X86_ATT32_DISP_OFFSET 4
#define X86_ATT32_HEADER_END sizeof(header)
#endif

X86_ATT32_RECORD_STORAGE CS_PRESERVE_MOST bool
X86_ATT32_RECORD(cs_struct *handle, const uint8_t *code, size_t size,
		     cs_insn *insn, uint16_t *length, cs_record_request request)
{
#if defined(__x86_64__) && !X86_ATT32_INDEXED
	/* Preserve the original frame-record extent with DW_CFA_nop. */
	__asm__(".cfi_escape 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0");
#endif
#if X86_ATT32_INDEXED
	/* The ordinary reader already validated the mode, prefix, and ModR/M. */
	if (size < X86_ATT32_HEADER_END)
		goto fallback;
#else
	if (!code || !size)
		goto fallback;
	if (request || handle->no_text || handle->mode != CS_MODE_32 ||
	    handle->mnem_list || handle->doing_mem || handle->insn_id != X86_get_insn_id ||
	    handle->post_printer != X86_postprinter || cs_vsnprintf != cs_default_vsnprintf)
		goto fallback;
	const unsigned lead = code[0];
	const bool stack = lead >= 0x50 && lead <= 0x5f;
	if (stack || lead == 0x90 || lead == 0xcc) {
		if (handle->disasm != X86_getInstruction)
			goto fallback;
		write_att32_short_record(handle, lead, insn, length, stack ? (lead >> 3) & 1 :
					 lead == 0xcc ? 3 : 2);
		return true;
	}
	if (size < sizeof(uint32_t))
		goto fallback;
#endif
	uint32_t header;
	memcpy(&header, code, sizeof(header));
	const unsigned first = header & 255;
	const unsigned flags = (header >> 8) & 255;
	const unsigned opcode = (header >> 16) & 255;
	const unsigned modrm = header >> 24;
	const unsigned mod = modrm >> 6;
	const unsigned rm = modrm & 7;
	const bool vex = first == 0xc5;
	const bool wide = vex && (flags & 4);
#if X86_ATT32_INDEXED
	const bool memory = true;
#else
	const bool memory = mod != 3;
	if (vex ? (flags & 0xc0) != 0xc0 : flags != 0x0f)
		goto fallback;
	if (!vex && first != 0x66 && first != 0xf3)
		goto fallback;
	if (!memory && opcode - 0x71 < 3) {
		__attribute__((musttail)) return X86_decodeATT32Shift(
			handle, code, size, insn, length, request);
	}
#endif
	const unsigned pp = flags & 3;
	uint32_t plan;
	if (memory) {
#if !X86_ATT32_INDEXED && defined(__x86_64__)
		if (rm == 4) {
			__attribute__((musttail)) return decodeATT32IndexedRecord(
				handle, code, size, insn, length, request);
		}
#endif
#if defined(__x86_64__)
		if ((vex && pp != 1 && pp != 2) || handle->imm_unsigned)
#else
		if (rm == 4 || (vex && pp != 1 && pp != 2) || handle->imm_unsigned)
#endif
			goto fallback;
		const unsigned format = vex ? 1 + (wide ? 2 : 0) + pp : first == 0xf3;
		const uint32_t word = att_memory_index[((opcode * 219) >> 6) & 7];
		if ((word & 255) != opcode)
			goto uncommon_form;
		const unsigned index = (word >> (8 + 3 * format)) & 7;
		if (!index)
			goto uncommon_form;
		plan = att_memory_plan[index + (word >> 26)];
	} else {
		if (vex && pp != 1)
			goto fallback;
		const unsigned key = att_simd_register_index[(opcode ^ (opcode >> 2) ^ (opcode >> 6)) & 63];
		if ((key >> 8) != opcode)
			goto uncommon_form;
		const struct X86ATTRegisterPlans *plans = &att_simd_opcodes[key & 255];
		plan = vex ? plans->vex : first == 0x66 ? plans->sse :
			      opcode == 0x6f ? X86_ATT_F3_MOVDQU : 0;
	}
	const unsigned recipe = (plan >> X86_VEX_RECORD_RECIPE_SHIFT) & 255;
	const unsigned count = recipe >> 6;
	const unsigned vvvv = (~flags >> 3) & 7;
	if (!plan)
		goto uncommon_form;
	if (vex && count == 2 && vvvv)
		goto fallback;

	int32_t disp = 0;
	unsigned disp_size = 0;
#if X86_ATT32_INDEXED
	const unsigned address = code[sizeof(header)];
	const unsigned base = address & 7;
	const unsigned index = (address >> 3) & 7;
	const unsigned scale = address >> 6;
	const bool absolute = mod == 0 && base == 5;
	if (absolute || (index == 4 && address != 0x24))
		goto fallback;
#else
	const bool absolute = mod == 0 && rm == 5;
#endif
	if (memory) {
		disp_size = mod == 2 || absolute ? 4 : mod;
		if (size < X86_ATT32_HEADER_END + disp_size)
			goto fallback;
#if X86_ATT32_INDEXED
		insn->bytes[sizeof(header)] = address;
#endif
		/* No path rejects the instruction after the displacement fits. */
		if (disp_size == 1) {
			const uint8_t byte = code[X86_ATT32_DISP_OFFSET];
			disp = (int8_t)byte;
			insn->bytes[X86_ATT32_DISP_OFFSET] = byte;
		} else if (disp_size == 4) {
			memcpy(&disp, code + X86_ATT32_DISP_OFFSET, sizeof(disp));
			memcpy(insn->bytes + X86_ATT32_DISP_OFFSET, &disp, sizeof(disp));
		}
	}
	const unsigned form_index = (plan & 255) - (memory ? 0 : X86_ATT_REGISTER_FIRST - 1);
	const struct X86ATTOutputForm *form = &att_output_forms[form_index];
	const unsigned vector_base = wide ? 8 : 0;
	const unsigned regs[] = { ((modrm >> 3) & 7) + vector_base, vvvv + vector_base,
				  rm + vector_base };

	insn->id = (plan >> X86_VEX_RECORD_PUBLIC_SHIFT) & 4095;
	*length = insn->size = X86_ATT32_HEADER_END + disp_size;
	memcpy(insn->bytes, &header, sizeof(header));
	const char *mnemonic = att_register_mnemonics + (form->mnemonic >> 5);
	const unsigned name_size = (form->mnemonic & 31) - 1;
#if defined(__x86_64__) && !X86_ATT32_INDEXED
	/* The pool permits a 16-byte read at every mnemonic. The sliding
	 * mask keeps the name and clears its tab and any following bytes. */
	const __m128i chars = _mm_loadu_si128((const __m128i_u *)mnemonic);
	const __m128i mask = _mm_loadu_si128(
		(const __m128i_u *)(att32_mnemonic_mask + 16 - name_size));
	_mm_storeu_si128((__m128i_u *)insn->mnemonic, _mm_and_si128(chars, mask));
	memset(insn->mnemonic + 16, 0, sizeof(insn->mnemonic) - 16);
#else
	/* The generated pool permits a 16-byte read from every name. Clear
	 * the tab and following bytes in the last word before storing it. */
	const unsigned tail_offset = name_size > 8 ? 8 : 0;
	uint64_t head, tail;
	memcpy(&head, mnemonic, sizeof(head));
	memcpy(&tail, mnemonic + tail_offset, sizeof(tail));
	tail &= UINT64_MAX >> (((16 - name_size) & 7) * 8);
	memset(insn->mnemonic + sizeof(head), 0, sizeof(insn->mnemonic) - sizeof(head));
	memcpy(insn->mnemonic, &head, sizeof(head));
	memcpy(insn->mnemonic + tail_offset, &tail, sizeof(tail));
#endif
#if !X86_ATT32_INDEXED && defined(__x86_64__)
	if (!memory)
		return writeATT32SimdRegisters(handle, insn, header, plan, count, vvvv);
#endif
	memset(insn->op_str, 0, sizeof(insn->op_str));

	cs_x86 *x86 = NULL;
	unsigned permissions = 0;
	if (insn->detail) {
		cs_detail *detail = insn->detail;
		memset(detail, 0, offsetof(cs_detail, x86) + sizeof(cs_x86));
		if (handle->detail_opt & CS_OPT_ON) {
			x86 = &detail->x86;
			x86->prefix[2] = first == 0x66 ? 0x66 : 0;
			x86->opcode[0] = vex ? 0xc5 : 0x0f;
			x86->opcode[1] = vex ? flags : opcode;
			x86->addr_size = 4;
			x86->modrm = modrm;
			x86->encoding.modrm_offset = 3;
			x86->op_count = count;
			x86->disp = disp;
			if (disp_size) {
				x86->encoding.disp_offset = X86_ATT32_DISP_OFFSET;
				x86->encoding.disp_size = disp_size;
			}
			/* The generator checks that raw register forms leave EFLAGS
			 * unchanged and use these operand permissions. */
			const unsigned destination = CS_AC_WRITE |
						     ((plan & X86_VEX_RECORD_READS_DST) ? CS_AC_READ : 0);
			permissions = memory ? form->access :
				      count == 3 ? CS_AC_READ | (CS_AC_READ << 2) |
						   (CS_AC_WRITE << 4) :
						   CS_AC_READ | (destination << 2);
			detail->groups[0] = !vex ? X86_GRP_SSE2 :
				wide && (plan & X86_VEX_RECORD_AVX2) ? X86_GRP_AVX2 : X86_GRP_AVX;
			const bool no_vlx = (plan & X86_VEX_RECORD_NOVLX) != 0;
			if (no_vlx)
				detail->groups[1] = X86_GRP_NOVLX;
			detail->groups_count = 1 + no_vlx;
		}
	}

	char *out = insn->op_str;
	for (unsigned i = 0, recipe_cursor = recipe; i < count; ++i, recipe_cursor >>= 2) {
		if (i) {
			memcpy(out, ", ", 2);
			out += 2;
		}
		cs_x86_op *operand = x86 ? &x86->operands[i] : NULL;
		if (operand) {
			operand->size = wide ? 32 : 16;
			operand->access = permissions & (CS_AC_READ | CS_AC_WRITE);
			permissions >>= 2;
		}
		const unsigned source = recipe_cursor & 3;
		if (memory && source == 2) {
			if (disp || absolute)
				out = write_att32_displacement(out, disp, absolute);
			if (!absolute) {
				*out++ = '(';
				out = write_register(out, 16 + X86_ATT32_ADDRESS_BASE);
#if X86_ATT32_INDEXED
				if (index != 4) {
					memcpy(out, ", ", 2);
					out = write_register(out + 2, 16 + index);
					if (scale) {
						memcpy(out, ", ", 2);
						out[2] = '0' + (1u << scale);
						out += 3;
					}
				}
#endif
				*out++ = ')';
			}
			if (operand) {
				operand->type = X86_OP_MEM;
				operand->mem.base = absolute ? X86_REG_INVALID : att_registers[16 + X86_ATT32_ADDRESS_BASE].reg;
#if X86_ATT32_INDEXED
				operand->mem.index = index == 4 ? X86_REG_INVALID : att_registers[16 + index].reg;
				operand->mem.scale = 1u << scale;
				x86->sib = address;
				x86->sib_base = operand->mem.base;
				x86->sib_index = operand->mem.index;
				x86->sib_scale = operand->mem.scale;
#else
				operand->mem.scale = 1;
#endif
				operand->mem.disp = disp;
			}
		} else {
			const unsigned n = regs[source];
			out = write_register(out, n);
			if (operand) {
				operand->type = X86_OP_REG;
				operand->reg = att_registers[n].reg;
			}
		}
	}
	return true;

uncommon_form:
#ifdef __x86_64__
	if (handle->disasm == X86_getInstruction) {
		if (vex && pp == 1) {
			if (writeATT32VmovdOrCodec(handle, code, size, insn, length))
				return true;
		} else if ((first == 0x66 || (first == 0xf3 && opcode == 0x7e)) &&
		   !handle->imm_unsigned &&
			   (!insn->detail || (handle->detail_opt & CS_OPT_ON)) &&
			   X86_writeATT32Legacy(code, size, insn, length)) {
			return true;
		}
	}
#endif
fallback: {
#ifdef __x86_64__
	__attribute__((musttail)) return decodeATT32VzeroMiss(
		handle, code, size, insn, length, request);
#else
	__attribute__((musttail)) return cs_decode_full_insn(handle, code, size, insn, length, request);
#endif
}
}
#undef X86_ATT32_ADDRESS_BASE
#undef X86_ATT32_DISP_OFFSET
#undef X86_ATT32_HEADER_END
