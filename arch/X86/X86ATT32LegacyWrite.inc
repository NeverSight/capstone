/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef X86_ATT32_LEGACY_MEMORY
	if (!plan)
		return false;
#endif
	const unsigned modrm = code[header - 1];
	const unsigned mod = modrm >> 6, rm = modrm & 7;
#ifdef X86_ATT32_LEGACY_MEMORY
	const bool memory = X86_ATT32_LEGACY_MEMORY;
#else
	const bool memory = mod != 3;
#endif
	const bool sib = memory && rm == 4;
	const bool absolute = !mod && rm == 5;
	const struct X86ATT32LegacyRow *row = &X86_ATT32_RECORD_ROWS[plan][memory];
	const unsigned offset = header + sib;
	const unsigned disp_size = !memory ? 0 : mod == 2 || absolute ? 4 : mod;
	const unsigned imm_offset = offset + disp_size;
	const unsigned extent = imm_offset + row->immediate;
	if (size < extent)
		return false;
	const unsigned address = sib ? code[header] : 0;
	const unsigned base_n = sib ? address & 7 : rm;
	const unsigned index_n = (address >> 3) & 7;
	if (sib && ((!mod && base_n == 5) || (index_n == 4 && address != 0x24)))
		return false;
	const unsigned scale = address >> 6;
	const int32_t disp = disp_size == 4 ? X86_readDisp32(code + offset) :
			     disp_size == 1 ? (int8_t)code[offset] : 0;
	const uint8_t immediate = row->immediate ? code[imm_offset] : 0;
	const unsigned field = (modrm >> 3) & 7;
	const unsigned regs[] = { row->store ? field : rm, row->store ? rm : field };
	const struct X86SimpleRegister *base = &x86_simple_registers[2][base_n];
	const struct X86SimpleRegister *index =
		sib && index_n != 4 ? &x86_simple_registers[2][index_n] : NULL;

	insn->id = row->id;
	*length = insn->size = (uint16_t)extent;
#if defined(X86_ATT32_LEGACY_MEMORY) && !X86_ATT32_LEGACY_MEMORY
	memcpy(insn->bytes, code, header);
	if (row->immediate)
		insn->bytes[header] = immediate;
#else
	memcpy(insn->bytes, code, extent);
#endif
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	memcpy(insn->mnemonic, row->mnemonic, sizeof(row->mnemonic));
	memset(insn->op_str, 0, sizeof(insn->op_str));
	char *out = insn->op_str;
	if (row->immediate) {
		*out++ = '$';
#ifdef X86_ATT32_LEGACY_MEMORY
		out = writeVectorImmediateByte(out, immediate);
#else
		out = writeUnsignedImmediate(out, immediate);
#endif
		memcpy(out, ", ", 2);
		out += 2;
	}
#if defined(X86_ATT32_LEGACY_MEMORY) && X86_ATT32_LEGACY_MEMORY
	if (row->store) {
		*out++ = '%';
		out = writeVectorRegister(out, 0, field);
		memcpy(out, ", ", 2);
		out += 2;
	}
	out = absolute ? writeUnsignedImmediate(out, (uint32_t)disp) :
			 writeATTMemoryAddress(out, base, index, scale, false, disp);
	if (!row->store) {
		memcpy(out, ", ", 2);
		out[2] = '%';
		writeVectorRegister(out + 3, 0, field);
	}
#else
	for (unsigned i = 0; i < 2; ++i) {
		if (i) {
			memcpy(out, ", ", 2);
			out += 2;
		}
		if (memory && i == row->store) {
			out = absolute ? writeUnsignedImmediate(out, (uint32_t)disp) :
					 writeATTMemoryAddress(out, base, index, scale, false, disp);
		} else {
#ifdef X86_ATT32_INTEGER_DEST
			if (X86_ATT32_INTEGER_DEST) {
				out = writeATTRegister(out, &x86_simple_registers[2][regs[i]]);
				continue;
			}
#endif
#ifdef X86_ATT32_MMX
			const char name[] = { '%', 'm', 'm', (char)('0' + regs[i]) };
			memcpy(out, name, sizeof(name));
			out += sizeof(name);
#else
			*out++ = '%';
			out = writeVectorRegister(out, 0, regs[i]);
#endif
		}
	}
#endif
	if (insn->detail) {
		cs_detail *detail = insn->detail;
		memset(detail, 0, offsetof(cs_detail, x86) + sizeof(cs_x86));
		detail->groups_count = row->group_count;
		memcpy(detail->groups, row->groups, sizeof(row->groups));
		cs_x86 *x86 = &detail->x86;
		x86->prefix[2] = code[0] == 0x66 ? 0x66 : 0;
		x86->opcode[0] = 0x0f;
		x86->opcode[1] = (uint8_t)opcode;
		x86->addr_size = 4;
		x86->modrm = (uint8_t)modrm;
		x86->encoding.modrm_offset = (uint8_t)(header - 1);
		x86->op_count = 2 + row->immediate;
		if (disp_size) {
			x86->encoding.disp_offset = (uint8_t)offset;
			x86->encoding.disp_size = (uint8_t)disp_size;
		}
		if (row->immediate) {
			x86->encoding.imm_offset = (uint8_t)imm_offset;
			x86->encoding.imm_size = 1;
			cs_x86_op *imm = &x86->operands[0];
			imm->type = X86_OP_IMM;
			imm->imm = immediate;
			imm->size = row->sizes[0];
			imm->access = (cs_ac_type)row->access[0];
		}
#if defined(X86_ATT32_LEGACY_MEMORY) && X86_ATT32_LEGACY_MEMORY && \
	defined(__clang__)
		/* Both operand orders share the same memory detail construction. */
#pragma clang loop unroll(disable)
#endif
		for (unsigned i = 0; i < 2; ++i) {
			const unsigned pos = i + row->immediate;
			cs_x86_op *op = &x86->operands[pos];
			op->size = row->sizes[pos];
			op->access = (cs_ac_type)row->access[pos];
			if (memory && i == row->store) {
				op->type = X86_OP_MEM;
				op->mem.base = absolute ? X86_REG_INVALID : (x86_reg)base->reg;
				op->mem.index = index ? (x86_reg)index->reg : X86_REG_INVALID;
				op->mem.scale = 1u << scale;
				op->mem.disp = x86->disp = disp;
				if (sib) {
					x86->sib = (uint8_t)address;
					x86->sib_base = op->mem.base;
					x86->sib_index = op->mem.index;
					x86->sib_scale = (int8_t)op->mem.scale;
				}
			} else {
				op->type = X86_OP_REG;
#ifdef X86_ATT32_INTEGER_DEST
				if (X86_ATT32_INTEGER_DEST) {
					op->reg = (x86_reg)x86_simple_registers[2][regs[i]].reg;
					continue;
				}
#endif
#ifdef X86_ATT32_MMX
				op->reg = (x86_reg)(X86_REG_MM0 + regs[i]);
#else
				op->reg = (x86_reg)(X86_REG_XMM0 + regs[i]);
#endif
			}
		}
	}
	return true;
