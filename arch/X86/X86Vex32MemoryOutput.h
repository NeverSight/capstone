/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

/* The caller validated VEX2, consumed ModR/M and selected memory output. */
#ifdef X86_VEX32_INDEXED_OUTPUT
__attribute__((noinline, section(".cs_x86_intel32_vector_text")))
CAPSTONE_INTERNAL
#else
static
#endif
bool X86_VEX32_MEMORY_WRITE(const uint8_t *code, size_t size, cs_insn *insn,
				   uint16_t *insn_size)
{
	const unsigned flags = code[1], modrm = code[3];
	const unsigned mod = modrm >> 6, rm = modrm & 7;
#ifdef X86_VEX32_INDEXED_OUTPUT
	/* The short moves use the same header, with a scalar memory width. */
	const unsigned opcode = code[2];
	if ((opcode & 0xef) == 0x6e || opcode == 0xd6) {
		__attribute__((musttail)) return writeIntel32Vex2ShortMove(
			code, size, insn, insn_size);
	}
	const bool sib = rm == 4;
	const bool absolute = !mod && rm == 5;
	if ((!sib && !absolute) || (sib && size < 5))
		return false;
	const unsigned offset = 4 + sib;
	const unsigned address = sib ? code[4] : 0;
	const unsigned base_n = sib ? address & 7 : rm;
	const unsigned index_n = (address >> 3) & 7;
	const unsigned scale = address >> 6;
	/* The canonical printer still handles no-base SIB and exposed EIZ. */
	if (sib && ((!mod && base_n == 5) || (index_n == 4 && address != 0x24)))
		return false;
#else
	if (rm == 4 || (!mod && rm == 5)) {
#ifdef X86_MIXED_PUBLIC_ITER_ROUTE
		return X86_writeVex32IndexedMemory(code, size, insn, insn_size);
#else
		return false;
#endif
	}
#endif
	const unsigned plan = vex32_memory_plans[flags & 7][code[2]];
	if (!plan)
		return false;
	const struct Vex32MemoryRow *row = &vex32_memory_rows[plan];
	const unsigned src = (~flags >> 3) & 7;
	if (row->form && src)
		return false;
#ifdef X86_VEX32_INDEXED_OUTPUT
	const unsigned disp_size = mod == 2 || absolute ? 4 : mod;
	const unsigned length = offset + disp_size;
	if (size < length)
		return false;
	const int32_t disp = disp_size == 4 ? X86_readDisp32(code + offset) :
			     disp_size ? (int8_t)code[offset] : 0;
#else
	const unsigned disp_size = mod == 2 ? 4 : mod, length = 4 + disp_size;
	if (size < length)
		return false;
	const int32_t disp = mod == 2 ? X86_readDisp32(code + 4) :
			     mod      ? (int8_t)code[4] :
					0;
#endif
	const unsigned ll = (flags >> 2) & 1, number = (modrm >> 3) & 7;
	const bool store = row->form == 2;
	const unsigned memory = row->form == 0 ? 2 : !store;
#ifdef X86_VEX32_INDEXED_OUTPUT
	const struct X86SimpleRegister *base = &vex32_base_registers[base_n];
	const struct X86SimpleRegister *index = sib && index_n != 4 ?
		&vex32_base_registers[index_n] : NULL;
#else
	const struct X86SimpleRegister *base = &vex32_base_registers[rm];
#endif
	insn->id = row->id;
	*insn_size = insn->size = (uint16_t)length;
#ifdef X86_VEX32_INDEXED_OUTPUT
	memcpy(insn->bytes, code, 4);
	if (sib)
		insn->bytes[4] = (uint8_t)address;
	if (disp_size == 4)
		memcpy(insn->bytes + offset, &disp, 4);
	else if (disp_size)
		insn->bytes[offset] = (uint8_t)disp;
#else
	memcpy(insn->bytes, code, 4);
	if (disp_size == 4)
		memcpy(insn->bytes + 4, code + 4, 4);
	else if (disp_size)
		insn->bytes[4] = code[4];
#endif
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	memcpy(insn->mnemonic, row->mnemonic, sizeof(row->mnemonic));
	memset(insn->op_str, 0, sizeof(insn->op_str));
	char *out = insn->op_str;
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
#ifdef X86_VEX32_INDEXED_OUTPUT
	if (absolute) {
#ifdef X86_VEX32_ABSOLUTE
		out = X86_VEX32_ABSOLUTE(out, (uint32_t)disp);
#else
		out = writeUnsignedImmediate(out, (uint32_t)disp);
#endif
	} else {
#endif
		memcpy(out, base->name, sizeof(base->name));
		out += base->length;
#ifdef X86_VEX32_INDEXED_OUTPUT
		if (index)
			out = X86_writeScaledIndex(out, index, scale);
#endif
#ifdef X86_VEX32_DISPLACEMENT
		out = X86_VEX32_DISPLACEMENT(out, disp);
#else
		out = X86_writeDisplacement(out, disp);
#endif
#ifdef X86_VEX32_INDEXED_OUTPUT
	}
#endif
	*out++ = ']';
	if (store) {
		memcpy(out, ", ", 2);
		writeVectorRegister(out + 2, ll, number);
	}
	if (insn->detail) {
		cs_detail *d = insn->detail;
		memset(d, 0, offsetof(cs_detail, x86) + sizeof(cs_x86));
		memcpy(d->groups, row->groups, sizeof(row->groups));
		d->groups_count = row->group_count;
		cs_x86 *x = &d->x86;
		memcpy(x->opcode, code, 2);
		x->addr_size = 4;
		x->modrm = (uint8_t)modrm;
		x->encoding.modrm_offset = 3;
		x->disp = disp;
#ifdef X86_VEX32_INDEXED_OUTPUT
		if (sib) {
			x->sib = (uint8_t)address;
			x->sib_base = (x86_reg)base->reg;
			x->sib_index = index ? (x86_reg)index->reg : X86_REG_INVALID;
			x->sib_scale = (int8_t)(1u << scale);
		}
#endif
		if (disp_size) {
#ifdef X86_VEX32_INDEXED_OUTPUT
			x->encoding.disp_offset = (uint8_t)offset;
#else
			x->encoding.disp_offset = 4;
#endif
			x->encoding.disp_size = (uint8_t)disp_size;
		}
		x->op_count = (uint8_t)(2 + !row->form);
		for (unsigned i = 0; i < x->op_count; ++i) {
			cs_x86_op *op = &x->operands[i];
			op->size = (uint8_t)(16u << ll);
			op->access = (cs_ac_type)row->access[i];
			if (i == memory) {
				op->type = X86_OP_MEM;
#ifdef X86_VEX32_INDEXED_OUTPUT
				op->mem.base = absolute ? X86_REG_INVALID : (x86_reg)base->reg;
				op->mem.index = index ? (x86_reg)index->reg : X86_REG_INVALID;
				op->mem.scale = (int8_t)(1u << scale);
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
