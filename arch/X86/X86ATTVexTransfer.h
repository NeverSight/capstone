/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#ifndef CS_X86_ATT_VEX_TRANSFER_H
#define CS_X86_ATT_VEX_TRANSFER_H

#include "X86ATTMemoryOutput.h"
/* Keep the VEX memory-only records with the other AT&T lookup tables,
 * separate from the EVEX register writer shared by both syntaxes. */
#if defined(__ELF__) && defined(__clang__) && defined(__x86_64__)
#define X86_ATT_BROADCAST_DATA \
	__attribute__((section(".cs_x86_att_vex_memory_rows")))
#else
#define X86_ATT_BROADCAST_DATA
#endif
#include "X86GenATTVexTransfers.inc"
#undef X86_ATT_BROADCAST_DATA
#define X86_VEX_REGISTER_ROWS_ONLY
#include "X86GenVectorOutput.inc"
#undef X86_VEX_REGISTER_ROWS_ONLY


static bool writeATTVexMemory(const uint8_t *code, size_t size, cs_insn *insn,
			      uint16_t *length, unsigned prefix, unsigned flags,
			      unsigned modrm, unsigned rxb,
			      const struct VectorOutputRow *row, bool store,
			      bool three_operands, uint8_t memory_size)
{
	const unsigned mod = modrm >> 6, rm = modrm & 7;
	const unsigned number = ((modrm >> 3) & 7) | ((rxb & 4) << 1);
	const bool rip = !mod && rm == 5, sib = rm == 4;
	const unsigned offset = prefix + 2 + sib;
	const unsigned disp_size = mod == 2 || rip ? 4 : mod;
	const unsigned extent = offset + disp_size;
	if (size < extent)
		return false;
	const unsigned address = sib ? code[offset - 1] : 0;
	const unsigned base_reg = sib ? address & 7 : rm;
	const unsigned index_reg = ((address >> 3) & 7) | ((rxb & 2) << 2);
	if (sib &&
	    ((!mod && base_reg == 5) || (index_reg == 4 && address != 0x24)))
		return false;
	const struct X86SimpleRegister *regs = x86_simple_registers[3];
	const struct X86SimpleRegister *base =
		&regs[base_reg | ((rxb & 1) << 3)];
	const struct X86SimpleRegister *index =
		sib && index_reg != 4 ? &regs[index_reg] : NULL;
	const unsigned scale_bits = address >> 6;
	const int32_t disp = disp_size == 4 ? X86_readDisp32(code + offset) :
			     disp_size == 1 ? (int8_t)code[offset] :
					      0;
	const unsigned ll = (flags >> 2) & 1;
	const unsigned vvvv = (~flags >> 3) & 15;

	insn->id = row->id;
	*length = insn->size = (uint16_t)extent;
	memcpy(insn->bytes, code, extent);
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	memcpy(insn->mnemonic, row->mnemonic, sizeof(row->mnemonic));
	memset(insn->op_str, 0, sizeof(insn->op_str));
	char *out = insn->op_str;
	if (store) {
		*out++ = '%';
		out = writeVectorRegister(out, ll, number);
		memcpy(out, ", ", 2);
		out += 2;
	}
	out = writeATTMemoryAddress(out, base, index, scale_bits, rip, disp);
	if (!store) {
		memcpy(out, ", ", 2);
		out[2] = '%';
		out += 3;
		if (three_operands) {
			out = writeVectorRegister(out, ll, vvvv);
			memcpy(out, ", ", 2);
			out[2] = '%';
			out += 3;
		}
		writeVectorRegister(out, ll, number);
	}
	if (insn->detail) {
		cs_detail *d = insn->detail;
		memset(d, 0, offsetof(cs_detail, x86) + sizeof(cs_x86));
		d->groups_count = row->group_count;
		memcpy(d->groups, row->groups, sizeof(row->groups));
		cs_x86 *x86 = &d->x86;
		memcpy(x86->opcode, code, prefix);
		x86->addr_size = 8;
		x86->rex = (uint8_t)(0x40 | (prefix == 3 ? (flags >> 4) & 8 : 0) | rxb);
		x86->modrm = modrm;
		x86->encoding.modrm_offset = (uint8_t)(prefix + 1);
		if (disp_size) {
			x86->encoding.disp_offset = (uint8_t)offset;
			x86->encoding.disp_size = (uint8_t)disp_size;
		}
		x86->op_count = (uint8_t)(2 + three_operands);
		const uint8_t width = (uint8_t)(16u << ll);
		const x86_reg vector_base = ll ? X86_REG_YMM0 : X86_REG_XMM0;
		if (three_operands) {
			cs_x86_op *src = &x86->operands[1];
			src->type = X86_OP_REG;
			src->reg = (x86_reg)(vector_base + vvvv);
			src->size = width;
			src->access = (cs_ac_type)row->access[1];
		}
		cs_x86_op *reg = &x86->operands[!store + three_operands];
		reg->type = X86_OP_REG;
		reg->reg = (x86_reg)(vector_base + number);
		reg->size = width;
		reg->access = (cs_ac_type)row->access[three_operands ? 0 : !store];
		cs_x86_op *memory = &x86->operands[store];
		memory->type = X86_OP_MEM;
		memory->size = memory_size;
		memory->access = (cs_ac_type)row->access[three_operands ? 2 : store];
		memory->mem.base = rip ? X86_REG_RIP : (x86_reg)base->reg;
		memory->mem.index = index ? (x86_reg)index->reg :
					    X86_REG_INVALID;
		memory->mem.scale = (int)(1u << scale_bits);
		memory->mem.disp = x86->disp = disp;
		if (sib) {
			x86->sib = (uint8_t)address;
			x86->sib_index = memory->mem.index;
			x86->sib_base = memory->mem.base;
			x86->sib_scale = (int8_t)memory->mem.scale;
		}
	}
	return true;
}

/* These 0F operations use a full-width memory source. Conversions and
 * other forms whose memory width differs from the vector remain generic. */
static inline bool X86_isPackedVexMemoryOpcode(unsigned opcode)
{
	return (opcode >= 0x54 && opcode <= 0x59) ||
	       (opcode >= 0x5c && opcode <= 0x5f) ||
	       opcode == 0xd4 || opcode == 0xdb || opcode == 0xdf ||
	       opcode == 0xeb || opcode == 0xef ||
	       (opcode >= 0xf8 && opcode <= 0xfe);
}

/* The prefix, register-vs-memory choice and instruction extent are checked
 * before a record reads its operands or writes any caller storage. */
X86_ATT_SIMD_MEMORY
static bool writeATTVexOutput(const uint8_t *code, size_t size, cs_insn *insn,
			      uint16_t *length)
{
	const bool short_prefix = code[0] == 0xc5;
	const unsigned prefix = short_prefix ? 2 : 3;
	if (size < prefix + 2)
		return false;
	const unsigned map = short_prefix ? 1 : code[1] & 31;
	const unsigned flags = code[prefix - 1], modrm = code[prefix + 1];
	const unsigned rxb = (~(unsigned)code[1] >> 5) & (short_prefix ? 4 : 7);
	const unsigned width = (flags >> 2) & 1;
	const unsigned w = !short_prefix && (flags & 0x80);
	const unsigned opcode = code[prefix];
	const bool memory = modrm < 0xc0;
	if (memory && map == 1) {
		const unsigned transfer = att_vex_transfer_plans[opcode][flags & 3];
		if (transfer) {
			const unsigned scalar_bytes = (transfer >> 5) * 4;
			if ((flags & 0x78) != 0x78 || w || (scalar_bytes && width))
				return false;
			const bool store = transfer & 1;
			const unsigned form = (transfer >> 1) & 15;
			return writeATTVexMemory(code, size, insn, length, prefix, flags,
						 modrm, rxb, &att_vex_transfer_rows[form][store][width],
						 store, false, (uint8_t)(scalar_bytes ? scalar_bytes : 16u << width));
		}
	}
	/* These transfers have only a destination and a memory source. */
	const unsigned pp = flags & 3;
	if (memory && ((map == 2 && pp == 1 && (opcode & 0xfe) == 0x18) ||
		      (map == 1 && pp == 3 && opcode == 0x12))) {
		const unsigned kind = map == 1 ? 2 : opcode & 1;
		const struct VectorOutputRow *row = &att_vex_broadcast_memory[kind][width];
		if (w || (flags & 0x78) != 0x78 || !row->id)
			return false;
		const uint8_t memory_size = kind == 0 ? 4 : kind == 2 && width ? 32 : 8;
		return writeATTVexMemory(code, size, insn, length, prefix, flags,
					 modrm, rxb, row, false, false, memory_size);
	}
	if (map < 1 || map > 3 || pp != 1)
		return false;
	if (memory) {
		const bool fused = map == 2 &&
				   (opcode == 0x98 || opcode == 0xa8 || opcode == 0xb8);
		if (!fused && !(map == 1 && X86_isPackedVexMemoryOpcode(opcode)))
			return false;
	}
	const unsigned plan = vex_register_plans[map - 1][code[prefix]];
	const unsigned index = vex_register_widths[plan][2 * w + width];
	const struct VectorOutputRow *row = &vex_register_rows[index];
	if (!index || size < prefix + 2 + row->immediate)
		return false;
	if (memory)
		return writeATTVexMemory(code, size, insn, length, prefix, flags,
					modrm, rxb, row, false, true, (uint8_t)(16u << width));
	const unsigned regs[] = { ((modrm >> 3) & 7) | ((rxb & 4) << 1),
				  (~flags >> 3) & 15,
				  (modrm & 7) | ((rxb & 1) << 3) };
	return writeATTVectorRegisters(code, insn, length, row, prefix, width,
				       0x40 | (w << 3) | rxb, regs, 3, 4);
}

#endif
