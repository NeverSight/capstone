/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#ifndef CS_X86_ATT_LEGACY_VECTOR_H
#define CS_X86_ATT_LEGACY_VECTOR_H

#define X86_PACKED_MEMORY_TYPE_ONLY
#include "X86PackedMemoryOutput.h"
#undef X86_PACKED_MEMORY_TYPE_ONLY
#include "X86GenSse64RegisterOutput.inc"
#include "X86GenLegacyPackedMemory.inc"

#if defined(__ELF__) && defined(__clang__)
__attribute__((noinline, section(".cs_x86_att_legacy_vector_text")))
#endif
static bool writeATTLegacyVector64(cs_struct *handle, const uint8_t *code, size_t size,
				   cs_insn *insn, uint16_t *length,
				   unsigned escape, bool mandatory)
{
	const unsigned prefix = code[0];
	const unsigned header = escape + 3;

	const unsigned opcode = code[header - 2], modrm = code[header - 1];
	const bool memory = modrm < 0xc0;
	const struct X86SseRegisterOutput *entry;
	if (mandatory) {
		const unsigned plan = legacy_packed_plans[prefix == 0x66 ? 0 : prefix - 0xf1][opcode];
		if (!plan || plan >= X86_LEGACY_TRANSFER_FIRST)
			return false;
		/* Only admit register forms whose canonical SSE2 records have
		 * the same effects as the corresponding memory form. */
		if (!memory &&
		    (prefix != 0x66 ||
		     !(opcode == 0x10 || opcode == 0x11 || opcode == 0x28 ||
		       opcode == 0x29 || (opcode >= 0x54 && opcode <= 0x59) ||
		       (opcode >= 0x5c && opcode <= 0x5f) || opcode == 0x6f ||
		       opcode == 0x7f || opcode == 0xdb || opcode == 0xeb ||
		       opcode == 0xef || opcode == 0xfd || opcode == 0xfe)))
			return false;
		entry = &legacy_packed_rows[plan];
	} else {
		const unsigned index = opcode - X86_SSE_REGISTER_FIRST;
		if (index >= ARR_SIZE(x86_sse_register_outputs))
			return false;
		entry = &x86_sse_register_outputs[index];
		if (!entry->output.id || (memory && !entry->base_memory))
			return false;
	}
	if (X86_ATT64_UNSUPPORTED(handle, insn))
		return false;

	const unsigned rex = escape > (unsigned)mandatory ? code[mandatory] : 0;
	const unsigned reg = ((modrm >> 3) & 7) | ((rex & 4) << 1);
	const unsigned rm = (modrm & 7) | ((rex & 1) << 3);
	const unsigned mod = modrm >> 6;
	const bool rip = memory && mod == 0 && (modrm & 7) == 5;
	const bool sib = memory && (modrm & 7) == 4;
	const unsigned offset = header + sib;
	const unsigned disp_size = !memory ? 0 : mod == 2 || rip ? 4 : mod;
	const unsigned extent = offset + disp_size;
	if (size < extent || (sib && ((rex & 2) || code[header] != 0x24)))
		return false;
	const int32_t disp = disp_size == 4 ? X86_readDisp32(code + offset) :
			     disp_size == 1 ? (int8_t)code[offset] : 0;
	const struct X86SimpleRegister *base = &x86_simple_registers[3][rm];
	const struct X86SimpleOutput *row = &entry->output;
	const unsigned first = entry->reverse ? reg : rm;
	const unsigned second = entry->reverse ? rm : reg;
	const unsigned mem = entry->reverse;

	insn->id = row->id;
	*length = insn->size = (uint16_t)extent;
	memcpy(insn->bytes, code, extent);
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	memcpy(insn->mnemonic, row->mnemonic, sizeof(row->mnemonic));
	memset(insn->op_str, 0, sizeof(insn->op_str));
	char *out = insn->op_str;
	if (memory && !mem)
		out = writeATTMemoryAddress(out, base, NULL, 0, rip, disp);
	else {
		*out++ = '%';
		out = writeVectorRegister(out, 0, first);
	}
	memcpy(out, ", ", 2);
	out += 2;
	if (memory && mem)
		writeATTMemoryAddress(out, base, NULL, 0, rip, disp);
	else {
		*out++ = '%';
		writeVectorRegister(out, 0, second);
	}

	if (insn->detail) {
		X86_writeSimpleDetail(insn->detail, row, 0x0f, (uint8_t)rex,
				      (uint8_t)modrm,
				      memory && !mem ? 0 : X86_REG_XMM0 + first,
				      memory && mem ? 0 : X86_REG_XMM0 + second);
		cs_x86 *x86 = &insn->detail->x86;
		x86->opcode[1] = (uint8_t)opcode;
		x86->encoding.modrm_offset = (uint8_t)(header - 1);
		if (prefix == 0x66)
			x86->prefix[2] = (uint8_t)prefix;
		x86->operands[0].size = row->ops[1].size;
		x86->operands[1].size = row->ops[0].size;
		x86->operands[0].access = (cs_ac_type)row->ops[1].access;
		x86->operands[1].access = (cs_ac_type)row->ops[0].access;
		if (memory) {
			cs_x86_op *op = &x86->operands[mem];
			op->type = X86_OP_MEM;
			op->mem.base = rip ? X86_REG_RIP : (x86_reg)base->reg;
			op->mem.scale = 1;
			op->mem.disp = x86->disp = disp;
			if (disp_size) {
				x86->encoding.disp_offset = (uint8_t)offset;
				x86->encoding.disp_size = (uint8_t)disp_size;
			}
			if (sib) {
				x86->sib = 0x24;
				x86->sib_base = op->mem.base;
				x86->sib_scale = 1;
			}
		}
	}
	return true;
}

#endif
