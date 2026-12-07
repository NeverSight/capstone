/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#ifndef CS_X86_ESCAPED_GPR64_OUTPUT_H
#define CS_X86_ESCAPED_GPR64_OUTPUT_H

#if defined(__ELF__) && defined(__clang__)
#define X86_ESCAPED64_DATA __attribute__((section(".cs_x86_escaped_gpr64_rodata")))
#define X86_ESCAPED64_WRITER __attribute__((noinline, section(".cs_x86_escaped_gpr64_text")))
#else
#define X86_ESCAPED64_DATA
#define X86_ESCAPED64_WRITER
#endif

#ifdef X86_ESCAPED64_ATT
#include "X86GenATTEscapedGpr64Output.inc"
#else
#include "X86GenIntelEscapedGpr64Output.inc"
#endif
#undef X86_ESCAPED64_DATA

/* The caller checked the optional REX, 0F map and complete ModR/M. */
X86_ESCAPED64_WRITER
static bool writeEscapedGpr64(cs_struct *handle, const uint8_t *code,
			      cs_insn *insn, uint16_t *length, unsigned extent)
{
	const unsigned opcode = code[extent - 2], modrm = code[extent - 1];
	if (modrm < 0xc0 || ((opcode & 0xf0) != 0x40 && opcode != 0xa3))
		return false;
#ifdef X86_ESCAPED64_ATT
	if (X86_ATT64_UNSUPPORTED(handle, insn))
#else
	if (X86_OUTPUT_UNSUPPORTED(handle, false))
#endif
		return false;

	const unsigned rex = extent == 4 ? code[0] : 0;
	const unsigned wide = (rex >> 3) & 1;
	const unsigned rm = (modrm & 7) | ((rex & 1) << 3);
	const unsigned reg = ((modrm >> 3) & 7) | ((rex & 4) << 1);
	const bool bit_test = opcode == 0xa3;
	const struct X86SimpleOutput *row =
		&x86_escaped64_rows[wide][bit_test ? 16 : opcode & 15];
	const struct X86SimpleRegister *names = x86_simple_registers[2 + wide];
#ifdef X86_ESCAPED64_ATT
	const struct X86SimpleRegister *first = &names[bit_test ? reg : rm];
	const struct X86SimpleRegister *second = &names[bit_test ? rm : reg];
	*length = insn->size = (uint16_t)extent;
	insn->id = row->id;
	memcpy(insn->bytes, code, extent);
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	memcpy(insn->mnemonic, row->mnemonic, sizeof(row->mnemonic));
	memset(insn->op_str, 0, sizeof(insn->op_str));
	char *out = writeATTRegister(insn->op_str, first);
	memcpy(out, ", ", 2);
	writeATTRegister(out + 2, second);
	if (insn->detail) {
		X86_writeSimpleDetail(insn->detail, row, 0x0f, rex, modrm,
				      first->reg, second->reg);
		insn->detail->x86.opcode[1] = (uint8_t)opcode;
		insn->detail->x86.encoding.modrm_offset = (uint8_t)(extent - 1);
	}
#else
	writeExtendRegisters(code, extent, insn, length, row,
			     &names[bit_test ? rm : reg], &names[bit_test ? reg : rm],
			     (uint8_t)rex, (uint8_t)opcode, (uint8_t)modrm, true);
#endif
	return true;
}

static inline bool
writeEscapedGpr64Miss(cs_struct *handle, const uint8_t *code, size_t size,
		      cs_insn *insn, uint16_t *length)
{
	const unsigned escape = (code[0] & 0xf0) == 0x40;
	return size >= escape + 3 && code[escape] == 0x0f &&
	       writeEscapedGpr64(handle, code, insn, length, escape + 3);
}

#undef X86_ESCAPED64_WRITER
#endif
