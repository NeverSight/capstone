/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#ifndef CS_X86_ATT32_LEGACY_OUTPUT_H
#define CS_X86_ATT32_LEGACY_OUTPUT_H

#include "X86ATTMemoryOutput.h"
#include "X86VectorImmediate.h"

#include "X86ATT32LegacyWriterType.h"

#if defined(__ELF__) && defined(__clang__)
#define X86_ATT32_LEGACY_ROWS __attribute__((section(".cs_x86_att_legacy32_rodata")))
#else
#define X86_ATT32_LEGACY_ROWS
#endif
#include "X86GenATT32LegacyRows.inc"
#undef X86_ATT32_LEGACY_ROWS
#if defined(__ELF__) && defined(__clang__)
#define X86_SSE32_EXTRA_ROWS __attribute__((section(".cs_x86_att32_legacy_memory_rodata")))
#else
#define X86_SSE32_EXTRA_ROWS
#endif
#include "X86GenATT32LegacyMemoryRows.inc"
#undef X86_SSE32_EXTRA_ROWS

#include "X86I386MovdRegister.h"
static __attribute__((noinline, section(".cs_x86_i386_movd_text"))) bool
writeATT32MovdRegister(const uint8_t *code, cs_insn *insn, uint16_t *length)
{
	return writeI386MovdRegister(code, insn, length, true, code[0] == 0xc5);
}

/* Only ordinary base, indexed and absolute 32-bit addresses are admitted.
 * All validation finishes before either public record is touched. */
#if defined(__ELF__) && defined(__clang__)
__attribute__((noinline, section(".cs_x86_att_legacy32_text")))
#endif
static bool X86_writeATT32Legacy(const uint8_t *code, size_t size, cs_insn *insn,
				 uint16_t *length)
{
	/* The caller has already consumed a mandatory prefix, opcode and ModR/M. */
	const unsigned header = 4;
	const unsigned opcode = code[2];
	unsigned plan = code[0] == 0xf3 ? X86_ATT32_F3_MOVQ_PLAN : att32_legacy_plans[opcode];
	const struct X86ATT32LegacyRow (*rows)[2] = att32_legacy_rows;
	if (!plan)
		return false;
	if (plan & 0x80) {
		if (code[header - 1] >= 0xc0)
			return (opcode & 0xef) == 0x6e && writeATT32MovdRegister(code, insn, length);
		rows = att32_legacy_memory_rows;
		plan &= 0x7f;
	}
	/* Specialize the shared writer on ModR/M. Register pairs have no
	 * SIB or displacement, even when an immediate follows the header. */
#define X86_ATT32_RECORD_ROWS rows
	if (code[header - 1] < 0xc0) {
#define X86_ATT32_LEGACY_MEMORY 1
#include "X86ATT32LegacyWrite.inc"
#undef X86_ATT32_LEGACY_MEMORY
	}
#define X86_ATT32_LEGACY_MEMORY 0
#include "X86ATT32LegacyWrite.inc"
#undef X86_ATT32_LEGACY_MEMORY
#undef X86_ATT32_RECORD_ROWS
}

#endif
