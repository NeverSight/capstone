/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#ifndef CS_X86_ATT32_LEGACY_OUTPUT_H
#define CS_X86_ATT32_LEGACY_OUTPUT_H

#include "X86ATTMemoryOutput.h"

#include "X86ATT32LegacyWriterType.h"

#if defined(__ELF__) && defined(__clang__)
#define X86_ATT32_LEGACY_ROWS __attribute__((section(".cs_x86_att_legacy32_rodata")))
#else
#define X86_ATT32_LEGACY_ROWS
#endif
#include "X86GenATT32LegacyRows.inc"
#undef X86_ATT32_LEGACY_ROWS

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
	const unsigned plan = att32_legacy_plans[code[0] == 0xf3][opcode];
#define X86_ATT32_RECORD_ROWS att32_legacy_rows
#include "X86ATT32LegacyWrite.inc"
#undef X86_ATT32_RECORD_ROWS
}

#endif
