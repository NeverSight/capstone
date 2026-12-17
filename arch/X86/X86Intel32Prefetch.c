/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#pragma clang section text = ".cs_x86_i386_prefetch_text" rodata = ".cs_x86_i386_prefetch_rodata"
#include "../../cs_priv.h"
#include "X86SimpleOutput.h"
#include "X86UnsignedImmediate.h"

#pragma clang section rodata = ".cs_x86_i386_prefetch_rodata"
#include "X86GenSimpleOutput.inc"

#define X86_MEMORY32_OUTPUT
#include "X86IntelPrefetch.h"
#undef X86_MEMORY32_OUTPUT

CAPSTONE_INTERNAL bool X86_writeIntel32LegacyMissBase(
	const uint8_t *code, size_t size, cs_insn *insn, uint16_t *length,
	unsigned lead);

/* The calling reader has checked the Intel options and ModR/M extent. */
CAPSTONE_INTERNAL __attribute__((minsize)) bool X86_writeIntel32LegacyMiss(
	const uint8_t *code, size_t size, cs_insn *insn, uint16_t *length,
	unsigned lead)
{
	if (lead == 0x0f && code[1] == 0x18)
		return writeIntelPrefetch(code, size, insn, length);
	__attribute__((musttail)) return X86_writeIntel32LegacyMissBase(
		code, size, insn, length, lead);
}
