/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#ifndef CS_X86_INTEL_PREFETCH_H
#define CS_X86_INTEL_PREFETCH_H

#ifndef X86_MEMORY32_OUTPUT
#define X86_WRITE_MEMORY_DISPLACEMENT X86_writeCommonDisplacement
#endif
#ifdef X86_MEMORY32_OUTPUT
#define X86_PREFETCH_MEMORY writePrefetchMemory
#else
#define X86_PREFETCH_MEMORY writeEscapedMemory
#endif
#include "X86MemoryOutputImpl.h"
#undef X86_PREFETCH_MEMORY
#ifndef X86_MEMORY32_OUTPUT
#undef X86_WRITE_MEMORY_DISPLACEMENT
#endif

#ifdef X86_MEMORY32_OUTPUT
#define X86_PREFETCH_ADDRESS_SIZE 4
#define X86_PREFETCH_ROWS prefetch32_rows
#define X86_PREFETCH_DATA ".cs_x86_i386_prefetch_rodata"
#else
#define X86_PREFETCH_ADDRESS_SIZE 8
#define X86_PREFETCH_ROWS prefetch64_rows
#define X86_PREFETCH_DATA ".cs_x86_amd64_scalar_rows"
#endif

#define X86_PREFETCH_ROW(instruction, name) { \
	.id = X86_INS_##instruction, .mnemonic = name, .groups = { X86_GRP_SSE1 }, \
	.group_count = 1, .operand_count = 1, \
	.address_size = X86_PREFETCH_ADDRESS_SIZE, .modrm_offset = 2, \
	.ops = { { 0, 1, CS_AC_READ } }, \
}
static const struct X86SimpleOutput X86_PREFETCH_ROWS[]
	__attribute__((section(X86_PREFETCH_DATA))) = {
	X86_PREFETCH_ROW(PREFETCHNTA, "prefetchnta"),
	X86_PREFETCH_ROW(PREFETCHT0, "prefetcht0"),
	X86_PREFETCH_ROW(PREFETCHT1, "prefetcht1"),
	X86_PREFETCH_ROW(PREFETCHT2, "prefetcht2"),
};
#undef X86_PREFETCH_ROW
#undef X86_PREFETCH_ADDRESS_SIZE
#undef X86_PREFETCH_DATA

#ifdef X86_MEMORY32_OUTPUT
/* The caller checked Intel output options, the 0F 18 escape and
 * the complete ModR/M byte. Leave all other group selectors alone. */
static inline bool
writeIntelPrefetch(const uint8_t *code, size_t size, cs_insn *insn,
		   uint16_t *length)
{
	const unsigned modrm = code[2];
	if (modrm >= 0xc0 || (modrm & 0x20))
		return false;
	return writePrefetchMemory(code, size, insn, length,
				   &X86_PREFETCH_ROWS[(modrm >> 3) & 3],
				   x86_simple_registers);
}
#endif
#undef X86_PREFETCH_ROWS

#endif
