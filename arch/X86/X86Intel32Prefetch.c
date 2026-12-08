/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#pragma clang section text = ".cs_x86_i386_prefetch_text" rodata = ".cs_x86_i386_prefetch_rodata"
#include "../../cs_priv.h"
#include "X86SimpleOutput.h"
#include "X86UnsignedImmediate.h"

#pragma clang section rodata = ".cs_x86_i386_prefetch_rodata"
#include "X86GenSimpleOutput.inc"

#define X86_MEMORY32_OUTPUT
#define X86_PREFETCH32 writePrefetchMemory32
#include "X86MemoryOutputImpl.h"
#undef X86_PREFETCH32
#undef X86_MEMORY32_OUTPUT

#define X86_PREFETCH_ROW(instruction, name) { \
	.id = X86_INS_##instruction, .mnemonic = name, .groups = { X86_GRP_SSE1 }, \
	.group_count = 1, .operand_count = 1, .address_size = 4, .modrm_offset = 2, \
	.ops = { { 0, 1, CS_AC_READ } }, \
}
static const struct X86SimpleOutput prefetch32_rows[]
	__attribute__((section(".cs_x86_i386_prefetch_rodata"))) = {
	X86_PREFETCH_ROW(PREFETCHNTA, "prefetchnta"),
	X86_PREFETCH_ROW(PREFETCHT0, "prefetcht0"),
	X86_PREFETCH_ROW(PREFETCHT1, "prefetcht1"),
	X86_PREFETCH_ROW(PREFETCHT2, "prefetcht2"),
};
#undef X86_PREFETCH_ROW

/* The vector fallback checked its Intel options and complete ModR/M. */
static inline bool
writeIntel32Prefetch(const uint8_t *code, size_t size, cs_insn *insn,
		    uint16_t *length)
{
	const unsigned modrm = code[2];
	if (modrm >= 0xc0 || (modrm & 0x20))
		return false;
	return writePrefetchMemory32(code, size, insn, length,
				     &prefetch32_rows[(modrm >> 3) & 3], x86_simple_registers);
}

CAPSTONE_INTERNAL bool X86_writeIntel32LegacyMissBase(
	const uint8_t *code, size_t size, cs_insn *insn, uint16_t *length,
	unsigned lead);

/* The calling reader has checked the Intel options and ModR/M extent. */
CAPSTONE_INTERNAL __attribute__((minsize)) bool X86_writeIntel32LegacyMiss(
	const uint8_t *code, size_t size, cs_insn *insn, uint16_t *length,
	unsigned lead)
{
	if (lead == 0x0f && code[1] == 0x18)
		return writeIntel32Prefetch(code, size, insn, length);
	__attribute__((musttail)) return X86_writeIntel32LegacyMissBase(
		code, size, insn, length, lead);
}
