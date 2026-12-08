/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#include "../../cs_priv.h"
#if defined(__ELF__) && defined(__clang__)
#pragma clang section text = ".cs_x86_vex3_memory_text" rodata = \
	".cs_x86_vex3_memory_rodata"
#endif
#ifdef X86_MIXED_SIB_TRANSFERS
/* Keep the compiled extents of the other architecture readers. */
__asm__(".pushsection .cs_x86_vex3_memory_text,\"ax\",@progbits\n"
        ".subsection 1\n"
        ".fill 80, 1, 0x90\n"
        ".popsection");
#endif
#define X86_VEX_HEX_BYTE_PAIRS
#ifdef X86_MIXED_SIB_TRANSFERS
#define X86_VEX_MEMORY_REGISTER_NAMES
#define X86_PLAIN_VEX_FLOAT_MEMORY
#endif
#include "X86OutputOptions.h"
#include "X86SimpleOutput.h"
#include "X86VexBaseMemory.h"
#ifdef X86_MIXED_SIB_TRANSFERS
#include "X86VexSibTransfer.h"
#endif
#ifndef CAPSTONE_SHARED_X86_READERS
#define X86_VEX3_ALIGNED_INDEXED_LOADS
#include "X86VexIndexedMemory.h"
#endif

/* The fixed AMD64 iterator has already declined this two-byte VEX prefix.
 * Reuse the generated arithmetic records and the same address reader as VEX3. */
static inline bool writeVex2MemoryMiss(cs_struct *handle, const uint8_t *code,
				       size_t size, cs_insn *insn,
				       uint16_t *insn_size,
				       const struct X86SimpleRegister *regs)
{
#ifdef X86_MIXED_SIB_TRANSFERS
	/* Both callers already checked a complete memory ModR/M. The base
	 * reader declines SIB addresses, so these records are disjoint. */
	if (X86_OUTPUT_UNSUPPORTED(handle, false))
		return false;
	if ((code[3] & 7) == 4)
		return size >= 5 && writeVexSibTransfer(code, size, 2, insn,
						       insn_size, regs);
	return writeVexBaseMemory(code, size, 2, insn, insn_size, regs);
#else
	return size >= 4 && code[3] < 0xc0 &&
	       (code[1] & 3) == 1 && !X86_OUTPUT_UNSUPPORTED(handle, false) &&
	       writeVexBaseMemory(code, size, 2, insn, insn_size, regs);
#endif
}

CAPSTONE_INTERNAL bool
X86_writeVexOutputMiss(cs_struct *handle, const uint8_t *code, size_t size,
		    cs_insn *insn, uint16_t *insn_size,
		    const struct X86SimpleRegister regs[4][16], bool wide)
{
	if (code[0] == 0xc5) {
		if (!wide || size < 4)
			return false;
		if (code[3] >= 0xc0)
			return X86_writeVexRegisterImmediate(handle, code, size,
						     insn, insn_size, regs, true);
		return writeVex2MemoryMiss(handle, code, size, insn,
					   insn_size, regs[3]);
	}
	if (wide && size >= 5 && code[4] < 0xc0) {
		if (X86_OUTPUT_UNSUPPORTED(handle, false))
			return false;
#ifdef X86_VEX3_ALIGNED_INDEXED_LOADS
		/* This two-operand opcode has no arithmetic base-memory plan. */
		if ((code[1] & 31) == 1 && code[3] == 0x28)
			return writeVexIndexedOutput(code, size, insn, insn_size,
						     regs[3]);
#endif
#ifdef X86_MIXED_SIB_TRANSFERS
		if ((code[4] & 7) == 4)
			return (code[1] & 31) == 1 && size >= 6 &&
			       writeVexSibTransfer(code, size, 3, insn,
						   insn_size, regs[3]);
#endif
		return writeVexBaseMemory(code, size, 3, insn, insn_size, regs[3]);
	}
	return X86_writeVexRegisterImmediate(handle, code, size, insn, insn_size,
					     regs, wide);
}
