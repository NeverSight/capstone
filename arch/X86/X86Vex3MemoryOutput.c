/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#include "../../cs_priv.h"
#if defined(__ELF__) && defined(__clang__)
#pragma clang section text = ".cs_x86_vex3_memory_text" rodata = \
	".cs_x86_vex3_memory_rodata"
#endif
#define X86_VEX_HEX_BYTE_PAIRS
#include "X86OutputOptions.h"
#include "X86SimpleOutput.h"
#include "X86VexBaseMemory.h"

/* The fixed AMD64 iterator has already declined this two-byte VEX prefix.
 * Reuse the generated arithmetic records and the same address reader as VEX3. */
static inline bool writeVex2MemoryMiss(cs_struct *handle, const uint8_t *code,
				       size_t size, cs_insn *insn,
				       uint16_t *insn_size,
				       const struct X86SimpleRegister *regs)
{
	return size >= 4 && code[3] < 0xc0 &&
	       (code[1] & 3) == 1 && !X86_OUTPUT_UNSUPPORTED(handle, false) &&
	       writeVexBaseMemory(code, size, 2, insn, insn_size, regs);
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
		return !X86_OUTPUT_UNSUPPORTED(handle, false) &&
		       writeVexBaseMemory(code, size, 3, insn, insn_size, regs[3]);
	}
	return X86_writeVexRegisterImmediate(handle, code, size, insn, insn_size,
					     regs, wide);
}
