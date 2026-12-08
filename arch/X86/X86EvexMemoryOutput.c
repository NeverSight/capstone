/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#ifdef CAPSTONE_HAS_X86
#include "../../cs_priv.h"
#if !defined(CAPSTONE_DIET) && !defined(CAPSTONE_X86_REDUCE) && \
	defined(CAPSTONE_USE_SYS_DYN_MEM) && \
	!defined(CAPSTONE_HAS_OSXKERNEL) && !defined(_KERNEL_MODE) && \
	!defined(_WIN32_WCE)
/* Keep the optional output writer and its records together without adding
 * them to the existing ELF decoder code and constant sections. */
#if defined(__ELF__) && defined(__GNUC__)
#define X86_EVEX_MEMORY_CODE __attribute__((section(".cs_x86_evex_output")))
#define X86_EVEX_MEMORY_DATA \
	__attribute__((section(".cs_x86_evex_output_rodata")))
#else
#define X86_EVEX_MEMORY_CODE
#define X86_EVEX_MEMORY_DATA
#endif
/* Clang may outline the shared inline formatter. Give that same helper
 * the writer's section before including its canonical definition. */
#ifndef X86_AMD64_PACKED_HEX
static inline char *
X86_writeDisplacement(char *out, int32_t displacement) X86_EVEX_MEMORY_CODE;
#endif
#ifdef X86_AMD64_PACKED_HEX
/* Keep the next reader at its released address. */
__asm__(".pushsection .cs_x86_evex_output,\"ax\",@progbits\n"
	".subsection 1\n"
	".fill 265, 1, 0x90\n"
	".popsection");
#endif
#ifdef X86_AMD64_PACKED_HEX
CAPSTONE_INTERNAL const char x86_vector_register_digits[64]
	__attribute__((section(".cs_x86_amd64_names_late"))) =
	"0\0" "1\0" "2\0" "3\0" "4\0" "5\0" "6\0" "7\0" "8\0" "9\0"
	"10111213141516171819202122232425262728293031";
#endif
#define X86_AMD64_PACKED_VECTOR_REGISTER_NAME
#include "X86SimpleOutput.h"
#ifdef CAPSTONE_X86_EVEX_MEMORY_OUTPUT
#include "X86EvexMemoryTables.h"
#define X86_EVEX_MEMORY_LINKAGE
#include "X86GenEvexMemoryOutput.inc"
#undef X86_EVEX_MEMORY_LINKAGE
#ifdef X86_AMD64_EVEX_FMA_MEMORY
CAPSTONE_INTERNAL bool
X86_writePackedFpMemory64(const uint8_t *code, size_t size, cs_insn *insn,
			    uint16_t *length, const struct X86SimpleRegister *regs);

CAPSTONE_INTERNAL bool
X86_writeEvexIfmaMemory64(const uint8_t *code, size_t size, cs_insn *insn,
			     uint16_t *length, const struct X86SimpleRegister *regs);

__attribute__((noinline))
bool X86_writeEvexMemoryOutput(const uint8_t *code, size_t size, cs_insn *insn,
			       uint16_t *insn_size,
			       const struct X86SimpleRegister *regs);
#endif
#include "X86EvexMemoryRecord.h"

/* Keep the established memory-only entry in the vector reader small. Both
 * writers retain their encoding checks. The six-byte extent was validated
 * by writeEvexOutput before entering this private memory dispatch. */
X86_EVEX_MEMORY_CODE
bool X86_writeEvexMemoryDispatch(const uint8_t *code, size_t size,
				 cs_insn *insn, uint16_t *insn_size,
				 const struct X86SimpleRegister *regs)
{
#ifdef X86_AMD64_EVEX_FMA_MEMORY
	/* Packed moves use map 1. Broadcast and FMA are disjoint within map 2. */
	if ((code[1] & 15) == 2) {
		if ((code[4] & 0x88) == 0x88)
			__attribute__((musttail)) return X86_writeEvexFmaMemory64(
				code, size, insn, insn_size, regs);
		if ((code[4] & 0xfe) == 0xb4)
			__attribute__((musttail)) return X86_writeEvexIfmaMemory64(
				code, size, insn, insn_size, regs);
		__attribute__((musttail)) return X86_writeEvexBroadcastPrechecked(
			code, size, insn, insn_size, regs);
	}
	if ((code[1] & 15) == 1 &&
	    ((code[4] & 0xfe) == 0x58 || code[4] == 0x5c))
		__attribute__((musttail)) return X86_writePackedFpMemory64(
			code, size, insn, insn_size, regs);
	__attribute__((musttail)) return X86_writeEvexMemoryOutput(
		code, size, insn, insn_size, regs);
#else
	if (X86_writeEvexBroadcastPrechecked(code, size, insn, insn_size, regs))
		return true;
	return X86_writeEvexMemoryOutput(code, size, insn, insn_size, regs);
#endif
}

#endif
#endif
#endif
