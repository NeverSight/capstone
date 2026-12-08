/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#ifdef CAPSTONE_HAS_X86
#include "../../cs_priv.h"
#if !defined(CAPSTONE_DIET) && !defined(CAPSTONE_X86_REDUCE) && \
	defined(CAPSTONE_USE_SYS_DYN_MEM) && \
	!defined(CAPSTONE_HAS_OSXKERNEL) && !defined(_KERNEL_MODE) && \
	!defined(_WIN32_WCE)
#include "X86SimpleOutput.h"

#ifdef X86_SHORT_MEMORY_ENCODING_COPY
/* Keep the ASCII conversion masks in the memory writer's reserved
 * tail. Four groups supply the byte mask and ASCII offsets. */
__asm__(".pushsection .text,\"ax\",@progbits\n"
	".subsection 1\n"
	".p2align 4\n"
	".globl x86_memory_hex_masks\n"
	".hidden x86_memory_hex_masks\n"
	".type x86_memory_hex_masks, @object\n"
	"x86_memory_hex_masks:\n"
	".fill 4, 1, 15\n"
	".fill 4, 1, 9\n"
	".fill 4, 1, 48\n"
	".fill 4, 1, 39\n"
	".size x86_memory_hex_masks, 16\n"
	".popsection");
/* The admitted scalar record has two header bytes, up to one REX and
 * one SIB byte, and at most four displacement bytes. Both copy ranges
 * stay inside the checked instruction, including at a page boundary. */
static inline void copyScalarMemoryBytes(uint8_t *out, const uint8_t *code,
					unsigned length)
{
	if (length >= 4) {
		uint32_t first, last;
		const unsigned offset = length - 4;
		memcpy(&first, code, sizeof(first));
		memcpy(&last, code + offset, sizeof(last));
		memcpy(out, &first, sizeof(first));
		memcpy(out + offset, &last, sizeof(last));
	} else {
		uint16_t first, last;
		const unsigned offset = length - 2;
		memcpy(&first, code, sizeof(first));
		memcpy(&last, code + offset, sizeof(last));
		memcpy(out, &first, sizeof(first));
		memcpy(out + offset, &last, sizeof(last));
	}
}

/* Static clients can link the core object library directly. */
CAPSTONE_INTERNAL __attribute__((section(".cs_x86_common_displacement_text"))) char *
X86_writeCommonDisplacement(char *out, int32_t disp)
{
	return X86_writePaddedDisplacement(out, disp);
}

#define X86_WRITE_MEMORY_DISPLACEMENT X86_writePaddedDisplacement
#define X86_COPY_MEMORY_BYTES(out, code, length, offset, disp_size) \
	copyScalarMemoryBytes(out, code, length)
#endif
#include "X86MemoryOutputImpl.h"

#endif
#endif
