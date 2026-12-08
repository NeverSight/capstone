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
#include <emmintrin.h>
#include "../../MathExtras.h"

/* Keep the ASCII conversion masks in the memory writer's reserved
 * tail. Four groups supply the byte mask and ASCII offsets. */
extern __attribute__((visibility("hidden"))) const __m128i x86_memory_hex_masks;
__asm__(".pushsection .text,\"ax\",@progbits\n"
	".subsection 1\n"
	".p2align 4\n"
	".local x86_memory_hex_masks\n"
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

static inline char *writeScalarMemoryDisplacement(char *out, int32_t disp)
{
	if (disp >= -128 && disp <= 127)
		return X86_writeDisp8(out, disp);

	memcpy(out, disp < 0 ? " - 0x" : " + 0x", 5);
	out += 5;
	const uint32_t magnitude = disp < 0 ? 0u - (uint32_t)disp :
						   (uint32_t)disp;
	const __m128i ordered = _mm_cvtsi32_si128((int)__builtin_bswap32(magnitude));
	const __m128i masks = x86_memory_hex_masks;
	const __m128i nibbles = _mm_and_si128(
		_mm_unpacklo_epi8(_mm_srli_epi16(ordered, 4), ordered),
		_mm_shuffle_epi32(masks, _MM_SHUFFLE(0, 0, 0, 0)));
	const __m128i letters = _mm_cmpgt_epi8(
		nibbles, _mm_shuffle_epi32(masks, _MM_SHUFFLE(1, 1, 1, 1)));
	const __m128i ascii = _mm_add_epi8(
		_mm_add_epi8(nibbles, _mm_shuffle_epi32(masks, _MM_SHUFFLE(2, 2, 2, 2))),
		_mm_and_si128(letters, _mm_shuffle_epi32(masks, _MM_SHUFFLE(3, 3, 3, 3))));
	const unsigned leading = CountLeadingZeros_32(magnitude) / 4;
	const uint64_t digits = (uint64_t)_mm_cvtsi128_si64(ascii) >> (leading * 8);
	/* The scalar memory writer cleared the operand buffer before appending.
	 * The bytes after the significant digits stay zero until the suffix. */
	memcpy(out, &digits, sizeof(digits));
	return out + 8 - leading;
}

#define X86_WRITE_MEMORY_DISPLACEMENT writeScalarMemoryDisplacement
#define X86_COPY_MEMORY_BYTES(out, code, length, offset, disp_size) \
	copyScalarMemoryBytes(out, code, length)
#endif
#include "X86MemoryOutputImpl.h"

#endif
#endif
