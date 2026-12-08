/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#pragma clang section text = ".cs_x86_i386_vex_abs_text"
#define X86_SSE32_PADDED_HEX
#include "X86SimpleOutput.h"

CAPSTONE_INTERNAL char *
X86_writeVex32Absolute(char *out, uint32_t value)
{
	if (value <= HEX_THRESHOLD) {
		*out = (char)('0' + value);
		return out + 1;
	}
	const __m128i bytes = _mm_cvtsi32_si128((int)__builtin_bswap32(value));
	const __m128i masks = x86_memory_hex_masks;
	const __m128i nibbles = _mm_and_si128(
		_mm_unpacklo_epi8(_mm_srli_epi16(bytes, 4), bytes),
		_mm_shuffle_epi32(masks, _MM_SHUFFLE(0, 0, 0, 0)));
	const __m128i letters = _mm_cmpgt_epi8(
		nibbles, _mm_shuffle_epi32(masks, _MM_SHUFFLE(1, 1, 1, 1)));
	const __m128i ascii = _mm_add_epi8(
		_mm_add_epi8(nibbles, _mm_shuffle_epi32(masks, _MM_SHUFFLE(2, 2, 2, 2))),
		_mm_and_si128(letters, _mm_shuffle_epi32(masks, _MM_SHUFFLE(3, 3, 3, 3))));
	const unsigned leading = CountLeadingZeros_32(value) / 4;
	const uint64_t digits = (uint64_t)_mm_cvtsi128_si64(ascii) >> (leading * 8);
	memcpy(out, "0x", 2);
	memcpy(out + 2, &digits, sizeof(digits));
	return out + 10 - leading;
}
