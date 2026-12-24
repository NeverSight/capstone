/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

/* Fixed-size text and detail stores for the x86 word decoder. */

#ifndef CS_WORD_TEMPLATE_OUTPUT_H
#define CS_WORD_TEMPLATE_OUTPUT_H

#include <stddef.h>
#include <string.h>
#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
#include <stdlib.h>
#endif

#include "WordTemplate.h"
#include "cs_priv.h"

/* A kernel may not use the vector registers here. */
#if !defined(CAPSTONE_HAS_OSXKERNEL) && !defined(_KERNEL_MODE)
#if defined(__aarch64__) || defined(_M_ARM64)
#include <arm_neon.h>
#define WORD_NEON
#elif defined(__SSE2__) || defined(_M_X64)
#include <emmintrin.h>
#define WORD_SSE2
#endif
#endif

#if defined(__GNUC__)
#define WORD_INLINE static inline __attribute__((always_inline))
#define WORD_OUTLINE static __attribute__((noinline))
#define WORD_LIKELY(x) __builtin_expect(!!(x), 1)
#define WORD_UNLIKELY(x) __builtin_expect(!!(x), 0)
#if defined(__clang__)
/* A choice that depends on the program being decoded: never branch. */
#define WORD_CHOICE(x) __builtin_unpredictable(!!(x))
#else
#define WORD_CHOICE(x) (x)
#endif
#elif defined(_MSC_VER)
#define WORD_INLINE static __forceinline
#define WORD_OUTLINE static __declspec(noinline)
#define WORD_LIKELY(x) (x)
#define WORD_UNLIKELY(x) (x)
#define WORD_CHOICE(x) (x)
#else
#define WORD_INLINE static inline
#define WORD_OUTLINE static
#define WORD_LIKELY(x) (x)
#define WORD_UNLIKELY(x) (x)
#define WORD_CHOICE(x) (x)
#endif

/* Make a pointer opaque. The compiler then derives the other tables from it
 * instead of loading every address, and it computes the start of a table apart
 * from the entry, which it would add up one after the other. */
WORD_INLINE const void *word_opaque(const void *pointer)
{
#if defined(__GNUC__)
	__asm__("" : "+r"(pointer));
#endif
	return pointer;
}

/* The start of a table for one lookup. x86 has room for it in the address of
 * the entry. */
WORD_INLINE const void *word_table(const void *pointer)
{
#if defined(__x86_64__) || defined(__i386__)
	return pointer;
#else
	return word_opaque(pointer);
#endif
}

/* The number of zeros above the highest set bit of a value that has one. */
WORD_INLINE unsigned word_zeros(uint64_t value)
{
#if defined(__GNUC__)
	return (unsigned)__builtin_clzll(value);
#elif defined(_MSC_VER) && defined(_WIN64)
	unsigned long high;
	_BitScanReverse64(&high, value);
	return 63 - high;
#else
	unsigned zeros = 0;
	for (; !(value >> 63); value <<= 1)
		++zeros;
	return zeros;
#endif
}

#if !defined(WORD_NEON) && !defined(WORD_SSE2)
/* The digits of a 32-bit value as text, the first digit in the lowest byte. */
WORD_INLINE uint64_t word_hex(uint32_t value)
{
	uint64_t x = value;
	x = (x << 32 | x >> 16) & 0x0000ffff0000ffffull;
	x = (x << 16 | x >> 8) & 0x00ff00ff00ff00ffull;
	x = (x << 8 | x >> 4) & 0x0f0f0f0f0f0f0f0full;
	const uint64_t letters = ((x + 0x0606060606060606ull) >> 4) &
				 0x0101010101010101ull;
	return x + 0x3030303030303030ull + letters * ('a' - '9' - 1);
}
#endif

/* Text in the low bytes of a little-endian word and its length in the top
 * byte. */
#define WORD_PREFIX(length, a, b, c, d, e, f) \
	((uint64_t)(length) << 56 | (uint64_t)(f) << 40 | \
	 (uint64_t)(e) << 32 | (uint64_t)(d) << 24 | (uint64_t)(c) << 16 | \
	 (uint64_t)(b) << 8 | (uint64_t)(a))
#define WORD_DIGITS \
	{ '0', '1', '2', '3', '4', '5', '6', '7', \
	  '8', '9', 'a', 'b', 'c', 'd', 'e', 'f' }

/* Write the sixteen digits of a value, the most significant first. */
WORD_INLINE void word_put_digits(char *to, uint64_t value,
				 const uint8_t digits[16])
{
#if defined(WORD_NEON)
	const uint8x8_t bytes = vrev64_u8(vcreate_u8(value));
	const uint8x16_t nibbles =
		vcombine_u8(vshr_n_u8(bytes, 4), vand_u8(bytes, vdup_n_u8(15)));
	vst1q_u8((uint8_t *)to,
		 vqtbl1q_u8(vld1q_u8(digits),
			    vzip1q_u8(nibbles, vextq_u8(nibbles, nibbles, 8))));
#elif defined(WORD_SSE2)
	(void)digits;
#if defined(__GNUC__)
	value = __builtin_bswap64(value);
#else
	value = _byteswap_uint64(value);
#endif
	const __m128i low = _mm_set1_epi8(15);
	const __m128i bytes = _mm_cvtsi64_si128((long long)value);
	const __m128i nibbles =
		_mm_unpacklo_epi8(_mm_and_si128(_mm_srli_epi16(bytes, 4), low),
				  _mm_and_si128(bytes, low));
	const __m128i letters =
		_mm_and_si128(_mm_cmpgt_epi8(nibbles, _mm_set1_epi8(9)),
			      _mm_set1_epi8('a' - '9' - 1));
	_mm_storeu_si128((__m128i *)to,
			 _mm_add_epi8(_mm_add_epi8(nibbles, letters),
				      _mm_set1_epi8('0')));
#else
	(void)digits;
	const uint64_t high = word_hex((uint32_t)(value >> 32)),
		       low = word_hex((uint32_t)value);
	memcpy(to, &high, 8);
	memcpy(to + 8, &low, 8);
#endif
}

WORD_INLINE char *word_put_text(char *to, const cs_word_text *texts,
				uint32_t entry)
{
	memcpy(to, &texts[entry], sizeof(*texts));
	return to + texts[entry].length;
}

/* Copy a constant number of bytes (up to eight extra on NEON). */
WORD_INLINE void word_copy(char *to, const char *from, size_t size)
{
#if !defined(WORD_NEON)
	/* Let the selected reader choose the width of the fixed-size copy. */
	memcpy(to, from, size);
#else
	size_t at = 0;
	/* Loading a pair before storing it makes it one instruction each. */
	for (; at + 24 < size; at += 32) {
		const uint8x16_t low = vld1q_u8((const uint8_t *)from + at),
				 high = vld1q_u8((const uint8_t *)from + at +
						 16);
		vst1q_u8((uint8_t *)to + at, low);
		vst1q_u8((uint8_t *)to + at + 16, high);
	}
	for (; at + 8 < size; at += 16)
		memcpy(to + at, from + at, 16);
	if (at < size)
		memcpy(to + at, from + at, 8);
#endif
}

/* Write what comes before the architecture's record in cs_detail. */
WORD_INLINE void word_put_common(cs_detail *detail,
				 const cs_word_detail *record, bool block)
{
	/* The generated zero gap after the read count also covers
	 * cs_detail's alignment byte. */
	char *const out = (char *)detail;
	const char *const in = (const char *)record;
	enum {
		read_end = sizeof(record->regs_read),
		writes = offsetof(cs_detail, regs_read_count),
		write_end = offsetof(cs_detail, regs_write) +
			    sizeof(record->regs_write),
		groups = offsetof(cs_detail, regs_write_count),
		group_end =
			offsetof(cs_detail, groups) + sizeof(record->groups),
		count = offsetof(cs_detail, groups_count),
		end = offsetof(cs_detail, writeback) + sizeof(detail->writeback)
	};
#if defined(WORD_NEON) && !defined(__AARCH64EB__)
	/* Pack the four live runs into complete vectors. In particular, do
	 * not start an unaligned clear after the last write register or
	 * split the final count and writeback across narrow stores. */
	if (!block && read_end == 8 && writes == 40 && write_end == 50 &&
	    groups == 136 && group_end == 144 && count == 153 && end == 155 &&
	    offsetof(cs_detail, x86) == 160) {
		const uint8x8_t zero = vdup_n_u8(0);
		const uint8x16_t empty = vdupq_n_u8(0);
		const uint8_t *src = (const uint8_t *)in;
		uint8_t *dst = (uint8_t *)out;
		const uint8x16_t reads = vcombine_u8(
			vld1_u8(src + offsetof(cs_word_detail, regs_read)),
			zero);
		/* Keep the low eight bytes of each generated run. Both full
		 * loads lie within the same cs_word_detail, including its
		 * final row. EXT supplies the preceding eight zero bytes. */
		const uint8x16_t head =
			vextq_u8(empty,
				 vld1q_u8(src + offsetof(cs_word_detail,
							 regs_read_count)),
				 8);
		const uint16x8_t last = vsetq_lane_u16(record->regs_write[3],
						       vdupq_n_u16(0), 0);
		const uint8x16_t group =
			vextq_u8(empty,
				 vld1q_u8(src + offsetof(cs_word_detail,
							 regs_write_count)),
				 8);
		uint16_t pair;
		memcpy(&pair, in + offsetof(cs_word_detail, groups_count),
		       sizeof(pair));
		const uint8x16_t tail =
			vextq_u8(empty,
				 vreinterpretq_u8_u16(vsetq_lane_u16(
					 pair, vdupq_n_u16(0), 0)),
				 7);
		vst1q_u8(dst, reads);
		vst1q_u8(dst + 16, empty);
		vst1q_u8(dst + 32, head);
		vst1q_u8(dst + 48, vreinterpretq_u8_u16(last));
		vst1q_u8(dst + 64, empty);
		vst1q_u8(dst + 80, empty);
		vst1q_u8(dst + 96, empty);
		vst1q_u8(dst + 112, empty);
		vst1q_u8(dst + 128, group);
		vst1q_u8(dst + 144, tail);
		return;
	}
#endif
	/* A contiguous clear exposes full vectors to the wide writer.
	 * Install the last two fields and their surrounding zero bytes
	 * together, without unaligned overlapping stores after the count. */
	enum { tail = offsetof(cs_detail, x86) - sizeof(uint64_t) };
	if (block && count >= tail && end <= offsetof(cs_detail, x86)) {
		uint64_t last = 0;
		memcpy((char *)&last + (count - tail),
		       in + offsetof(cs_word_detail, groups_count),
		       end - count);
		memset(out, 0, offsetof(cs_detail, x86));
		memcpy(out, record->regs_read, read_end);
		memcpy(out + writes,
		       in + offsetof(cs_word_detail, regs_read_count),
		       write_end - writes);
		memcpy(out + groups,
		       in + offsetof(cs_word_detail, regs_write_count),
		       group_end - groups);
		memcpy(out + tail, &last, sizeof(last));
		return;
	}
	memcpy(out, record->regs_read, read_end);
	memset(out + read_end, 0, writes - read_end);
	memcpy(out + writes, in + offsetof(cs_word_detail, regs_read_count),
	       write_end - writes);
	memset(out + write_end, 0, groups - write_end);
	memcpy(out + groups, in + offsetof(cs_word_detail, regs_write_count),
	       group_end - groups);
	memset(out + group_end, 0, count - group_end);
	memcpy(out + count, in + offsetof(cs_word_detail, groups_count),
	       end - count);
	memset(out + end, 0, offsetof(cs_detail, x86) - end);
}

#endif
