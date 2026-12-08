/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#ifndef CS_X86_TEXT_OUTPUT_H
#define CS_X86_TEXT_OUTPUT_H

#include <string.h>
#include <capstone/capstone.h>

#if defined(__x86_64__) && defined(__SSE2__) && defined(__GNUC__)
#include <emmintrin.h>

static inline unsigned X86_textNulls16(const char *text)
{
	const __m128i chunk = _mm_loadu_si128((const __m128i_u *)text);
	return (unsigned)_mm_movemask_epi8(_mm_cmpeq_epi8(chunk, _mm_setzero_si128()));
}

/* The first block handles ordinary mnemonics and short operands. Every
 * subsequent load remains within its field. The sentinel bounds a scan
 * even if a caller supplies a field without a terminator. */
static inline size_t X86_textFieldSize(const char *text, size_t capacity)
{
	const unsigned first = X86_textNulls16(text);
	if (first)
		return (unsigned)__builtin_ctz(first);
	for (size_t offset = 16; offset + 16 < capacity; offset += 16) {
		const unsigned nulls = X86_textNulls16(text + offset);
		if (nulls)
			return offset + (unsigned)__builtin_ctz(nulls);
	}
	return capacity - 16 + (unsigned)__builtin_ctz(
		0x10000u | X86_textNulls16(text + capacity - 16));
}
#else
static inline size_t X86_textFieldSize(const char *text, size_t capacity)
{
	const char *end = (const char *)memchr(text, 0, capacity);
	return end ? (size_t)(end - text) : capacity;
}
#endif

/* Private static client helper for the complete decoded x86 spellings. */
static inline void X86_textSize(const cs_insn *insn, size_t *mnemonic,
				size_t *operands)
{
	enum {
		mnemonic_bytes = sizeof(insn->mnemonic),
		operand_bytes = sizeof(insn->op_str),
	};
#if defined(__cplusplus)
	static_assert(mnemonic_bytes % 16 == 0 && operand_bytes % 16 == 0,
		      "complete x86 text blocks");
#else
	_Static_assert(mnemonic_bytes % 16 == 0 && operand_bytes % 16 == 0,
		       "complete x86 text blocks");
#endif
	*mnemonic = X86_textFieldSize(insn->mnemonic, mnemonic_bytes);
	*operands = X86_textFieldSize(insn->op_str, operand_bytes);
}

#endif
