/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

/* Decode the default output of x86 instructions from word templates.
 * suite/synctools/x86_templates.cpp owns the tables. */

#include <stddef.h>
#include "../../cs_priv.h"
#include "X86Module.h"

#if defined(CS_X86_WORD_TEMPLATES) && !defined(CAPSTONE_DIET)

#include "../../cs_disasm_internal.h"
#include "X86OutputOptions.h"
#include "X86ScanAdapter.h"
#include "X86WordTemplate.h"
#include "../../WordTemplateOutput.h"

/* How many bytes from the start of an instruction may be read. */
#define X86_READ_AHEAD 24

enum x86_output { X86_ID, X86_TEXT, X86_DETAIL };
enum x86_writer {
	X86_GENERAL,
	X86_DIRECT,
	X86_SHORT,
	X86_NO_SLOTS,
	X86_PLAIN,
	X86_MEMORY_PAIR
};

/* Short rows never need an address. A plain row also has no number. */
WORD_INLINE bool x86_compact_writer(enum x86_writer writer)
{
	return writer == X86_SHORT || writer == X86_NO_SLOTS ||
	       writer == X86_PLAIN;
}

/* The first members of cs_x86. */
typedef struct x86_word_encoding {
	uint32_t prefix, opcode;
	uint32_t rex;
} x86_word_encoding;

/* Follow the tree from the first level. */
WORD_INLINE size_t x86_find(const cs_word_node *root, const cs_word_node *nodes,
			    const uint16_t *entries, uint64_t word,
			    uint32_t block)
{
	entries = (const uint16_t *)word_table(entries);
	cs_word_node node = ((const cs_word_node *)word_table(root))[block];
	for (;;) {
		const uint32_t field =
			(uint32_t)(word >> CS_WORD_NODE_SHIFT(node)) &
			CS_WORD_NODE_MASK(node);
		/* CS_WORD_NODE is the sign. */
		const int64_t entry = (int16_t)
			entries[(size_t)CS_WORD_NODE_BASE(node) + field];
		if (WORD_LIKELY(entry >= 0))
			return (size_t)entry;
		node = nodes[entry & (CS_WORD_NODE - 1)];
	}
}

#if defined(WORD_SSE2) && defined(__linux__) && defined(__x86_64__) && \
	defined(__clang__) && __clang_major__ >= 15
#define X86_WORD_WIDE_DETAIL
#define X86_BLOCK_OUTPUT true
#include <immintrin.h>
#define X86_MASKED __attribute__((target("avx512bw,avx512vl,bmi2")))
#else
#define X86_BLOCK_OUTPUT false
#endif

#if defined(WORD_NEON) && defined(__linux__) && defined(__clang__) && \
	__clang_major__ >= 15 && !defined(__ANDROID__) && \
	!defined(__AARCH64EB__)
#if __has_include( \
	<arm_sve.h>) && __has_include(<sys/auxv.h>) && __has_include(<asm/hwcap.h>)
#include <asm/hwcap.h>
#include <sys/auxv.h>
#if defined(AT_HWCAP) && defined(HWCAP_SVE)
#include <arm_sve.h>
#define X86_SVE_SCAN __attribute__((target("sve")))
#endif
#endif
#endif

#ifdef X86_MASKED
/* Write exactly the decoded bytes without reading the previous record. */
X86_MASKED static inline void
x86_masked_bytes(uint8_t *out, const uint8_t *code, uint32_t size)
{
	_mm_mask_storeu_epi8(out, (__mmask16)((1u << size) - 1),
			     _mm_loadu_si128((const __m128i *)code));
}
#elif defined(X86_SVE_SCAN)
/* The predicate spans at most 15 lanes, regardless of the thread's SVE
 * vector length. Do not merge a previous instruction's bytes. */
X86_SVE_SCAN static inline void
x86_masked_bytes(uint8_t *out, const uint8_t *code, uint32_t size)
{
	const svbool_t active = svwhilelt_b8_u32(0, size);
	svst1_u8(active, out, svld1_u8(active, code));
}
#endif

/* Write the members of an instruction other than its text. */
WORD_INLINE void x86_write_header(cs_insn *insn, uint32_t id, uint64_t address,
				  uint32_t size, const uint8_t *code,
				  bool masked)
{
	/* x86 does not supply alias metadata, even when detail is on. */
	insn->id = id;
	insn->address = address;
	insn->size = (uint16_t)size;
	/* The fast reader and the padded tail both provide X86_READ_AHEAD
	 * readable bytes. Merge just the decoded instruction; a reused
	 * record must retain every byte beyond its current length. */
#if defined(X86_MASKED) || defined(X86_SVE_SCAN)
	if (masked) {
		x86_masked_bytes(insn->bytes, code, size);
		return;
	}
#else
	(void)masked;
#endif
#if defined(WORD_NEON)
	const uint8x16_t positions = { 0, 1, 2,	 3,  4,	 5,  6,	 7,
				       8, 9, 10, 11, 12, 13, 14, 15 };
	const uint8x16_t mask = vcltq_u8(positions, vdupq_n_u8((uint8_t)size));
	vst1q_u8(insn->bytes,
		 vbslq_u8(mask, vld1q_u8(code), vld1q_u8(insn->bytes)));
#elif defined(WORD_SSE2)
	const __m128i positions = _mm_setr_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9,
						10, 11, 12, 13, 14, 15);
	const __m128i mask =
		_mm_cmpgt_epi8(_mm_set1_epi8((char)size), positions);
	const __m128i bytes = _mm_loadu_si128((const __m128i *)code);
	const __m128i old = _mm_loadu_si128((const __m128i *)insn->bytes);
	_mm_storeu_si128((__m128i *)insn->bytes,
			 _mm_or_si128(_mm_and_si128(mask, bytes),
				      _mm_andnot_si128(mask, old)));
#else
	copy_insn_bytes(insn, code, true);
#endif
}

WORD_INLINE void x86_put_header(cs_insn *insn, uint32_t id, uint64_t address,
				uint32_t size, const uint8_t *code)
{
	x86_write_header(insn, id, address, size, code, false);
}

static const struct x86_number_texts {
	/* By what goes in front, sign, and base. */
	uint64_t prefixes[16];
	uint8_t digits[16];
} x86_number_texts = { { WORD_PREFIX(0, 0, 0, 0, 0, 0, 0),
			 WORD_PREFIX(2, ',', ' ', 0, 0, 0, 0),
			 WORD_PREFIX(3, ' ', '+', ' ', 0, 0, 0), 0,
			 WORD_PREFIX(1, '-', 0, 0, 0, 0, 0),
			 WORD_PREFIX(3, ',', ' ', '-', 0, 0, 0),
			 WORD_PREFIX(3, ' ', '-', ' ', 0, 0, 0), 0,
			 WORD_PREFIX(2, '0', 'x', 0, 0, 0, 0),
			 WORD_PREFIX(4, ',', ' ', '0', 'x', 0, 0),
			 WORD_PREFIX(5, ' ', '+', ' ', '0', 'x', 0), 0,
			 WORD_PREFIX(3, '-', '0', 'x', 0, 0, 0),
			 WORD_PREFIX(5, ',', ' ', '-', '0', 'x', 0),
			 WORD_PREFIX(5, ' ', '-', ' ', '0', 'x', 0), 0 },
		       WORD_DIGITS };

/* Write a number that is not zero, or that the row wants anyway. Values up to
 * nine are decimal digits, larger ones have the 0x prefix. */
WORD_INLINE char *x86_put_number(char *to, uint64_t value, uint32_t style)
{
	const struct x86_number_texts *texts =
		(const struct x86_number_texts *)word_opaque(&x86_number_texts);
	/* An omitted zero displacement has neither prefix nor digits.
	 * Both callers clear the unwritten suffix after the last fragment. */
	if (!(value | (style & X86_STYLE_ZERO)))
		return to;
	/* The style has the sign in its highest bit, like the value. */
	const bool negative = (int64_t)(value & (uint64_t)style << 56) < 0;
	const uint64_t magnitude = WORD_CHOICE(negative) ? 0 - value : value;
	const uint64_t prefix =
		texts->prefixes[(style & 3) | (unsigned)negative << 2 |
				(unsigned)(magnitude > 9) << 3];
	const unsigned zeros = word_zeros(magnitude | 1) & ~3u;
	char *const digits = to + (prefix >> 56);
	memcpy(to, &prefix, 8);
	word_put_digits(digits, magnitude << zeros, texts->digits);
	return digits + 16 - zeros / 4;
}

/* What a slot's field holds, and the entry of its table. */
WORD_INLINE uint32_t x86_index(uint32_t slot, uint64_t word)
{
	return (uint32_t)(word >> (slot >> 16 & 63)) & slot >> 24;
}

WORD_INLINE uint32_t x86_entry(uint32_t slot, uint64_t word)
{
	return (slot & 0xffff) + x86_index(slot, word);
}

/* Use the start of the unused tail as the base of paired stores. */
WORD_INLINE void x86_clear_text_tail(cs_insn *insn)
{
	enum { fragment = sizeof(x86_word_wide) };
	char *tail = insn->op_str + fragment;
#ifdef WORD_NEON
	tail = (char *)word_opaque(tail);
#endif
	memset(tail, 0, sizeof(insn->op_str) - fragment);
}

WORD_INLINE char *x86_put_wide(char *to, const x86_word_wide *text)
{
	word_copy(to, (const char *)text, sizeof(*text));
	return to + text->length;
}

/* Two halves of a value to two members of 32 bits. */
WORD_INLINE void x86_put_pair(char *to, const uint32_t *value)
{
#if defined(WORD_NEON)
	const uint16x4_t halves = vreinterpret_u16_u32(vcreate_u32(*value));
	vst1_u32((uint32_t *)to, vget_low_u32(vmovl_u16(halves)));
#elif defined(WORD_SSE2)
	const __m128i pair = _mm_cvtsi32_si128((int)*value);
	_mm_storel_epi64((__m128i *)to,
			 _mm_unpacklo_epi16(pair, _mm_setzero_si128()));
#else
	const uint64_t both = *value;
	const uint64_t wide = (both & 0xffff) | both >> 16 << 32;
	memcpy(to, &wide, 8);
#endif
}

/* A signed value to a member of 64 bits. */
WORD_INLINE void x86_put_signed(char *to, const uint32_t *value)
{
	const int64_t wide = (int32_t)*value;
	memcpy(to, &wide, 8);
}

#include "X86GenWordScan.inc"
#include "X86GenWordTemplates64.inc"
#define X86_TABLES X86_64_word_tables
#define X86_FUNCTION(name) x64_##name
#define X86_WIDE 1
#include "X86WordDecode.h"
#undef X86_TABLES
#undef X86_FUNCTION
#undef X86_WIDE

#include "X86GenWordTemplates32.inc"
#define X86_TABLES X86_32_word_tables
#define X86_FUNCTION(name) x32_##name
#define X86_WIDE 0
#include "X86WordDecode.h"

#ifdef CS_X86_WORD_LEGACY16
#include "X86AddressBytes.h"
#define X86_LEGACY16_SCAN
#include "X86GenBatchPrimary.inc"
#undef X86_LEGACY16_SCAN
#include "X86Legacy16Output.h"
#endif

x86_word_iter X86_wordIterator(const cs_struct *handle)
{
	/* The images and patch offsets were generated on a little-endian
	 * host with the default C ABI. Never reinterpret a different ABI. */
	if (sizeof(cs_x86) != 464 || sizeof(cs_x86_op) != 48 ||
	    offsetof(cs_detail, x86) != 160 ||
	    offsetof(cs_detail, regs_write) != 42 ||
	    offsetof(cs_x86, sib_base) != 32 ||
	    offsetof(cs_x86, operands) != 72 ||
	    offsetof(cs_x86, encoding) != 456 ||
	    offsetof(cs_x86, rex2) != 461 ||
	    offsetof(cs_x86_op, mem.disp) != 24 ||
	    offsetof(cs_x86_op, access) != 36)
		return NULL;
#ifdef CS_X86_WORD_LEGACY16
	if (handle->mode == CS_MODE_16 &&
	    (handle->detail_opt == CS_OPT_OFF || handle->detail_opt == CS_OPT_ON))
		return legacy16Reader(handle);
#endif
	if (handle->syntax != CS_OPT_SYNTAX_INTEL ||
	    (handle->detail_opt != CS_OPT_OFF &&
	     (handle->no_text || handle->detail_opt != CS_OPT_ON)))
		return NULL;
	if (handle->mode == CS_MODE_64)
		return x64_select(handle);
	if (handle->mode == CS_MODE_32)
		return x32_select(handle);
	return NULL;
}

#endif
