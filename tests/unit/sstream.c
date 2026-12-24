// Copyright © 2024 Rot127 <unisono@quyllur.org>
// SPDX-License-Identifier: BSD-3

#include "unit_test.h"
#include "../SStream.h"
#include "../utils.h"
#include <math.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#if defined(__unix__) || defined(__APPLE__)
#include <sys/mman.h>
#include <unistd.h>
#endif

typedef void (*concat2_writer)(SStream *, const char *, const char *);
static void concat2_reference(SStream *s, const char *a, const char *b)
{
	SStream_concat(s, "%s%s", a, b);
}
static void concat2_candidate(SStream *s, const char *a, const char *b)
{
	SStream_concat2(s, a, b);
}
static unsigned concat2_hook_mode, concat2_calls;
static cs_vsnprintf_t saved_formatter;
static const char *concat2_hook_first, *concat2_hook_second;
static char concat2_hook_format[16];
static int concat2_hook(char *out, size_t size, const char *fmt, va_list ap)
{
	++concat2_calls;
	strcpy(concat2_hook_format, fmt);
	va_list copy;
	va_copy(copy, ap);
	concat2_hook_first = va_arg(copy, const char *);
	concat2_hook_second = va_arg(copy, const char *);
	va_end(copy);
	if (concat2_hook_mode == 3)
		cs_vsnprintf = saved_formatter;
	memset(out, 0x5a, size);
	int n = vsnprintf(out, size, fmt, ap);
	if (concat2_hook_mode == 1)
		return -1;
	if (concat2_hook_mode == 2)
		return 1000;
	return n;
}
static bool concat2_compare(concat2_writer candidate, const char *first,
			    const char *second, unsigned flags, size_t index,
			    unsigned h)
{
	SStream a, b;
	memset(&a, 0xa5, sizeof(a));
	a.index = index;
	a.is_closed = (flags & 1) != 0;
	a.markup_stream = (flags & 2) != 0;
	a.prefixed_by_markup = (flags & 4) != 0;
	a.unsigned_num = (flags & 8) != 0;
	if (index < SSTREAM_BUF_LEN)
		a.buffer[index] = 0;
	memcpy(&b, &a, sizeof(a));
	concat2_hook_mode = h - 1;
	concat2_calls = 0;
	concat2_hook_format[0] = 0;
	concat2_hook_first = concat2_hook_second = NULL;
	cs_vsnprintf = h ? concat2_hook : saved_formatter;
	concat2_reference(&a, first, second);
	unsigned old_calls = concat2_calls;
	const char *old_first = concat2_hook_first,
		   *old_second = concat2_hook_second;
	char old_format[16];
	strcpy(old_format, concat2_hook_format);
	bool old_default = cs_vsnprintf == saved_formatter;
	concat2_calls = 0;
	concat2_hook_format[0] = 0;
	concat2_hook_first = concat2_hook_second = NULL;
	cs_vsnprintf = h ? concat2_hook : saved_formatter;
	candidate(&b, first, second);
	bool match = !memcmp(&a, &b, sizeof(a)) && old_calls == concat2_calls &&
		     old_first == concat2_hook_first &&
		     old_second == concat2_hook_second &&
		     !strcmp(old_format, concat2_hook_format) &&
		     old_default == (cs_vsnprintf == saved_formatter);
	cs_vsnprintf = saved_formatter;
	return match;
}
static int concat2_verify(concat2_writer candidate)
{
	const size_t lengths[] = {
		0, 1, 2, 3, 7, 15, 16, 31, 32, 511, 512, 600
	};
	char strings[12][601];
	for (unsigned i = 0; i < 12; ++i) {
		for (size_t j = 0; j < lengths[i]; ++j)
			strings[i][j] = (char)(1 + j % 255);
		strings[i][lengths[i]] = 0;
	}
	uint64_t count = 0;
	for (unsigned h = 0; h < 5; ++h)
		for (unsigned flags = 0; flags < 16; ++flags)
			for (size_t index = 0;
			     index < (cs_support(CS_SUPPORT_DIET) ?
					      SSTREAM_BUF_LEN :
					      SSTREAM_BUF_LEN + 4);
			     ++index)
				for (unsigned first = 0; first < 12; ++first)
					for (unsigned second = 0; second < 12;
					     ++second) {
						size_t offset =
							index == SSTREAM_BUF_LEN +
										3 ?
								SIZE_MAX :
								index;
						if (!concat2_compare(
							    candidate,
							    strings[first],
							    strings[second],
							    flags, offset, h)) {
							fprintf(stderr,
								"mismatch h=%u flags=%u index=%zu first=%zu second=%zu\n",
								h, flags,
								offset,
								lengths[first],
								lengths[second]);
							return 1;
						}
						++count;
					}
#if defined(__unix__) || defined(__APPLE__)
	long native_page_size = sysconf(_SC_PAGESIZE);
	if (native_page_size <= 0)
		return 2;
	size_t page = (size_t)native_page_size;
	char *pages = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE,
			   MAP_PRIVATE | MAP_ANON, -1, 0);
	if (pages == MAP_FAILED)
		return 2;
	if (mprotect(pages + page, page, PROT_NONE)) {
		munmap(pages, 2 * page);
		return 2;
	}
	memset(pages, 'Q', page);
	pages[page - 1] = 0;
	const size_t tails[] = { 0,  1,	 2,   3,   7,	15,  31,
				 32, 63, 127, 511, 512, 513, 4095 };
	for (unsigned n = 0; n < sizeof(tails) / sizeof(tails[0]); ++n) {
		if (tails[n] >= page)
			continue;
		const char *tail = pages + page - tails[n] - 1;
		for (unsigned flags = 0; flags < 16; ++flags)
			for (size_t index = 0;
			     index < (cs_support(CS_SUPPORT_DIET) ?
					      SSTREAM_BUF_LEN :
					      SSTREAM_BUF_LEN + 1);
			     ++index)
				for (unsigned reverse = 0; reverse < 2;
				     ++reverse) {
					if (!concat2_compare(
						    candidate,
						    reverse ? tail : "<reg:",
						    reverse ? "x29" : tail,
						    flags, index, 0))
						return 1;
					++count;
				}
	}
	munmap(pages, 2 * page);
#endif
	printf("{\"comparisons\":%" PRIu64 "}\n", count);
	return 0;
}
static bool test_concat2_appends(void)
{
	const cs_opt_mem saved = { cs_mem_malloc, cs_mem_calloc, cs_mem_realloc,
				   cs_mem_free, cs_vsnprintf };
	int result = concat2_verify(concat2_candidate);
	cs_vsnprintf = saved.vsnprintf;
	return result == 0;
}

static int markup_hook(char *out, size_t size, const char *fmt, va_list ap)
{
	if (strcmp(fmt, "%s") != 0)
		return -1;
	return snprintf(out, size, "[%s]", va_arg(ap, const char *));
}

static bool test_markup_text(void)
{
	const char *tags[] = { "", "<imm:" };
	const size_t offsets[] = { 0, 3, SSTREAM_BUF_LEN - 2,
				   SSTREAM_BUF_LEN - 1, SSTREAM_BUF_LEN };
	cs_vsnprintf_t saved = cs_vsnprintf;
	bool ok = true;
	for (unsigned hook = 0; hook < 2; ++hook) {
		cs_vsnprintf = hook ? markup_hook : saved_formatter;
		for (unsigned flags = 0; flags < 8; ++flags) {
			for (size_t i = 0; i < ARR_SIZE(offsets); ++i) {
				for (size_t t = 0; t < ARR_SIZE(tags); ++t) {
					SStream expected, actual;
					memset(&expected, 0xa5,
					       sizeof(expected));
					expected.index = offsets[i];
					expected.is_closed = (flags & 1) != 0;
					expected.markup_stream = (flags & 2) !=
								 0;
					expected.prefixed_by_markup =
						(flags & 4) != 0;
					expected.unsigned_num = false;
					memcpy(&actual, &expected,
					       sizeof(actual));
					SStream_concat(&expected, "%s",
						       tags[t]);
					SStream_concatMarkupText(&actual,
								 tags[t]);
					ok &= !memcmp(&actual, &expected,
						      sizeof(actual));
				}
			}
		}
	}
	cs_vsnprintf = saved;
	return ok;
}

static void overflow_SStream_concat0(SStream *OS, bool *returned_in_time)
{
	char buf[SSTREAM_BUF_LEN + 1] = { 0 };
	memset(&buf, 'A', SSTREAM_BUF_LEN);
	SStream_concat0(OS, buf);
	*returned_in_time = OS->buffer[SSTREAM_BUF_LEN - 1] == '\0';
}

static void overflow_SStream_concat(SStream *OS, bool *returned_in_time)
{
	char buf[SSTREAM_BUF_LEN + 1] = { 0 };
	memset(&buf, 'A', SSTREAM_BUF_LEN);
	SStream_concat(OS, "%s", buf);
	*returned_in_time = OS->buffer[SSTREAM_BUF_LEN - 1] == '\0';
}

static void overflow_SStream_concat1(SStream *OS, bool *returned_in_time)
{
	char buf[SSTREAM_BUF_LEN] = { 0 };
	memset(&buf, 'A', SSTREAM_BUF_LEN - 1);
	SStream_concat0(OS, buf);
	// Should return here because null byte is overflown.
	SStream_concat1(OS, 'A');
	*returned_in_time = OS->buffer[SSTREAM_BUF_LEN - 1] == '\0';
}

static bool test_overflow_check()
{
	printf("Test test_overflow_check\n");

	SStream OS = { 0 };
	SStream_Init(&OS);
	bool returned_in_time = true;
	overflow_SStream_concat0(&OS, &returned_in_time);
	if (!returned_in_time) {
		printf("Failed overflow_SStream_concat0\n");
		return false;
	}
	overflow_SStream_concat(&OS, &returned_in_time);
	if (!returned_in_time) {
		printf("Failed overflow_SStream_concat\n");
		return false;
	}
	overflow_SStream_concat1(&OS, &returned_in_time);
	if (!returned_in_time) {
		printf("Failed overflow_SStream_concat1\n");
		return false;
	}
	return true;
}

static bool test_truncating_appends()
{
	printf("Test test_truncating_appends\n");

	char too_long[SSTREAM_BUF_LEN + 1] = { 0 };
	memset(too_long, 'A', SSTREAM_BUF_LEN);
	char full[SSTREAM_BUF_LEN] = { 0 };
	memset(full, 'A', sizeof(full) - 1);

	SStream OS = { 0 };
	SStream_Init(&OS);
	SStream_concat0(&OS, too_long);
	CHECK_OS_EQUAL_RET_FALSE(OS, full);
	CHECK_INT_EQUAL_RET_FALSE(OS.index, SSTREAM_BUF_LEN - 1);
	SStream_concat0(&OS, "B");
	CHECK_OS_EQUAL_RET_FALSE(OS, full);
	CHECK_INT_EQUAL_RET_FALSE(OS.index, SSTREAM_BUF_LEN - 1);

	SStream_Flush(&OS, NULL);
	SStream_concat(&OS, "%s", too_long);
	CHECK_OS_EQUAL_RET_FALSE(OS, full);
	CHECK_INT_EQUAL_RET_FALSE(OS.index, SSTREAM_BUF_LEN - 1);

	char almost_full[SSTREAM_BUF_LEN] = { 0 };
	memset(almost_full, 'C', SSTREAM_BUF_LEN - 2);
	SStream_Flush(&OS, NULL);
	SStream_concat0(&OS, almost_full);
	SStream_concat1(&OS, 'D');
	almost_full[SSTREAM_BUF_LEN - 2] = 'D';
	CHECK_OS_EQUAL_RET_FALSE(OS, almost_full);
	CHECK_INT_EQUAL_RET_FALSE(OS.index, SSTREAM_BUF_LEN - 1);
	SStream_concat1(&OS, 'E');
	CHECK_OS_EQUAL_RET_FALSE(OS, almost_full);
	CHECK_INT_EQUAL_RET_FALSE(OS.index, SSTREAM_BUF_LEN - 1);
	return true;
}

static bool test_aliased_appends(void)
{
	printf("Test test_aliased_appends\n");
	SStream OS;
	SStream_Init(&OS);
	SStream_concat0(&OS, "abc");
	SStream_concat0(&OS, OS.buffer);
	CHECK_OS_EQUAL_RET_FALSE(OS, "abcabc");
	SStream_concat0(&OS, OS.buffer + 1);
	CHECK_OS_EQUAL_RET_FALSE(OS, "abcabcbcabc");
	CHECK_INT_EQUAL_RET_FALSE(OS.index, 11);

	// This source ends at the first output byte, before any append writes it.
	struct PrefixStream {
		char prefix[16];
		SStream stream;
	} prefixed;
	SStream_Init(&prefixed.stream);
	char *source =
		(char *)&prefixed + offsetof(struct PrefixStream, stream) - 4;
	memcpy(source, "HEAD", 4);
	SStream_concat0(&prefixed.stream, source);
	CHECK_OS_EQUAL_RET_FALSE(prefixed.stream, "HEAD");
	CHECK_INT_EQUAL_RET_FALSE(prefixed.stream.index, 4);

	SStream_Init(&prefixed.stream);
	prefixed.stream.markup_stream = true;
	prefixed.stream.prefixed_by_markup = true;
	SStream_concat0(&prefixed.stream, source);
	CHECK_OS_EQUAL_RET_FALSE(prefixed.stream, "HEAD>");
	CHECK_INT_EQUAL_RET_FALSE(prefixed.stream.index, 5);
	return true;
}

static bool test_known_length_appends(void)
{
	printf("Test test_known_length_appends\n");
	const size_t lengths[] = { 0,  1,  2,  3,   4,	 5,   6,   7,	15,
				   30, 31, 32, 127, 255, 510, 511, 512, 513 };
	char text[SSTREAM_BUF_LEN + 2];
	for (size_t length = 0; length < ARR_SIZE(lengths); length++) {
		memset(text, 'a', sizeof(text));
		text[lengths[length]] = '\0';
		for (unsigned flags = 0; flags < 16; flags++) {
			for (size_t index = 0; index <= SSTREAM_BUF_LEN + 1;
			     index++) {
				SStream expected, actual, small;
				memset(&expected, 0x5a, sizeof(expected));
				expected.index = index == SSTREAM_BUF_LEN + 1 ?
							 SIZE_MAX :
							 index;
				expected.is_closed = (flags & 1) != 0;
				expected.markup_stream = (flags & 2) != 0;
				expected.prefixed_by_markup = (flags & 4) != 0;
				expected.unsigned_num = (flags & 8) != 0;
				memcpy(&actual, &expected, sizeof(actual));
				if (lengths[length] < 8)
					memcpy(&small, &expected,
					       sizeof(small));
				(SStream_concat0)(&expected, text);
				SStream_concat0_n(&actual, text,
						  lengths[length]);
				if (memcmp(&actual, &expected,
					   sizeof(actual)) != 0) {
					printf("Known-length append differs: flags=%u index=%zu length=%zu\n",
					       flags, expected.index,
					       lengths[length]);
					return false;
				}
				if (lengths[length] < 8) {
					SStream_concat0_small(&small, text,
							      lengths[length]);
					if (memcmp(&small, &expected,
						   sizeof(small)) != 0) {
						printf("Small append differs: flags=%u index=%zu length=%zu\n",
						       flags, expected.index,
						       lengths[length]);
						return false;
					}
				}
			}
		}
	}
	return true;
}

static void append_substr_reference(SStream *stream, const char *source,
				    size_t length)
{
	char *substr = cs_mem_malloc(length + 1);
	memcpy(substr, source, length);
	substr[length] = '\0';
	(SStream_concat0)(stream, substr);
	cs_mem_free(substr);
}

static bool test_substr_appends(void)
{
	printf("Test test_substr_appends\n");
	const size_t lengths[] = { 0, 1, 2, 31, 32, 159, 510, 511, 512, 513 };
	const size_t indexes[] = { 0, 1, 509, 510, 511, 512, SIZE_MAX };
	char source[SSTREAM_BUF_LEN + 1];
	memset(source, 'Q', sizeof(source));
	for (unsigned flags = 0; flags < 16; ++flags) {
		for (size_t li = 0; li < ARR_SIZE(lengths); ++li) {
			for (size_t ii = 0; ii < ARR_SIZE(indexes); ++ii) {
				SStream expected, actual;
				memset(&expected, 0x5a, sizeof(expected));
				expected.index = indexes[ii];
				expected.is_closed = (flags & 1) != 0;
				expected.markup_stream = (flags & 2) != 0;
				expected.prefixed_by_markup = (flags & 4) != 0;
				expected.unsigned_num = (flags & 8) != 0;
				memcpy(&actual, &expected, sizeof(actual));
				append_substr_reference(&expected, source,
							lengths[li]);
				SStream_concat0_substr(&actual, source,
						       lengths[li]);
				if (memcmp(&expected, &actual,
					   sizeof(actual))) {
					printf("Substring append differs: flags=%u index=%zu length=%zu\n",
					       flags, indexes[ii], lengths[li]);
					return false;
				}
			}
		}
	}
	return true;
}

static unsigned substr_malloc_calls;
static unsigned substr_free_calls;
static unsigned substr_stale_free_calls;
static size_t substr_allocation_size;
static unsigned char substr_freed_bytes[4];

static void CAPSTONE_API substr_free(void *ptr)
{
	++substr_free_calls;
	memcpy(substr_freed_bytes, ptr, substr_allocation_size);
	free(ptr);
}

static void CAPSTONE_API substr_stale_free(void *ptr)
{
	++substr_stale_free_calls;
	free(ptr);
}

static void *CAPSTONE_API substr_malloc(size_t size)
{
	++substr_malloc_calls;
	substr_allocation_size = size;
	cs_mem_free = substr_free;
	return malloc(size);
}

static bool test_substr_allocator_hooks(void)
{
	printf("Test test_substr_allocator_hooks\n");
	const char source[] = { 'X', 'Y', 'Z' };
	cs_malloc_t saved_malloc = cs_mem_malloc;
	cs_free_t saved_free = cs_mem_free;
	for (unsigned closed = 0; closed < 2; ++closed) {
		for (size_t length = 0; length <= sizeof(source); ++length) {
			SStream expected, actual;
			SStream_Init(&expected);
			expected.is_closed = closed != 0;
			expected.markup_stream = true;
			expected.prefixed_by_markup = true;
			memcpy(&actual, &expected, sizeof(actual));
			char terminated[sizeof(source) + 1] = { 0 };
			memcpy(terminated, source, length);
			(SStream_concat0)(&expected, terminated);
			substr_malloc_calls = substr_free_calls =
				substr_stale_free_calls = 0;
			memset(substr_freed_bytes, 0xa5,
			       sizeof(substr_freed_bytes));
			cs_mem_malloc = substr_malloc;
			cs_mem_free = substr_stale_free;
			SStream_concat0_substr(&actual, source, length);
			cs_mem_malloc = saved_malloc;
			cs_mem_free = saved_free;
			CS_ASSERT_RET_VAL(substr_malloc_calls == 1, false);
			CS_ASSERT_RET_VAL(substr_free_calls == 1, false);
			CS_ASSERT_RET_VAL(substr_stale_free_calls == 0, false);
			CS_ASSERT_RET_VAL(substr_allocation_size == length + 1,
					  false);
			CS_ASSERT_RET_VAL(memcmp(&expected, &actual,
						 sizeof(actual)) == 0,
					  false);
			CS_ASSERT_RET_VAL(memcmp(substr_freed_bytes, terminated,
						 length + 1) == 0,
					  false);
		}
	}
	return true;
}

static bool test_constant_appends(void)
{
	printf("Test test_constant_appends\n");
	for (unsigned flags = 0; flags < 16; flags++) {
		for (size_t index = 0; index < SSTREAM_BUF_LEN + 4; index++) {
			SStream initial, actual, reference;
			memset(&initial, 0x51, sizeof(initial));
			initial.index =
				index == SSTREAM_BUF_LEN + 3 ? SIZE_MAX : index;
			initial.is_closed = flags & 1;
			initial.markup_stream = flags & 2;
			initial.prefixed_by_markup = flags & 4;
			initial.unsigned_num = flags & 8;
			initial.buffer[SSTREAM_BUF_LEN - 1] = '\0';
			if (initial.index < SSTREAM_BUF_LEN)
				initial.buffer[initial.index] = '\0';

// Parentheses select the external writer even when the caller can inline tokens.
#define CHECK_CONSTANT_APPEND(text) \
	do { \
		memcpy(&actual, &initial, sizeof(actual)); \
		memcpy(&reference, &initial, sizeof(reference)); \
		SStream_concat0(&actual, text); \
		(SStream_concat0)(&reference, text); \
		if (memcmp(&actual, &reference, sizeof(actual)) != 0) { \
			printf("Constant append differs: flags=%u index=%zu\n", \
			       flags, initial.index); \
			return false; \
		} \
	} while (0)
			CHECK_CONSTANT_APPEND("");
			CHECK_CONSTANT_APPEND(",");
			CHECK_CONSTANT_APPEND(", ");
			CHECK_CONSTANT_APPEND("qword ptr ");
			CHECK_CONSTANT_APPEND("x\0ignored");
#undef CHECK_CONSTANT_APPEND
		}
	}

	SStream streams[2];
	SStream_Init(&streams[0]);
	SStream_Init(&streams[1]);
	SStream *stream = streams;
	SStream_concat0(stream++, "abc");
	CHECK_PTR_EQUAL_RET_FALSE(stream, streams + 1);
	unsigned source_calls = 0;
	SStream_concat0(stream, (source_calls++, "def"));
	if (source_calls != 1)
		return false;
	CHECK_OS_EQUAL_RET_FALSE(streams[0], "abc");
	CHECK_OS_EQUAL_RET_FALSE(streams[1], "def");
	return true;
}

static bool test_hex64_formatting(void)
{
	const uint64_t values[] = { 0,
				    1,
				    9,
				    10,
				    15,
				    16,
				    255,
				    256,
				    UINT32_MAX,
				    (uint64_t)UINT32_MAX + 1,
				    INT64_MAX,
				    (uint64_t)INT64_MAX + 1,
				    UINT64_MAX,
				    UINT64_C(0x0123456789abcdef),
				    UINT64_C(0xfedcba9876543210) };
	for (size_t v = 0; v < sizeof(values) / sizeof(values[0]); ++v) {
		for (unsigned negative = 0; negative < 2; ++negative) {
			char expected[32];
			snprintf(expected, sizeof(expected),
				 negative ? "-0x%" PRIx64 : "0x%" PRIx64,
				 values[v]);
			for (size_t remaining = 0; remaining < sizeof(expected);
			     ++remaining) {
				for (unsigned markup = 0; markup < 2;
				     ++markup) {
					SStream actual, reference;
					SStream_Init(&actual);
					memset(actual.buffer, 'A',
					       SSTREAM_BUF_LEN - remaining - 1);
					actual.index =
						SSTREAM_BUF_LEN - remaining - 1;
					actual.markup_stream = markup;
					actual.prefixed_by_markup = markup;
					reference = actual;
					SStream_concat0(&reference, expected);
					SStream_concat_hex64(&actual, values[v],
							     negative);
					CHECK_OS_EQUAL_RET_FALSE(
						actual, reference.buffer);
					CS_ASSERT_RET_VAL(
						actual.index == reference.index,
						false);
				}
			}
			SStream closed;
			SStream_Init(&closed);
			SStream_Close(&closed);
			SStream_concat_hex64(&closed, values[v], negative);
			CHECK_OS_EQUAL_RET_FALSE(closed, "");
			CHECK_INT_EQUAL_RET_FALSE(closed.index, 0);
		}
	}
	return true;
}

static unsigned hex64_hook_calls;
static char hex64_hook_format[32];
static uint64_t hex64_hook_value;

static int hex64_vsnprintf(char *str, size_t size, const char *fmt, va_list ap)
{
	++hex64_hook_calls;
	snprintf(hex64_hook_format, sizeof(hex64_hook_format), "%s", fmt);
	hex64_hook_value = va_arg(ap, uint64_t);
	return snprintf(str, size, "custom");
}

static bool test_hex64_custom_formatter(void)
{
	cs_opt_mem mem = { .malloc = malloc,
			   .calloc = calloc,
			   .realloc = realloc,
			   .free = free,
			   .vsnprintf = hex64_vsnprintf };
	for (unsigned negative = 0; negative < 2; ++negative) {
		SStream OS;
		SStream_Init(&OS);
		OS.markup_stream = true;
		OS.prefixed_by_markup = true;
		hex64_hook_calls = 0;
		mem.vsnprintf = hex64_vsnprintf;
		CS_ASSERT_RET_VAL(cs_option(0, CS_OPT_MEM, (size_t)&mem) ==
					  CS_ERR_OK,
				  false);
		SStream_concat_hex64(&OS, UINT64_MAX, negative);
		mem.vsnprintf = vsnprintf;
		CS_ASSERT_RET_VAL(cs_option(0, CS_OPT_MEM, (size_t)&mem) ==
					  CS_ERR_OK,
				  false);
		CHECK_OS_EQUAL_RET_FALSE(OS, "custom>");
		CHECK_INT_EQUAL_RET_FALSE(OS.index, 7);
		CS_ASSERT_RET_VAL(hex64_hook_calls == 1, false);
		CS_ASSERT_RET_VAL(hex64_hook_value == UINT64_MAX, false);
		CS_ASSERT_RET_VAL(strcmp(hex64_hook_format,
					 negative ? "-0x%" PRIx64 :
						    "0x%" PRIx64) == 0,
				  false);
	}
	return true;
}

static bool test_dec64_formatting(void)
{
	printf("Test test_dec64_formatting\n");
	uint64_t values[3 * 20 + 6] = { 0,
					UINT32_MAX,
					(uint64_t)UINT32_MAX + 1,
					INT64_MAX,
					(uint64_t)INT64_MAX + 1,
					UINT64_MAX };
	size_t count = 6;
	for (uint64_t power = 1;; power *= 10) {
		values[count++] = power - 1;
		values[count++] = power;
		values[count++] = power + 1;
		if (power > UINT64_MAX / 10)
			break;
	}
	for (size_t v = 0; v < count; ++v) {
		for (unsigned negative = 0; negative < 2; ++negative) {
			for (unsigned flags = 0; flags < 16; ++flags) {
				for (size_t index = 0;
				     index < SSTREAM_BUF_LEN + 4; ++index) {
					SStream actual, reference;
					memset(&actual, 0x51, sizeof(actual));
					actual.index =
						index == SSTREAM_BUF_LEN + 3 ?
							SIZE_MAX :
							index;
					actual.is_closed = flags & 1;
					actual.markup_stream = flags & 2;
					actual.prefixed_by_markup = flags & 4;
					actual.unsigned_num = flags & 8;
					memcpy(&reference, &actual,
					       sizeof(actual));
					SStream_concat(&reference,
						       negative ? "-%" PRIu64 :
								  "%" PRIu64,
						       values[v]);
					SStream_concat_dec64(&actual, values[v],
							     negative);
					if (memcmp(&actual, &reference,
						   sizeof(actual))) {
						printf("Decimal append differs: value=%" PRIu64
						       " negative=%u flags=%u index=%zu\n",
						       values[v], negative,
						       flags, reference.index);
						return false;
					}
				}
			}
		}
	}
	return true;
}

static unsigned dec64_hook_calls;
static unsigned dec64_hook_behavior;
static uint64_t dec64_hook_value;
static char dec64_hook_format[32];

static int dec64_vsnprintf(char *str, size_t size, const char *fmt, va_list ap)
{
	++dec64_hook_calls;
	dec64_hook_value = va_arg(ap, uint64_t);
	snprintf(dec64_hook_format, sizeof(dec64_hook_format), "%s", fmt);
	memset(str, 0x5a, size);
	if (dec64_hook_behavior == 1)
		return -1;
	int written = snprintf(str, size, "custom");
	return dec64_hook_behavior == 2 ? written + 17 : written;
}

static bool test_dec64_custom_formatter(void)
{
	printf("Test test_dec64_custom_formatter\n");
	const cs_opt_mem saved = { cs_mem_malloc, cs_mem_calloc, cs_mem_realloc,
				   cs_mem_free, cs_vsnprintf };
	cs_opt_mem custom = saved;
	custom.vsnprintf = dec64_vsnprintf;
	for (unsigned behavior = 0; behavior < 3; ++behavior) {
		for (unsigned negative = 0; negative < 2; ++negative) {
			for (size_t remaining = 0; remaining < 24;
			     ++remaining) {
				SStream actual, reference;
				memset(&actual, 0x51, sizeof(actual));
				actual.index = SSTREAM_BUF_LEN - remaining - 1;
				actual.is_closed = false;
				actual.markup_stream = true;
				actual.prefixed_by_markup = true;
				actual.unsigned_num = false;
				memcpy(&reference, &actual, sizeof(actual));
				dec64_hook_calls = 0;
				dec64_hook_behavior = behavior;
				const char *format = negative ? "-%" PRIu64 :
								"%" PRIu64;
				if (cs_option(0, CS_OPT_MEM,
					      (uintptr_t)&custom) != CS_ERR_OK)
					return false;
				SStream_concat(&reference, format, UINT64_MAX);
				SStream_concat_dec64(&actual, UINT64_MAX,
						     negative);
				bool restored = cs_option(0, CS_OPT_MEM,
							  (uintptr_t)&saved) ==
						CS_ERR_OK;
				CS_ASSERT_RET_VAL(restored, false);
				CS_ASSERT_RET_VAL(memcmp(&actual, &reference,
							 sizeof(actual)) == 0,
						  false);
				CS_ASSERT_RET_VAL(dec64_hook_calls ==
							  (remaining ? 2 : 0),
						  false);
				if (remaining) {
					CS_ASSERT_RET_VAL(dec64_hook_value ==
								  UINT64_MAX,
							  false);
					CS_ASSERT_RET_VAL(
						strcmp(dec64_hook_format,
						       format) == 0,
						false);
				}
			}
		}
	}
	return true;
}

static cs_opt_mem formatter_switch_memory;
static unsigned formatter_switch_calls;
static cs_err formatter_switch_error;

static int switching_vsnprintf(char *str, size_t size, const char *fmt,
			       va_list ap)
{
	++formatter_switch_calls;
	formatter_switch_error =
		cs_option(0, CS_OPT_MEM, (uintptr_t)&formatter_switch_memory);
	memset(str, 0x5a, size);
	int written = vsnprintf(str, size, fmt, ap);
	/* Leave nonzero bytes after the first NUL and report a longer extent. */
	return written >= 0 && (size_t)written + 2 < size ? written + 2 :
							    written;
}

static bool check_formatter_switch(cs_mode mode, unsigned syntax, bool detail)
{
	const uint8_t bytes[] = { 0x83, 0xc0, 0x01 }; // add eax, 1
	const uint8_t *cursor = bytes;
	size_t remaining = sizeof(bytes);
	uint64_t address = 0x1000;
	csh handle = 0;
	cs_insn *instruction = NULL;
	const cs_opt_mem saved = { cs_mem_malloc, cs_mem_calloc, cs_mem_realloc,
				   cs_mem_free, cs_vsnprintf };
	bool result = false;
	if (cs_open(CS_ARCH_X86, mode, &handle) != CS_ERR_OK)
		goto cleanup;
	if (cs_option(handle, CS_OPT_SYNTAX, syntax) != CS_ERR_OK ||
	    cs_option(handle, CS_OPT_DETAIL, detail ? CS_OPT_ON : CS_OPT_OFF) !=
		    CS_ERR_OK)
		goto cleanup;
	instruction = cs_malloc(handle);
	if (!instruction)
		goto cleanup;
	memset(instruction->mnemonic, 0xa5, sizeof(instruction->mnemonic));
	memset(instruction->op_str, 0xa5, sizeof(instruction->op_str));
	formatter_switch_memory = saved;
	formatter_switch_memory.vsnprintf = vsnprintf;
	formatter_switch_calls = 0;
	formatter_switch_error = CS_ERR_OK;
	cs_opt_mem custom = saved;
	custom.vsnprintf = switching_vsnprintf;
	if (cs_option(0, CS_OPT_MEM, (uintptr_t)&custom) != CS_ERR_OK)
		goto cleanup;
	bool decoded = cs_disasm_iter(handle, &cursor, &remaining, &address,
				      instruction);
	const char expected_operands[sizeof(instruction->op_str)] = "eax, 1";
	const char expected_mnemonic[CS_MNEMONIC_SIZE] = "add";
	result = decoded && formatter_switch_calls > 0 &&
		 formatter_switch_error == CS_ERR_OK && remaining == 0 &&
		 cursor == bytes + sizeof(bytes) &&
		 address == 0x1000 + sizeof(bytes) &&
		 memcmp(instruction->mnemonic, expected_mnemonic,
			sizeof(expected_mnemonic)) == 0 &&
		 memcmp(instruction->op_str, expected_operands,
			sizeof(expected_operands)) == 0;

cleanup:
	result &= cs_option(0, CS_OPT_MEM, (uintptr_t)&saved) == CS_ERR_OK;
	if (instruction)
		cs_free(instruction, 1);
	if (handle)
		result &= cs_close(&handle) == CS_ERR_OK;
	return result;
}

static bool test_formatter_switch(void)
{
	printf("Test test_formatter_switch\n");
	if (!cs_support(CS_ARCH_X86))
		return true;
	const cs_mode modes[] = { CS_MODE_32, CS_MODE_64 };
	const unsigned syntaxes[] = { CS_OPT_SYNTAX_INTEL, CS_OPT_SYNTAX_MASM };
	for (size_t mode = 0; mode < ARR_SIZE(modes); ++mode)
		for (size_t syntax = 0; syntax < ARR_SIZE(syntaxes); ++syntax)
			for (unsigned detail = 0; detail < 2; ++detail)
				CS_ASSERT_RET_VAL(
					check_formatter_switch(modes[mode],
							       syntaxes[syntax],
							       detail != 0),
					false);
	return true;
}

static const char *finalizer_test_text;

static void finalizer_test_postprinter(csh handle, cs_insn *instruction,
				       SStream *stream, MCInst *mci)
{
	(void)handle;
	(void)instruction;
	(void)mci;
	strcpy(stream->buffer, finalizer_test_text);
	/* The generic finalizer must use the text, not a postprinter's index. */
	stream->index = SIZE_MAX;
}

static bool test_finalizer_mnemonic_limit(void)
{
	printf("Test test_finalizer_mnemonic_limit\n");
	if (!cs_support(CS_ARCH_X86))
		return true;
	static const struct {
		const char *text;
		char mnemonic[CS_MNEMONIC_SIZE];
		char operands[sizeof(((cs_insn *)0)->op_str)];
	} cases[] = {
		{ "", "", "" },
		{ "lock|add \t eax, 1", "lock add", "eax, 1" },
		{ "012345678901234567890123456789\top",
		  "012345678901234567890123456789", "op" },
		{ "0123456789012345678901234567890\tleft|right",
		  "0123456789012345678901234567890", "left|right" },
		{ "01234567890123456789012345678901\tleft|right",
		  "0123456789012345678901234567890", "left|right" },
		{ "0123456789012345678901234567890|more\t  left|right",
		  "0123456789012345678901234567890", "left|right" },
		{ "0123456789012345678901234567890|more",
		  "0123456789012345678901234567890", "" },
		{ " \t op", "", "op" },
	};
	csh handle = 0;
	cs_insn *instruction = NULL;
	bool result = false;
	if (cs_open(CS_ARCH_X86, CS_MODE_64, &handle) != CS_ERR_OK)
		goto cleanup;
	((cs_struct *)(uintptr_t)handle)->post_printer =
		finalizer_test_postprinter;
	instruction = cs_malloc(handle);
	if (!instruction)
		goto cleanup;
	for (size_t i = 0; i < ARR_SIZE(cases); ++i) {
		const uint8_t bytes[] = { 0x90 };
		const uint8_t *cursor = bytes;
		size_t remaining = sizeof(bytes);
		uint64_t address = 0x1000;
		finalizer_test_text = cases[i].text;
		memset(instruction->mnemonic, 0xa5,
		       sizeof(instruction->mnemonic));
		memset(instruction->op_str, 0xa5, sizeof(instruction->op_str));
		if (!cs_disasm_iter(handle, &cursor, &remaining, &address,
				    instruction) ||
		    memcmp(instruction->mnemonic, cases[i].mnemonic,
			   sizeof(instruction->mnemonic)) ||
		    memcmp(instruction->op_str, cases[i].operands,
			   sizeof(instruction->op_str)))
			goto cleanup;
	}
	result = true;
cleanup:
	if (instruction)
		cs_free(instruction, 1);
	if (handle)
		result &= cs_close(&handle) == CS_ERR_OK;
	return result;
}

static bool test_markup_os()
{
	printf("Test test_markup_os\n");

	SStream OS = { 0 };
	SStream_Init(&OS);
	SStream_concat0(&OS, "0");
	CHECK_OS_EQUAL_RET_FALSE(OS, "0");
	OS.markup_stream = true;
	printUInt64(&OS, 0);
	CHECK_OS_EQUAL_RET_FALSE(OS, "00");
	markup_OS(&OS, Markup_Immediate);
	printUInt64(&OS, 0);
	CHECK_OS_EQUAL_RET_FALSE(OS, "00<imm:0>");
	markup_OS(&OS, Markup_Memory);
	printUInt32(&OS, 0);
	CHECK_OS_EQUAL_RET_FALSE(OS, "00<imm:0><mem:0>");
	markup_OS(&OS, Markup_Target);
	printUInt32(&OS, 0);
	CHECK_OS_EQUAL_RET_FALSE(OS, "00<imm:0><mem:0><tar:0>");
	markup_OS(&OS, Markup_Register);
	SStream_concat0(&OS, "r19");
	CHECK_OS_EQUAL_RET_FALSE(OS, "00<imm:0><mem:0><tar:0><reg:r19>");
	return true;
}

bool test_printint8()
{
	printf("Test test_printint8\n");

	SStream OS = { 0 };
	SStream_Init(&OS);
	printInt8(&OS, HEX_THRESHOLD + 1);
	CHECK_OS_EQUAL_RET_FALSE(OS, "0xa");
	SStream_Flush(&OS, NULL);

	printInt8(&OS, HEX_THRESHOLD);
	CHECK_OS_EQUAL_RET_FALSE(OS, "9");
	SStream_Flush(&OS, NULL);

	printInt8(&OS, -(HEX_THRESHOLD + 1));
	CHECK_OS_EQUAL_RET_FALSE(OS, "-0xa");
	SStream_Flush(&OS, NULL);

	printInt8(&OS, -HEX_THRESHOLD);
	CHECK_OS_EQUAL_RET_FALSE(OS, "-9");
	SStream_Flush(&OS, NULL);

	printInt8(&OS, INT8_MAX);
	CHECK_OS_EQUAL_RET_FALSE(OS, "0x7f");
	SStream_Flush(&OS, NULL);

	printInt8(&OS, INT8_MIN);
	CHECK_OS_EQUAL_RET_FALSE(OS, "-0x80");
	SStream_Flush(&OS, NULL);
	return true;
}

bool test_printint16()
{
	printf("Test test_printint16\n");

	SStream OS = { 0 };
	SStream_Init(&OS);
	printInt16(&OS, HEX_THRESHOLD + 1);
	CHECK_OS_EQUAL_RET_FALSE(OS, "0xa");
	SStream_Flush(&OS, NULL);

	printInt16(&OS, HEX_THRESHOLD);
	CHECK_OS_EQUAL_RET_FALSE(OS, "9");
	SStream_Flush(&OS, NULL);

	printInt16(&OS, -(HEX_THRESHOLD + 1));
	CHECK_OS_EQUAL_RET_FALSE(OS, "-0xa");
	SStream_Flush(&OS, NULL);

	printInt16(&OS, -HEX_THRESHOLD);
	CHECK_OS_EQUAL_RET_FALSE(OS, "-9");
	SStream_Flush(&OS, NULL);

	printInt16(&OS, INT16_MAX);
	CHECK_OS_EQUAL_RET_FALSE(OS, "0x7fff");
	SStream_Flush(&OS, NULL);

	printInt16(&OS, INT16_MIN);
	CHECK_OS_EQUAL_RET_FALSE(OS, "-0x8000");
	SStream_Flush(&OS, NULL);
	return true;
}

/* Compare to the original format strings even at the truncation boundary.
 * A custom formatter must still see the 32-bit argument and conversion. */
static unsigned integer32_calls;
static char integer32_format[16];

static int integer32_hook(char *out, size_t size, const char *fmt, va_list ap)
{
	++integer32_calls;
	snprintf(integer32_format, sizeof(integer32_format), "%s", fmt);
	return vsnprintf(out, size, fmt, ap);
}

static bool test_integer32_appends(void)
{
	const int32_t values[] = { INT32_MIN, -10, -9, -1, 0, 9, 10, INT32_MAX };
	for (unsigned mode = 0; mode < 3; ++mode) {
		for (size_t i = 0; i < ARR_SIZE(values); ++i) {
			const int32_t v = values[i];
			const bool negative = !mode && v < 0;
			const uint32_t magnitude = negative ? 0u - (uint32_t)v :
							      (uint32_t)v;
			const bool hex = magnitude > HEX_THRESHOLD;
			const char *fmt =
				negative ? (hex ? "-0x%" PRIx32 : "-%" PRIu32) :
				hex	 ? "0x%" PRIx32 :
				mode	 ? "%" PRIu32 :
					   "%" PRId32;
			for (size_t room = 0; room <= 12; ++room) {
				for (unsigned markup = 0; markup < 2;
				     ++markup) {
					SStream actual = { 0 };
					actual.index =
						SSTREAM_BUF_LEN - 1 - room;
					memset(actual.buffer, 'x',
					       actual.index);
					actual.unsigned_num = mode == 1;
					actual.markup_stream = markup;
					actual.prefixed_by_markup = markup;
					SStream reference = actual;
					if (!mode && !negative && !hex)
						SStream_concat(&reference, fmt,
							       v);
					else
						SStream_concat(&reference, fmt,
							       magnitude);
					if (mode == 2)
						printUInt32(&actual,
							    (uint32_t)v);
					else
						printInt32(&actual, v);
					if (actual.index != reference.index ||
					    memcmp(actual.buffer,
						   reference.buffer,
						   sizeof(actual.buffer)))
						return false;
				}
			}
			cs_opt_mem mem = { malloc, calloc, realloc, free,
					   integer32_hook };
			SStream out = { 0 };
			out.unsigned_num = mode == 1;
			integer32_calls = 0;
			if (cs_option(0, CS_OPT_MEM, (uintptr_t)&mem) !=
			    CS_ERR_OK)
				return false;
			if (mode == 2)
				printUInt32(&out, (uint32_t)v);
			else
				printInt32(&out, v);
			mem.vsnprintf = saved_formatter;
			if (cs_option(0, CS_OPT_MEM, (uintptr_t)&mem) !=
				    CS_ERR_OK ||
			    integer32_calls != 1 ||
			    strcmp(integer32_format, fmt))
				return false;
		}
	}
	return true;
}

bool test_printint32()
{
	printf("Test test_printint32\n");

	SStream OS = { 0 };
	SStream_Init(&OS);
	printInt32(&OS, HEX_THRESHOLD + 1);
	CHECK_OS_EQUAL_RET_FALSE(OS, "0xa");
	SStream_Flush(&OS, NULL);

	printInt32(&OS, HEX_THRESHOLD);
	CHECK_OS_EQUAL_RET_FALSE(OS, "9");
	SStream_Flush(&OS, NULL);

	printInt32(&OS, -(HEX_THRESHOLD + 1));
	CHECK_OS_EQUAL_RET_FALSE(OS, "-0xa");
	SStream_Flush(&OS, NULL);

	printInt32(&OS, -HEX_THRESHOLD);
	CHECK_OS_EQUAL_RET_FALSE(OS, "-9");
	SStream_Flush(&OS, NULL);

	printInt32(&OS, INT32_MAX);
	CHECK_OS_EQUAL_RET_FALSE(OS, "0x7fffffff");
	SStream_Flush(&OS, NULL);

	printInt32(&OS, INT32_MIN);
	CHECK_OS_EQUAL_RET_FALSE(OS, "-0x80000000");
	SStream_Flush(&OS, NULL);
	return true;
}

bool test_printint64()
{
	printf("Test test_printint64\n");

	SStream OS = { 0 };
	SStream_Init(&OS);
	printInt64(&OS, HEX_THRESHOLD + 1);
	CHECK_OS_EQUAL_RET_FALSE(OS, "0xa");
	SStream_Flush(&OS, NULL);

	printInt64(&OS, HEX_THRESHOLD);
	CHECK_OS_EQUAL_RET_FALSE(OS, "9");
	SStream_Flush(&OS, NULL);

	printInt64(&OS, -(HEX_THRESHOLD + 1));
	CHECK_OS_EQUAL_RET_FALSE(OS, "-0xa");
	SStream_Flush(&OS, NULL);

	printInt64(&OS, -HEX_THRESHOLD);
	CHECK_OS_EQUAL_RET_FALSE(OS, "-9");
	SStream_Flush(&OS, NULL);

	printInt64(&OS, INT64_MAX);
	CHECK_OS_EQUAL_RET_FALSE(OS, "0x7fffffffffffffff");
	SStream_Flush(&OS, NULL);

	printInt64(&OS, INT64_MIN);
	CHECK_OS_EQUAL_RET_FALSE(OS, "-0x8000000000000000");
	SStream_Flush(&OS, NULL);
	return true;
}

bool test_printint32_bang()
{
	printf("Test test_printint32Bang\n");

	SStream OS = { 0 };
	SStream_Init(&OS);
	printInt32Bang(&OS, HEX_THRESHOLD + 1);
	CHECK_OS_EQUAL_RET_FALSE(OS, "#0xa");
	SStream_Flush(&OS, NULL);

	printInt32Bang(&OS, HEX_THRESHOLD);
	CHECK_OS_EQUAL_RET_FALSE(OS, "#9");
	SStream_Flush(&OS, NULL);

	printInt32Bang(&OS, -(HEX_THRESHOLD + 1));
	CHECK_OS_EQUAL_RET_FALSE(OS, "#-0xa");
	SStream_Flush(&OS, NULL);

	printInt32Bang(&OS, -HEX_THRESHOLD);
	CHECK_OS_EQUAL_RET_FALSE(OS, "#-9");
	SStream_Flush(&OS, NULL);

	printInt32Bang(&OS, INT32_MAX);
	CHECK_OS_EQUAL_RET_FALSE(OS, "#0x7fffffff");
	SStream_Flush(&OS, NULL);

	printInt32Bang(&OS, INT32_MIN);
	CHECK_OS_EQUAL_RET_FALSE(OS, "#-0x80000000");
	SStream_Flush(&OS, NULL);
	return true;
}

bool test_printint64_bang()
{
	printf("Test test_printint64Bang\n");

	SStream OS = { 0 };
	SStream_Init(&OS);
	printInt64Bang(&OS, HEX_THRESHOLD + 1);
	CHECK_OS_EQUAL_RET_FALSE(OS, "#0xa");
	SStream_Flush(&OS, NULL);

	printInt64Bang(&OS, HEX_THRESHOLD);
	CHECK_OS_EQUAL_RET_FALSE(OS, "#9");
	SStream_Flush(&OS, NULL);

	printInt64Bang(&OS, -(HEX_THRESHOLD + 1));
	CHECK_OS_EQUAL_RET_FALSE(OS, "#-0xa");
	SStream_Flush(&OS, NULL);

	printInt64Bang(&OS, -HEX_THRESHOLD);
	CHECK_OS_EQUAL_RET_FALSE(OS, "#-9");
	SStream_Flush(&OS, NULL);

	printInt64Bang(&OS, INT64_MAX);
	CHECK_OS_EQUAL_RET_FALSE(OS, "#0x7fffffffffffffff");
	SStream_Flush(&OS, NULL);

	printInt64Bang(&OS, INT64_MIN);
	CHECK_OS_EQUAL_RET_FALSE(OS, "#-0x8000000000000000");
	SStream_Flush(&OS, NULL);
	return true;
}

bool test_printuint16()
{
	printf("Test test_printuint16\n");

	SStream OS = { 0 };
	SStream_Init(&OS);
	printUInt16(&OS, HEX_THRESHOLD + 1);
	CHECK_OS_EQUAL_RET_FALSE(OS, "0xa");
	SStream_Flush(&OS, NULL);

	printUInt16(&OS, HEX_THRESHOLD);
	CHECK_OS_EQUAL_RET_FALSE(OS, "9");
	SStream_Flush(&OS, NULL);

	printUInt16(&OS, UINT16_MAX);
	CHECK_OS_EQUAL_RET_FALSE(OS, "0xffff");
	SStream_Flush(&OS, NULL);
	return true;
}

bool test_printuint8()
{
	printf("Test test_printuint8\n");

	SStream OS = { 0 };
	SStream_Init(&OS);
	printUInt8(&OS, HEX_THRESHOLD + 1);
	CHECK_OS_EQUAL_RET_FALSE(OS, "0xa");
	SStream_Flush(&OS, NULL);

	printUInt8(&OS, HEX_THRESHOLD);
	CHECK_OS_EQUAL_RET_FALSE(OS, "9");
	SStream_Flush(&OS, NULL);

	printUInt8(&OS, UINT8_MAX);
	CHECK_OS_EQUAL_RET_FALSE(OS, "0xff");
	SStream_Flush(&OS, NULL);
	return true;
}

bool test_printuint32_bang()
{
	printf("Test test_printuint32Bang\n");

	SStream OS = { 0 };
	SStream_Init(&OS);
	printUInt32Bang(&OS, HEX_THRESHOLD + 1);
	CHECK_OS_EQUAL_RET_FALSE(OS, "#0xa");
	SStream_Flush(&OS, NULL);

	printUInt32Bang(&OS, HEX_THRESHOLD);
	CHECK_OS_EQUAL_RET_FALSE(OS, "#9");
	SStream_Flush(&OS, NULL);

	printUInt32Bang(&OS, UINT32_MAX);
	CHECK_OS_EQUAL_RET_FALSE(OS, "#0xffffffff");
	SStream_Flush(&OS, NULL);
	return true;
}

bool test_printuint64_bang()
{
	printf("Test test_printuint64Bang\n");

	SStream OS = { 0 };
	SStream_Init(&OS);
	printUInt64Bang(&OS, HEX_THRESHOLD + 1);
	CHECK_OS_EQUAL_RET_FALSE(OS, "#0xa");
	SStream_Flush(&OS, NULL);

	printUInt64Bang(&OS, HEX_THRESHOLD);
	CHECK_OS_EQUAL_RET_FALSE(OS, "#9");
	SStream_Flush(&OS, NULL);

	printUInt64Bang(&OS, UINT64_MAX);
	CHECK_OS_EQUAL_RET_FALSE(OS, "#0xffffffffffffffff");
	SStream_Flush(&OS, NULL);
	return true;
}

static int trim_reported_length;

static int report_trim_length(char *out, size_t size, const char *fmt,
			      va_list args)
{
	vsnprintf(out, size, fmt, args);
	return trim_reported_length;
}

bool test_trimls()
{
	printf("Test test_trimls\n");

	SStream OS = { 0 };
	SStream_Init(&OS);
	SStream_concat0(&OS, "AAA");
	SStream_trimls(&OS);
	CHECK_OS_EQUAL_RET_FALSE(OS, "AAA");
	SStream_Flush(&OS, NULL);

	SStream_concat0(&OS, "\t AAA");
	SStream_trimls(&OS);
	CHECK_OS_EQUAL_RET_FALSE(OS, "AAA");

	// Don't remove middle tabs and spaces
	SStream_concat0(&OS, "\t AAA");
	SStream_trimls(&OS);
	CHECK_OS_EQUAL_RET_FALSE(OS, "AAA\t AAA");
	SStream_Flush(&OS, NULL);

	// Test do nothing
	SStream_trimls(&OS);
	CHECK_OS_EQUAL_RET_FALSE(OS, "");

	// Everywhere tabs
	memset(OS.buffer, '\t', sizeof(OS.buffer) - 1);
	OS.buffer[sizeof(OS.buffer) - 1] = '\0';
	OS.index = sizeof(OS.buffer) - 1;
	SStream_trimls(&OS);
	CHECK_OS_EQUAL_RET_FALSE(OS, "");
	CHECK_INT_EQUAL_RET_FALSE(OS.index, 0);

	// Preserve the visible suffix for underestimated counts, and keep a
	// longer reported position for custom writers that use it to append.
	for (trim_reported_length = 0; trim_reported_length <= 7;
	     ++trim_reported_length) {
		SStream_Init(&OS);
		cs_vsnprintf_t saved = cs_vsnprintf;
		cs_vsnprintf = report_trim_length;
		SStream_concat(&OS, "%s", " \tadd");
		cs_vsnprintf = saved;
		SStream_trimls(&OS);
		int expected = trim_reported_length <= 5 ?
					  3 :
					  trim_reported_length - 2;
		CHECK_OS_EQUAL_RET_FALSE(OS, "add");
		CHECK_INT_EQUAL_RET_FALSE(OS.index, expected);
		SStream_concat1(&OS, 'q');
		if (OS.buffer[expected] != 'q')
			return false;
		CHECK_INT_EQUAL_RET_FALSE(OS.index, expected + 1);
	}
	return true;
}

bool test_stream_unsigned_imm()
{
	printf("Test test_stream_unsigned_imm\n");

	SStream OS = { 0 };
	SStream_Init(&OS);

	OS.unsigned_num = true;
	printInt8(&OS, -1);
	CHECK_OS_EQUAL_RET_FALSE(OS, "0xff");
	SStream_Flush(&OS, NULL);

	OS.unsigned_num = true;
	printInt16(&OS, -1);
	CHECK_OS_EQUAL_RET_FALSE(OS, "0xffff");
	SStream_Flush(&OS, NULL);

	OS.unsigned_num = true;
	printInt32(&OS, -1);
	CHECK_OS_EQUAL_RET_FALSE(OS, "0xffffffff");
	SStream_Flush(&OS, NULL);

	OS.unsigned_num = true;
	printInt32Bang(&OS, -1);
	CHECK_OS_EQUAL_RET_FALSE(OS, "#0xffffffff");
	SStream_Flush(&OS, NULL);

	OS.unsigned_num = true;
	printInt64(&OS, -1);
	CHECK_OS_EQUAL_RET_FALSE(OS, "0xffffffffffffffff");
	SStream_Flush(&OS, NULL);

	OS.unsigned_num = true;
	printInt64Bang(&OS, -1);
	CHECK_OS_EQUAL_RET_FALSE(OS, "#0xffffffffffffffff");
	SStream_Flush(&OS, NULL);
	return true;
}

bool test_copy_mnem_opstr()
{
	printf("Test test_copy_mnem_opstr\n");

	SStream OS = { 0 };
	SStream_Init(&OS);
	SStream_concat0(&OS, "AAA\tBBBB");

	char mnem_1[1] = { 0 };
	char opstr_1[1] = { 0 };
	SStream_extract_mnem_opstr(&OS, mnem_1, sizeof(mnem_1), opstr_1,
				   sizeof(opstr_1));
	CHECK_STR_EQUAL_RET_FALSE(mnem_1, "");
	CHECK_STR_EQUAL_RET_FALSE(opstr_1, "");

	char mnem_3[3] = { 0 };
	char opstr_3[3] = { 0 };
	SStream_extract_mnem_opstr(&OS, mnem_3, sizeof(mnem_3), opstr_3,
				   sizeof(opstr_3));
	CHECK_STR_EQUAL_RET_FALSE(mnem_3, "AA");
	CHECK_STR_EQUAL_RET_FALSE(opstr_3, "BB");

	char mnem_4[4] = { 0 };
	char opstr_4[4] = { 0 };
	SStream_extract_mnem_opstr(&OS, mnem_4, sizeof(mnem_4), opstr_4,
				   sizeof(opstr_4));
	CHECK_STR_EQUAL_RET_FALSE(mnem_4, "AAA");
	CHECK_STR_EQUAL_RET_FALSE(opstr_4, "BBB");

	char mnem_5[5] = { 0 };
	char opstr_5[5] = { 0 };
	SStream_extract_mnem_opstr(&OS, mnem_5, sizeof(mnem_5), opstr_5,
				   sizeof(opstr_5));
	CHECK_STR_EQUAL_RET_FALSE(mnem_5, "AAA");
	CHECK_STR_EQUAL_RET_FALSE(opstr_5, "BBBB");

	// No mnemonic
	char mnem_9[9] = { 0 };
	char opstr_9[9] = { 0 };
	SStream_Flush(&OS, NULL);
	SStream_concat0(&OS, " AAA\tBBBB");
	SStream_extract_mnem_opstr(&OS, mnem_9, sizeof(mnem_9), opstr_9,
				   sizeof(opstr_9));
	CHECK_STR_EQUAL_RET_FALSE(mnem_9, "");
	CHECK_STR_EQUAL_RET_FALSE(opstr_9, "AAA\tBBBB");

	// No opstr
	char mnem_6[6] = { 0 };
	char opstr_6[6] = { 0 };
	SStream_Flush(&OS, NULL);
	SStream_concat0(&OS, "AAA  \t");
	SStream_extract_mnem_opstr(&OS, mnem_6, sizeof(mnem_6), opstr_6,
				   sizeof(opstr_6));
	CHECK_STR_EQUAL_RET_FALSE(mnem_6, "AAA");
	CHECK_STR_EQUAL_RET_FALSE(opstr_6, "");

	return true;
}

bool test_replc()
{
	printf("Test test_replc\n");

	SStream OS = { 0 };
	SStream_Init(&OS);
	char cmp_buf[SSTREAM_BUF_LEN] = { 0 };
	memset(cmp_buf, 'A', sizeof(cmp_buf) - 1);
	cmp_buf[100] = 'C';
	SStream_concat0(&OS, cmp_buf);

	cmp_buf[0] = 'B';
	const char *next = SStream_replc(&OS, 'A', 'B');
	CHECK_PTR_EQUAL_RET_FALSE(SStream_rbuf(&OS) + 1, next);
	CHECK_OS_EQUAL_RET_FALSE(OS, cmp_buf);

	cmp_buf[1] = 'B';
	next = SStream_replc(&OS, 'A', 'B');
	CHECK_PTR_EQUAL_RET_FALSE(SStream_rbuf(&OS) + 2, next);
	CHECK_OS_EQUAL_RET_FALSE(OS, cmp_buf);

	cmp_buf[100] = 'A'; // Replace the C from before
	next = SStream_replc(&OS, 'C', 'A');
	CHECK_PTR_EQUAL_RET_FALSE(SStream_rbuf(&OS) + 101, next);
	CHECK_OS_EQUAL_RET_FALSE(OS, cmp_buf);

	// X doesn't exist
	next = SStream_replc(&OS, 'X', 'A');
	CHECK_NULL_RET_FALSE(next);

	// Replacing \0 byte is forbidden.
	next = SStream_replc(&OS, '\0', 'A');
	CHECK_NULL_RET_FALSE(next);

	// But replacing any \0 byte is allowed.
	SStream_Flush(&OS, NULL);
	next = SStream_replc(&OS, '\0', 'A');
	CHECK_PTR_EQUAL_RET_FALSE(SStream_rbuf(&OS) + 1, next);
	CHECK_OS_EQUAL_RET_FALSE(OS, "A");

	return true;
}

static bool test_replc_str_edges(void)
{
	printf("Test test_replc_str_edges\n");
	SStream OS;
	SStream_Init(&OS);
	SStream_concat0(&OS, "ABCD");
	SStream_replc_str(&OS, 'B', "");
	CHECK_OS_EQUAL_RET_FALSE(OS, "ACD");
	CHECK_INT_EQUAL_RET_FALSE(OS.index, 3);

	SStream_Init(&OS);
	SStream_concat0(&OS, "ABCD");
	SStream_replc(&OS, 'B', '\0');
	SStream_replc_str(&OS, '\0', "X");
	CHECK_OS_EQUAL_RET_FALSE(OS, "AX");
	CHECK_INT_EQUAL_RET_FALSE(OS.index, 2);

	SStream_Init(&OS);
	SStream_concat0(&OS, "ABCDEFG");
	SStream_replc_str(&OS, 'A', OS.buffer + 4);
	CHECK_OS_EQUAL_RET_FALSE(OS, "EFGBCDEFG");
	CHECK_INT_EQUAL_RET_FALSE(OS.index, 9);

	char almost_full[SSTREAM_BUF_LEN] = { 0 };
	memset(almost_full, 'A', SSTREAM_BUF_LEN - 2);
	SStream_Init(&OS);
	SStream_concat0(&OS, almost_full);
	SStream_replc_str(&OS, '\0', "XY");
	CHECK_OS_EQUAL_RET_FALSE(OS, almost_full);
	CHECK_INT_EQUAL_RET_FALSE(OS.index, SSTREAM_BUF_LEN - 2);
	SStream_replc_str(&OS, '\0', "X");
	almost_full[SSTREAM_BUF_LEN - 2] = 'X';
	CHECK_OS_EQUAL_RET_FALSE(OS, almost_full);
	CHECK_INT_EQUAL_RET_FALSE(OS.index, SSTREAM_BUF_LEN - 1);
	return true;
}

bool test_replc_str()
{
	printf("Test test_replc_str\n");

	SStream OS = { 0 };
	SStream_Init(&OS);

	SStream_replc_str(&OS, 'A', "REPLACED");
	CHECK_OS_EQUAL_RET_FALSE(OS, "");
	CHECK_INT_EQUAL_RET_FALSE(OS.index, 0);

	SStream_replc_str(&OS, '\0', "REPLACED");
	CHECK_OS_EQUAL_RET_FALSE(OS, "REPLACED");
	CHECK_INT_EQUAL_RET_FALSE(OS.index, 8);

	SStream_Flush(&OS, NULL);
	SStream_concat0(&OS, "\tA--X");
	SStream_replc_str(&OS, 'A', "REPLACED");
	CHECK_OS_EQUAL_RET_FALSE(OS, "\tREPLACED--X");
	CHECK_INT_EQUAL_RET_FALSE(OS.index, 12);
	SStream_replc_str(&OS, 'X', "REPLACED");
	CHECK_OS_EQUAL_RET_FALSE(OS, "\tREPLACED--REPLACED");
	CHECK_INT_EQUAL_RET_FALSE(OS.index, 19);

	/// Too big strings are ignored.
	char repl[SSTREAM_BUF_LEN] = { 0 };
	memset(repl, 'A', sizeof(repl) - 1);
	SStream_Flush(&OS, NULL);
	SStream_concat0(&OS, "\tA--");
	SStream_replc_str(&OS, 'A', repl);
	CHECK_OS_EQUAL_RET_FALSE(OS, "\tA--");
	CHECK_INT_EQUAL_RET_FALSE(OS.index, 4);

	/// Last null byte is not replaced.
	memset(repl, 'A', sizeof(repl) - 1);
	SStream_Flush(&OS, NULL);
	SStream_concat0(&OS, repl);
	SStream_replc_str(&OS, '\0', repl);
	CHECK_OS_EQUAL_RET_FALSE(OS, repl);
	CHECK_INT_EQUAL_RET_FALSE(OS.index, 511);

	/// Last char is replaced.
	memset(repl, 'A', sizeof(repl) - 1);
	repl[sizeof(repl) - 2] = 'X';
	SStream_Flush(&OS, NULL);
	SStream_concat0(&OS, repl);
	SStream_replc_str(&OS, 'X', "Y");
	repl[sizeof(repl) - 2] = 'Y';
	CHECK_OS_EQUAL_RET_FALSE(OS, repl);
	CHECK_INT_EQUAL_RET_FALSE(OS.index, 511);

	// Possible overflow
	char too_long[SSTREAM_BUF_LEN + 10] = { 0 };
	memset(too_long, 'A', sizeof(too_long) - 1);
	SStream_Flush(&OS, NULL);
	SStream_concat0(&OS, "\tA--");
	SStream_replc_str(&OS, 'A', too_long);
	CHECK_OS_EQUAL_RET_FALSE(OS, "\tA--");
	CHECK_INT_EQUAL_RET_FALSE(OS.index, 4);

	return true;
}

bool test_printfFloat()
{
	printf("Test test_printfFloat\n");

	SStream OS = { 0 };
	SStream_Init(&OS);

	printfFloat(&OS, "%f", 1.5f);
	CHECK_OS_EQUAL_RET_FALSE(OS, "1.500000");
	SStream_Flush(&OS, NULL);

	printfFloat(&OS, "%.2f", 1.5f);
	CHECK_OS_EQUAL_RET_FALSE(OS, "1.50");
	SStream_Flush(&OS, NULL);

	printfFloat(&OS, "%+.2f", -2.25f);
	CHECK_OS_EQUAL_RET_FALSE(OS, "-2.25");
	SStream_Flush(&OS, NULL);

	printfFloat(&OS, "%e", 0.0f);
	CHECK_OS_EQUAL_RET_FALSE(OS, "0.000000e+00");
	SStream_Flush(&OS, NULL);

	printfFloat(&OS, "%f", NAN);
	CHECK_OS_EQUALS_ANY_RET_FALSE(OS, "nan", "NaN", "NAN", "nan(ind)",
				      "NaN(ind)", "NAN(ind)");
	SStream_Flush(&OS, NULL);

	printfFloat(&OS, "%f", INFINITY);
	CHECK_OS_EQUALS_ANY_RET_FALSE(OS, "inf", "Inf", "INF", "infinity",
				      "Infinity", "INFINITY");
	SStream_Flush(&OS, NULL);

	printfFloat(&OS, "%f", -INFINITY);
	CHECK_OS_EQUALS_ANY_RET_FALSE(OS, "-inf", "-Inf", "-INF", "-infinity",
				      "-Infinity", "-INFINITY");
	SStream_Flush(&OS, NULL);

	return true;
}

static unsigned evil_vsnprintf_calls;

static int evil_vsnprintf(char *str, size_t size, const char *fmt, va_list ap)
{
	++evil_vsnprintf_calls;
	(void)str;
	(void)size;
	(void)fmt;
	(void)ap;
	return -1; // forces index underflow
}

/// Possible underflow of SStream.index and subsequent OOB reads/writes.
/// Reported by Finder16.
bool test_underflow_in_sstream(void)
{
	cs_opt_mem mem = { .malloc = malloc,
			   .calloc = calloc,
			   .realloc = realloc,
			   .free = free,
			   .vsnprintf = evil_vsnprintf };
	CS_ASSERT_RET_VAL(cs_option(0, CS_OPT_MEM, (size_t)&mem) == CS_ERR_OK,
			  false);

	SStream OS;
	SStream_Init(&OS);
	SStream_concat(&OS, "%s", "AAAA"); // index += -1
	SStream_concat_hex64(&OS, UINT64_MAX, false);
	SStream_concat_hex64(&OS, UINT64_MAX, true);
	SStream_concat1(&OS, 'B'); // writes before buffer => crash/ASan hit
	CHECK_OS_EQUAL_RET_FALSE(OS, "B");
	CHECK_INT_EQUAL_RET_FALSE(OS.index, 1);
	return true;
}

static bool test_diet_appends(void)
{
	cs_opt_mem mem = { .malloc = malloc,
			   .calloc = calloc,
			   .realloc = realloc,
			   .free = free,
			   .vsnprintf = evil_vsnprintf };
	CS_ASSERT_RET_VAL(cs_option(0, CS_OPT_MEM, (size_t)&mem) == CS_ERR_OK,
			  false);
	evil_vsnprintf_calls = 0;
	for (unsigned prefix = 0; prefix < 2; ++prefix) {
		SStream OS;
		SStream_Init(&OS);
		if (prefix) {
			memcpy(OS.buffer, "prefix", 7);
			OS.index = 6;
		}
		SStream_concat0(&OS, "text");
		SStream_concat0_n(&OS, "text", 4);
		SStream_concat0_small(&OS, "text", 4);
		SStream_concat0_substr(&OS, "text suffix", 4);
		SStream_concat1(&OS, 'x');
		SStream_concat(&OS, "%s", "text");
		SStream_concat_hex64(&OS, UINT64_MAX, true);
		SStream_concat_dec64(&OS, UINT64_MAX, true);
		SStream_concat_dec64(&OS, 0, false);
		printInt64(&OS, INT64_MIN);
		printUInt64Bang(&OS, UINT64_MAX);
		printfFloat(&OS, "%f", 1.5);
		CHECK_OS_EQUAL_RET_FALSE(OS, prefix ? "prefix" : "");
		CS_ASSERT_RET_VAL(OS.index == (prefix ? 6 : 0), false);
	}
	mem.vsnprintf = vsnprintf;
	CS_ASSERT_RET_VAL(cs_option(0, CS_OPT_MEM, (size_t)&mem) == CS_ERR_OK,
			  false);
	CS_ASSERT_RET_VAL(evil_vsnprintf_calls == 0, false);
	return true;
}

int main()
{
	saved_formatter = cs_vsnprintf ? cs_vsnprintf : vsnprintf;
	bool result = test_concat2_appends();
	if (cs_support(CS_SUPPORT_DIET))
		return result && test_diet_appends() ? 0 : -1;
	result &= test_markup_os();
	result &= test_markup_text();
	result &= test_overflow_check();
	result &= test_truncating_appends();
	result &= test_aliased_appends();
	result &= test_constant_appends();
	result &= test_known_length_appends();
	result &= test_substr_appends();
	result &= test_substr_allocator_hooks();
	result &= test_hex64_formatting();
	result &= test_hex64_custom_formatter();
	result &= test_formatter_switch();
	result &= test_finalizer_mnemonic_limit();
	result &= test_dec64_formatting();
	result &= test_dec64_custom_formatter();
	result &= test_printint8();
	result &= test_printint16();
	result &= test_integer32_appends();
	result &= test_printint32();
	result &= test_printint64();
	result &= test_printint32_bang();
	result &= test_printint64_bang();
	result &= test_printuint8();
	result &= test_printuint16();
	result &= test_printuint32_bang();
	result &= test_printuint64_bang();
	result &= test_stream_unsigned_imm();
	result &= test_replc();
	result &= test_replc_str();
	result &= test_replc_str_edges();
	result &= test_printfFloat();
	result &= test_copy_mnem_opstr();
	result &= test_trimls();
	result &= test_underflow_in_sstream();
	if (result) {
		printf("All tests passed.\n");
	} else {
		printf("Some tests failed.\n");
	}
	return result ? 0 : -1;
}
