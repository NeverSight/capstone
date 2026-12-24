/* Capstone Disassembly Engine */
/* By Nguyen Anh Quynh <aquynh@gmail.com>, 2013-2019 */

#include <stdarg.h>
#if defined(CAPSTONE_HAS_OSXKERNEL)
#include <Availability.h>
#include <libkern/libkern.h>
#include <i386/limits.h>
#else
#include <stdio.h>
#include <limits.h>
#endif
#include <string.h>

#include <capstone/platform.h>

#include "SStream.h"
#include "cs_priv.h"
#include "utils.h"

#ifndef CAPSTONE_DIET
static size_t SStream_remaining(SStream *ss)
{
	assert(ss);
	if (ss->index >= SSTREAM_BUF_LEN) {
		ss->index = SSTREAM_BUF_LEN - 1;
		ss->buffer[ss->index] = '\0';
		return 0;
	}
	return SSTREAM_BUF_LEN - ss->index - 1;
}

static void SStream_concat_raw(SStream *ss, const char *s, size_t len)
{
	size_t remaining = SStream_remaining(ss);
	if (len > remaining) {
		len = remaining;
	}
	if (len > 0) {
		memcpy(ss->buffer + ss->index, s, len);
		ss->index += len;
	}
	ss->buffer[ss->index] = '\0';
}

static void SStream_concat1_raw(SStream *ss, char c)
{
	if (SStream_remaining(ss) == 0) {
		return;
	}
	ss->buffer[ss->index] = c;
	ss->index++;
	ss->buffer[ss->index] = '\0';
}

static void SStream_close_markup(SStream *ss)
{
	if (ss->markup_stream && ss->prefixed_by_markup) {
		SStream_concat1_raw(ss, '>');
	}
}
#endif

void SStream_Init(SStream *ss)
{
	assert(ss);
	ss->index = 0;
	memset(ss->buffer, 0, sizeof(ss->buffer));
	ss->is_closed = false;
	ss->markup_stream = false;
	ss->prefixed_by_markup = false;
	ss->unsigned_num = false;
}

void SStream_opt_unum(SStream *ss, bool print_unsigned_numbers)
{
	assert(ss);
	ss->unsigned_num = print_unsigned_numbers;
}

/// Returns the a pointer to the internal string buffer of the stream.
/// For reading only.
const char *SStream_rbuf(const SStream *ss)
{
	assert(ss);
	return ss->buffer;
}

/// Searches in the stream for the first (from the left) occurrence of @elem and replaces
/// it with @repl. It returns the pointer *after* the replaced character
/// or NULL if no character was replaced.
///
/// It will never replace the final \0 byte in the stream buffer.
const char *SStream_replc(const SStream *ss, char elem, char repl)
{
	assert(ss);
	char *found = strchr(ss->buffer, elem);
	if (!found || found == ss->buffer + (SSTREAM_BUF_LEN - 1)) {
		return NULL;
	}
	*found = repl;
	found++;
	return found;
}

/// Searches in the stream for the first (from the left) occurrence of @chr and replaces
/// it with @rstr.
/// Replacing '\0' appends the string. If the result does not fit, the stream is
/// unchanged. The replacement may refer to the stream's buffer.
void SStream_replc_str(SStream *ss, char chr, const char *rstr)
{
	assert(ss && rstr);
	char *found = strchr(ss->buffer, chr);
	if (!found || found == ss->buffer + (SSTREAM_BUF_LEN - 1)) {
		return;
	}
	size_t buf_str_len = strlen(ss->buffer);
	size_t prefix_len = (size_t)(found - ss->buffer);
	size_t removed = *found != '\0';
	size_t repl_len = strlen(rstr);
	size_t kept_len = buf_str_len - removed;
	if (repl_len > SSTREAM_BUF_LEN - 1 - kept_len) {
		return;
	}

	// The suffix move may overwrite a replacement borrowed from this stream.
	char saved[SSTREAM_BUF_LEN];
	if ((uintptr_t)rstr - (uintptr_t)ss->buffer < sizeof(ss->buffer)) {
		memcpy(saved, rstr, repl_len);
		rstr = saved;
	}
	size_t post_len = buf_str_len - prefix_len - removed;
	memmove(found + repl_len, found + removed, post_len + 1);
	memcpy(found, rstr, repl_len);
	ss->index = kept_len + repl_len;
}

#ifdef CAPSTONE_MIXED_STREAM_FAST_TRIM
__attribute__((minsize, noinline))
static void trimLeadingSpace(SStream *ss)
{
	size_t buf_off = 1;
	/// Remove leading spaces
	while (ss->buffer[buf_off] == ' ' || ss->buffer[buf_off] == '\t') {
		buf_off++;
	}
	size_t index = ss->index;
	/* An index inside the removed prefix always points to a non-NUL
	 * byte. Keep a larger index for a formatter's reported count. */
	if (index < sizeof(ss->buffer) && ss->buffer[index]) {
		size_t written = buf_off + strlen(ss->buffer + buf_off);
		if (index < written)
			index = written;
	}
	memmove(ss->buffer, ss->buffer + buf_off, sizeof(ss->buffer) - buf_off);
	ss->index = index - buf_off;
}

/// Removes the space characters '\t' and ' ' from the beginning of the stream buffer.
void SStream_trimls(SStream *ss)
{
	assert(ss);
	if (ss->buffer[0] == ' ' || ss->buffer[0] == '\t')
		trimLeadingSpace(ss);
}
#else
/// Removes the space characters '\t' and ' ' from the beginning of the stream buffer.
void SStream_trimls(SStream *ss)
{
	assert(ss);
	size_t buf_off = 0;
	/// Remove leading spaces
	while (ss->buffer[buf_off] == ' ' || ss->buffer[buf_off] == '\t') {
		buf_off++;
	}
	if (buf_off > 0) {
		// Keep an overreported cursor, but do not let an underreported
		// count move the next write into the visible suffix.
		if (ss->index < buf_off ||
		    (ss->index < sizeof(ss->buffer) && ss->buffer[ss->index])) {
			size_t written = buf_off + strlen(ss->buffer + buf_off);
			if (ss->index < written)
				ss->index = written;
		}
		memmove(ss->buffer, ss->buffer + buf_off,
			SSTREAM_BUF_LEN - buf_off);
		ss->index -= buf_off;
	}
}
#endif

/// Extract the mnemonic to @mnem_buf and the operand string into @op_str_buf from the stream buffer.
/// The mnemonic is everything up until the first ' ' or '\t' character.
/// The operand string is everything after the first ' ' or '\t' sequence.
void SStream_extract_mnem_opstr(const SStream *ss, char *mnem_buf,
				size_t mnem_buf_size, char *op_str_buf,
				size_t op_str_buf_size)
{
	assert(ss && mnem_buf && mnem_buf_size > 0 && op_str_buf &&
	       op_str_buf_size > 0);
	size_t off = 0;
	// Copy all non space chars to as mnemonic.
	while (ss->buffer[off] && ss->buffer[off] != ' ' &&
	       ss->buffer[off] != '\t') {
		if (off < mnem_buf_size - 1) {
			// Only copy if there is space left.
			mnem_buf[off] = ss->buffer[off];
		}
		off++;
	}
	if (!ss->buffer[off]) {
		return;
	}

	// Iterate until next non space char.
	do {
		off++;
	} while (ss->buffer[off] &&
		 (ss->buffer[off] == ' ' || ss->buffer[off] == '\t'));

	if (!ss->buffer[off]) {
		return;
	}

	// Copy all follow up characters as op_str
	const char *ss_op_str = ss->buffer + off;
	off = 0;
	while (ss_op_str[off] && off < op_str_buf_size - 1) {
		op_str_buf[off] = ss_op_str[off];
		off++;
	}
}

/// Empty the stream @ss to given @file (stdin/stderr).
/// @file can be NULL. Then the buffer content is not emitted.
void SStream_Flush(SStream *ss, FILE *file)
{
	assert(ss);
	if (file) {
		fprintf(file, "%s\n", ss->buffer);
	}
	SStream_Init(ss);
}

/**
 * Open the output stream. Every write attempt is accepted again.
 */
void SStream_Open(SStream *ss)
{
	assert(ss);
	ss->is_closed = false;
}

/**
 * Closes the output stream. Every write attempt is ignored.
 */
void SStream_Close(SStream *ss)
{
	assert(ss);
	ss->is_closed = true;
}

/**
 * Copy the string \p s to the buffer of \p ss and terminate it with a '\\0' byte.
 */
void(SStream_concat0)(SStream *ss, const char *s)
{
#ifndef CAPSTONE_DIET
	assert(ss && s);
	SSTREAM_RETURN_IF_CLOSED(ss);
	if (s[0] == '\0')
		return;

	if ((uintptr_t)s - (uintptr_t)ss < sizeof(*ss) ||
	    (uintptr_t)ss - (uintptr_t)s < sizeof(ss->buffer)) {
		// A nearby source can end where appending starts. Determine its
		// length before overwriting that terminator or repairing the index.
		SStream_concat_raw(ss, s, strlen(s));
	} else {
		size_t remaining = SStream_remaining(ss);
		size_t index = ss->index;
		size_t len = 0;
		while (len < remaining && s[len] != '\0') {
			ss->buffer[index + len] = s[len];
			len++;
		}
		ss->index = index + len;
		ss->buffer[ss->index] = '\0';
	}
	SStream_close_markup(ss);
#else
	ss->buffer[ss->index] = '\0';
#endif
}

CAPSTONE_INTERNAL void SStream_concat0_substr(SStream *ss, const char *s,
					      size_t len)
{
#if !defined(CAPSTONE_DIET) && defined(CAPSTONE_USE_SYS_DYN_MEM) && \
	!defined(CAPSTONE_HAS_OSXKERNEL) && !defined(_KERNEL_MODE)
#if defined(_MSC_VER) && defined(_DLL) && !defined(_WIN32_WCE)
	bool default_allocator =
		(cs_mem_malloc == cs_initial_memory_hooks.malloc &&
		 cs_mem_free == cs_initial_memory_hooks.free) ||
		(cs_mem_malloc == malloc && cs_mem_free == free);
#else
	bool default_allocator = cs_mem_malloc == malloc && cs_mem_free == free;
#endif
	if (default_allocator) {
		assert(ss && s);
		if (ss->is_closed || len == 0)
			return;
		SStream_concat_raw(ss, s, len);
		SStream_close_markup(ss);
		return;
	}
#endif
	// Hooks may observe the stream or replace the free hook during allocation.
	char *substr = cs_mem_malloc(len + 1);
	memcpy(substr, s, len);
	substr[len] = '\0';
	SStream_concat0(ss, substr);
	cs_mem_free(substr);
}

/**
 * Copy the single char \p c to the buffer of \p ss.
 */
void SStream_concat1(SStream *ss, const char c)
{
#ifndef CAPSTONE_DIET
	assert(ss);
	SSTREAM_RETURN_IF_CLOSED(ss);
	if (c == '\0')
		return;

	SStream_concat1_raw(ss, c);
	SStream_close_markup(ss);
#else
	ss->buffer[ss->index] = '\0';
#endif
}

/**
 * Copy all strings given to the buffer of \p ss according to formatting \p fmt.
 */
void SStream_concat(SStream *ss, const char *fmt, ...)
{
#ifndef CAPSTONE_DIET
	assert(ss && fmt);
	SSTREAM_RETURN_IF_CLOSED(ss);
	va_list ap;
	int ret;
	size_t remaining = SStream_remaining(ss);
	if (remaining == 0) {
		return;
	}

	va_start(ap, fmt);
	ret = cs_vsnprintf(ss->buffer + ss->index, remaining + 1, fmt, ap);
	va_end(ap);
	if (ret < 0) {
		ss->buffer[ss->index] = '\0';
		return;
	}
	if ((size_t)ret > remaining) {
		ss->index += remaining;
	} else {
		ss->index += (size_t)ret;
	}
	SStream_close_markup(ss);
#else
	ss->buffer[ss->index] = '\0';
#endif
}

void SStream_concat_hex64(SStream *ss, uint64_t value, bool negative)
{
#if !defined(CAPSTONE_DIET) && defined(CAPSTONE_USE_SYS_DYN_MEM) && \
	!defined(CAPSTONE_HAS_OSXKERNEL) && !defined(_KERNEL_MODE) && \
	!defined(_WIN32_WCE)
	// CS_OPT_MEM may install a formatter with its own output/error behavior.
	if (cs_vsnprintf == cs_default_vsnprintf) {
		assert(ss);
		SSTREAM_RETURN_IF_CLOSED(ss);
		char buffer[19]; // sign, 0x, and up to 16 hexadecimal digits
		char *end = buffer + sizeof(buffer);
		char *p = end;
		do {
			*--p = "0123456789abcdef"[value & 15];
			value >>= 4;
		} while (value);
		*--p = 'x';
		*--p = '0';
		if (negative)
			*--p = '-';
		SStream_concat_raw(ss, p, (size_t)(end - p));
		SStream_close_markup(ss);
		return;
	}
#endif
	SStream_concat(ss, negative ? "-0x%" PRIx64 : "0x%" PRIx64, value);
}

void SStream_concat_dec64(SStream *ss, uint64_t value, bool negative)
{
#if !defined(CAPSTONE_DIET) && defined(CAPSTONE_USE_SYS_DYN_MEM) && \
	!defined(CAPSTONE_HAS_OSXKERNEL) && !defined(_KERNEL_MODE) && \
	!defined(_WIN32_WCE)
	if (cs_vsnprintf == cs_default_vsnprintf) {
		assert(ss);
		SSTREAM_RETURN_IF_CLOSED(ss);
		if (SStream_remaining(ss) == 0)
			return;
		char buffer[21]; // sign and up to 20 decimal digits
		char *end = buffer + sizeof(buffer);
		char *p = end;
		if (value < 10) {
			*--p = (char)('0' + value);
		} else {
			do {
				*--p = (char)('0' + value % 10);
				value /= 10;
			} while (value);
		}
		if (negative)
			*--p = '-';
		SStream_concat_raw(ss, p, (size_t)(end - p));
		SStream_close_markup(ss);
		return;
	}
#endif
	SStream_concat(ss, negative ? "-%" PRIu64 : "%" PRIu64, value);
}

// print number with prefix #
void printInt64Bang(SStream *ss, int64_t val)
{
	assert(ss);
	if (ss->unsigned_num) {
		printUInt64Bang(ss, val);
		return;
	}
	SSTREAM_RETURN_IF_CLOSED(ss);
	SStream_concat1(ss, '#');
	printInt64(ss, val);
}

void printUInt64Bang(SStream *ss, uint64_t val)
{
	assert(ss);
	SSTREAM_RETURN_IF_CLOSED(ss);
	SStream_concat1(ss, '#');
	printUInt64(ss, val);
}

// print number
void printInt64(SStream *ss, int64_t val)
{
	assert(ss);
	if (ss->unsigned_num) {
		printUInt64(ss, val);
		return;
	}
	SSTREAM_RETURN_IF_CLOSED(ss);
	if (val >= 0) {
		if (val > HEX_THRESHOLD)
			SStream_concat_hex64(ss, val, false);
		else
			SStream_concat_dec64(ss, val, false);
	} else {
		if (val < -HEX_THRESHOLD) {
			if (val == INT64_MIN)
				SStream_concat_hex64(
					ss, (uint64_t)INT64_MAX + 1, true);
			else
				SStream_concat_hex64(ss, (uint64_t)-val, true);
		} else
			SStream_concat_dec64(ss, (uint64_t)-val, true);
	}
}

void printUInt64(SStream *ss, uint64_t val)
{
	assert(ss);
	SSTREAM_RETURN_IF_CLOSED(ss);
	if (val > HEX_THRESHOLD)
		SStream_concat_hex64(ss, val, false);
	else
		SStream_concat_dec64(ss, val, false);
}

// print number in decimal mode
void printInt32BangDec(SStream *ss, int32_t val)
{
	assert(ss);
	SSTREAM_RETURN_IF_CLOSED(ss);
	if (val >= 0)
		SStream_concat(ss, "#%" PRIu32, val);
	else {
		if (val == INT32_MIN)
			SStream_concat(ss, "#-%" PRIu32, val);
		else
			SStream_concat(ss, "#-%" PRIu32, (uint32_t)-val);
	}
}

void printInt32Bang(SStream *ss, int32_t val)
{
	assert(ss);
	if (ss->unsigned_num) {
		printUInt32Bang(ss, val);
		return;
	}
	SSTREAM_RETURN_IF_CLOSED(ss);
	SStream_concat1(ss, '#');
	printInt32(ss, val);
}

void printUInt8(SStream *ss, uint8_t val)
{
	assert(ss);
	if (val > HEX_THRESHOLD)
		SStream_concat(ss, "0x%" PRIx8, val);
	else
		SStream_concat(ss, "%" PRIu8, val);
}

void printUInt16(SStream *ss, uint16_t val)
{
	assert(ss);
	if (val > HEX_THRESHOLD)
		SStream_concat(ss, "0x%" PRIx16, val);
	else
		SStream_concat(ss, "%" PRIu16, val);
}

void printInt8(SStream *ss, int8_t val)
{
	assert(ss);
	if (ss->unsigned_num) {
		printUInt8(ss, val);
		return;
	}
	SSTREAM_RETURN_IF_CLOSED(ss);
	if (val >= 0) {
		if (val > HEX_THRESHOLD)
			SStream_concat(ss, "0x%" PRIx8, val);
		else
			SStream_concat(ss, "%" PRId8, val);
	} else {
		if (val < -HEX_THRESHOLD) {
			if (val == INT8_MIN)
				SStream_concat(ss, "-0x%" PRIx8,
					       (uint8_t)INT8_MAX + 1);
			else
				SStream_concat(ss, "-0x%" PRIx8, (int8_t)-val);
		} else
			SStream_concat(ss, "-%" PRIu8, -val);
	}
}

void printInt16(SStream *ss, int16_t val)
{
	assert(ss);
	if (ss->unsigned_num) {
		printUInt16(ss, val);
		return;
	}
	SSTREAM_RETURN_IF_CLOSED(ss);
	if (val >= 0) {
		if (val > HEX_THRESHOLD)
			SStream_concat(ss, "0x%" PRIx16, val);
		else
			SStream_concat(ss, "%" PRId16, val);
	} else {
		if (val < -HEX_THRESHOLD) {
			if (val == INT16_MIN)
				SStream_concat(ss, "-0x%" PRIx16,
					       (uint16_t)INT16_MAX + 1);
			else
				SStream_concat(ss, "-0x%" PRIx16,
					       (int16_t)-val);
		} else
			SStream_concat(ss, "-%" PRIu16, -val);
	}
}

void printInt16HexOffset(SStream *ss, int16_t val)
{
	assert(ss);
	if (ss->unsigned_num) {
		printUInt16(ss, val);
		return;
	}
	SSTREAM_RETURN_IF_CLOSED(ss);
	if (val >= 0) {
		SStream_concat(ss, "+0x%" PRIx16, val);
	} else {
		if (val == INT16_MIN)
			SStream_concat(ss, "-0x%" PRIx16,
				       (uint16_t)INT16_MAX + 1);
		else
			SStream_concat(ss, "-0x%" PRIx16, (int16_t)-val);
	}
}

void printInt32(SStream *ss, int32_t val)
{
	assert(ss);
	if (ss->unsigned_num) {
		printUInt32(ss, val);
		return;
	}
	SSTREAM_RETURN_IF_CLOSED(ss);
#ifdef CAPSTONE_MIXED_NATIVE_OPERANDS
	/* Use the stream's integer writers for the default formatter. Keep
	 * the 32-bit format strings and promoted arguments for callbacks. */
	if (cs_vsnprintf == cs_default_vsnprintf) {
		printInt64(ss, val);
		return;
	}
#endif
	if (val >= 0) {
		if (val > HEX_THRESHOLD)
			SStream_concat(ss, "0x%" PRIx32, val);
		else
			SStream_concat(ss, "%" PRId32, val);
	} else {
		if (val < -HEX_THRESHOLD) {
			if (val == INT32_MIN)
				SStream_concat(ss, "-0x%" PRIx32,
					       (uint32_t)INT32_MAX + 1);
			else
				SStream_concat(ss, "-0x%" PRIx32,
					       (int32_t)-val);
		} else {
			SStream_concat(ss, "-%" PRIu32, (uint32_t)-val);
		}
	}
}

void printInt32HexOffset(SStream *ss, int32_t val)
{
	assert(ss);
	if (ss->unsigned_num) {
		printUInt32(ss, val);
		return;
	}
	SSTREAM_RETURN_IF_CLOSED(ss);
	if (val >= 0) {
		SStream_concat(ss, "+0x%" PRIx32, val);
	} else {
		if (val == INT32_MIN)
			SStream_concat(ss, "-0x%" PRIx32,
				       (uint32_t)INT32_MAX + 1);
		else
			SStream_concat(ss, "-0x%" PRIx32, (int32_t)-val);
	}
}

void printInt32Hex(SStream *ss, int32_t val)
{
	assert(ss);
	SSTREAM_RETURN_IF_CLOSED(ss);
	if (val >= 0) {
		SStream_concat(ss, "0x%" PRIx32, val);
	} else {
		if (val == INT32_MIN)
			SStream_concat(ss, "-0x%" PRIx32,
				       (uint32_t)INT32_MAX + 1);
		else
			SStream_concat(ss, "-0x%" PRIx32, (int32_t)-val);
	}
}

void printUInt32Bang(SStream *ss, uint32_t val)
{
	assert(ss);
	SSTREAM_RETURN_IF_CLOSED(ss);
	SStream_concat1(ss, '#');
	printUInt32(ss, val);
}

void printUInt32(SStream *ss, uint32_t val)
{
	assert(ss);
	SSTREAM_RETURN_IF_CLOSED(ss);
#ifdef CAPSTONE_MIXED_NATIVE_OPERANDS
	if (cs_vsnprintf == cs_default_vsnprintf) {
		printUInt64(ss, val);
		return;
	}
#endif
	if (val > HEX_THRESHOLD)
		SStream_concat(ss, "0x%x", val);
	else
		SStream_concat(ss, "%u", val);
}

void printFloat(SStream *ss, float val)
{
	assert(ss);
	SSTREAM_RETURN_IF_CLOSED(ss);
	SStream_concat(ss, "%e", val);
}

void printfFloat(SStream *ss, const char *fmt, float val)
{
	assert(ss);
	SSTREAM_RETURN_IF_CLOSED(ss);
	SStream_concat(ss, fmt, val);
}

void printFloatBang(SStream *ss, float val)
{
	assert(ss);
	SSTREAM_RETURN_IF_CLOSED(ss);
	SStream_concat(ss, "#%e", val);
}

void printExpr(SStream *ss, uint64_t val)
{
	assert(ss);
	SSTREAM_RETURN_IF_CLOSED(ss);
	SStream_concat_dec64(ss, val, false);
}

SStream *markup_OS(SStream *OS, SStreamMarkup style)
{
	assert(OS);

	if (OS->is_closed || !OS->markup_stream) {
		return OS;
	}
	OS->markup_stream = false; // Disable temporarily.
	switch (style) {
	default:
		SStream_concat0(OS, "<UNKNOWN:");
		return OS;
	case Markup_Immediate:
		SStream_concat0(OS, "<imm:");
		break;
	case Markup_Register:
		SStream_concat0(OS, "<reg:");
		break;
	case Markup_Target:
		SStream_concat0(OS, "<tar:");
		break;
	case Markup_Memory:
		SStream_concat0(OS, "<mem:");
		break;
	}
	OS->markup_stream = true;
	OS->prefixed_by_markup = true;
	return OS;
}

void SStream_concat2(SStream *ss, const char *first, const char *second)
{
#if !defined(CAPSTONE_DIET) && defined(CAPSTONE_USE_SYS_DYN_MEM) && \
	!defined(CAPSTONE_HAS_OSXKERNEL) && !defined(_KERNEL_MODE) && \
	!defined(_WIN32_WCE)
	if (cs_vsnprintf == cs_default_vsnprintf && first && second) {
		assert(ss);
		SSTREAM_RETURN_IF_CLOSED(ss);
		if (SStream_remaining(ss) == 0)
			return;
		size_t first_len = strlen(first), second_len = strlen(second);
		if (first_len <= INT_MAX && second_len <= INT_MAX - first_len) {
			SStream_concat_raw(ss, first, first_len);
			SStream_concat_raw(ss, second, second_len);
			SStream_close_markup(ss);
			return;
		}
		// Keep the system formatter's int-count overflow/error behavior.
	}
#endif
	SStream_concat(ss, "%s%s", first, second);
}
