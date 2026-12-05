/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#ifdef __x86_64__
#include <stdarg.h>
#endif
#include "../../cs_priv.h"
#ifdef __x86_64__
#include "../../utils.h"
#endif
#include "X86InstPrinterCommon.h"

#ifdef __ELF__
__attribute__((section(".cs_x86_att_register_text")))
#endif
void X86_ATT_appendRegister(SStream *stream, const char *format, const char *name)
{
	if (cs_vsnprintf == cs_default_vsnprintf && !stream->is_closed &&
	    !(stream->markup_stream && stream->prefixed_by_markup) &&
	    stream->index <= sizeof(stream->buffer) - 9) {
		/* The generated register names fit in seven bytes. Copy the
		 * percent prefix, name and terminator in a single pass. */
		char *out = stream->buffer + stream->index;
		out[0] = '%';
		for (unsigned i = 0; i < 8; ++i) {
			const char c = name[i];
			out[i + 1] = c;
			if (c == '\0') {
				stream->index += i + 1;
				return;
			}
		}
	}
	SStream_concat(stream, format, name);
}

#ifdef __ELF__
__attribute__((section(".cs_x86_att_address_text")))
#endif
#ifdef __x86_64__
void X86_ATT_appendAddress(SStream *stream, const char *format, ...)
{
	va_list ap;
	va_start(ap, format);
	uint64_t value = va_arg(ap, uint64_t);
	va_end(ap);
#else
void X86_ATT_appendAddress(SStream *stream, const char *format, uint64_t value)
{
#endif
	/* The caller supplies either the decimal or 0x-prefixed address
	 * format. Custom formatters receive that original format and value. */
	if (cs_vsnprintf != cs_default_vsnprintf)
		SStream_concat(stream, format, value);
	else if (format[0] == '0')
		SStream_concat_hex64(stream, value, false);
	else
		SStream_concat_dec64(stream, value, false);
}

#ifdef __x86_64__
#ifdef __ELF__
__attribute__((section(".cs_x86_att_u8_text")))
#endif
void X86_ATT_appendU8(SStream *stream, const char *format, unsigned value)
{
	/* printU8Imm supplies the promoted unsigned byte and its original
	 * format. Keep truncation, markup and custom output in SStream. */
	if (cs_vsnprintf == cs_default_vsnprintf && !stream->is_closed &&
	    !(stream->markup_stream && stream->prefixed_by_markup) &&
	    stream->index <= sizeof(stream->buffer) - sizeof("$0xff")) {
		static const char digits[] = "0123456789abcdef";
		char *out = stream->buffer + stream->index;
		*out++ = '$';
		if (value > HEX_THRESHOLD) {
			memcpy(out, "0x", 2);
			out += 2;
			if (value >= 16)
				*out++ = digits[value >> 4];
		}
		*out++ = digits[value & 15];
		*out = '\0';
		stream->index = (size_t)(out - stream->buffer);
		return;
	}
	SStream_concat(stream, format, value);
}
#endif
