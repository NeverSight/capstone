/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#include "../../cs_priv.h"
#include "X86InstPrinterCommon.h"
#include "../../utils.h"
#include "X86UnsignedImmediate.h"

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
__attribute__((section(".cs_x86_att_number_text")))
#endif
void X86_ATT_appendUnsigned(SStream *stream, const char *format, uint64_t value)
{
#if HEX_THRESHOLD == 9
	/* Callers select the same decimal or hex spelling used by the custom
	 * formatter. Leave partial writes and markup boundaries to the stream. */
	if (cs_vsnprintf == cs_default_vsnprintf && !stream->is_closed &&
	    !(stream->markup_stream && stream->prefixed_by_markup) &&
	    stream->index <= sizeof(stream->buffer) - sizeof("$0xffffffffffffffff")) {
		char *out = stream->buffer + stream->index;
		if (format[0] == '$')
			*out++ = '$';
		out = writeUnsignedImmediate(out, value);
		*out = '\0';
		stream->index = (size_t)(out - stream->buffer);
		return;
	}
#endif
	SStream_concat(stream, format, value);
}
