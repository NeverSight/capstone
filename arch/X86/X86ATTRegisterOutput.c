/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#include <string.h>

#include "../../cs_priv.h"
#include "X86InstPrinterCommon.h"

#ifdef __ELF__
__attribute__((section(".cs_x86_att_register_text")))
#endif
void X86_ATT_appendRegister(SStream *stream, const char *format, const char *name)
{
	if (cs_vsnprintf == cs_default_vsnprintf && !stream->is_closed &&
	    !(stream->markup_stream && stream->prefixed_by_markup)) {
		const size_t length = strlen(name);
		if (length < sizeof(stream->buffer) - 1 &&
		    stream->index < sizeof(stream->buffer) - length - 1) {
			char *out = stream->buffer + stream->index;
			*out = '%';
			memcpy(out + 1, name, length + 1);
			stream->index += length + 1;
			return;
		}
	}
	SStream_concat(stream, format, name);
}
