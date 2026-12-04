/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#include "ARMMapping.h"

#ifdef ARM_FORMATTED_CHAR_CALL
/* The printer supplies "%s" and one NUL-terminated, single-character
 * string at every call. A custom formatter receives these same arguments. */
__attribute__((section(".cs_arm_formatted_char")))
void ARM_formatChar(SStream *O, const char *fmt, ...)
{
	va_list args;
	va_start(args, fmt);
	const char *literal = va_arg(args, const char *);
	va_end(args);
	if (cs_vsnprintf == cs_default_vsnprintf)
		SStream_concat1(O, literal[0]);
	else
		SStream_concat(O, fmt, literal);
}
#endif

#ifdef ARM_FORMATTED_IMM12_CALL
__attribute__((section(".cs_arm_offset_number")))
void ARM_printImm12OffsetNumber(SStream *O, int32_t offset)
{
	if (offset < 0 || offset > 0xfff || O->is_closed || O->markup_stream ||
	    O->index > sizeof(O->buffer) - sizeof("#0xfff") ||
	    cs_vsnprintf != cs_default_vsnprintf) {
		printInt32Bang(O, offset);
		return;
	}

	char *out = O->buffer + O->index;
	*out++ = '#';
	out = ARM_writeImm12Digits(out, offset);
	*out = '\0';
	O->index = (size_t)(out - O->buffer);
}
#endif

#ifdef ARM_FORMATTED_CHAR_CALL
/* The two imm12 address forms pass ", " and the current immediate markup.
 * Keep the variadic ABI at both generated sites and forward the same
 * format and arguments when the application supplies a formatter. */
__attribute__((section(".cs_arm_imm12_prefix")))
void ARM_formatImm12Prefix(SStream *O, const char *fmt,
					     const char *separator, const char *tag, ...)
{
	if (cs_vsnprintf != cs_default_vsnprintf) {
		SStream_concat(O, fmt, separator, tag);
		return;
	}
	if (!tag[0] && !O->is_closed && !O->markup_stream &&
	    O->index < sizeof(O->buffer) - 2) {
		memcpy(O->buffer + O->index, ", ", sizeof(", "));
		O->index += 2;
		return;
	}
	SStream_concat2(O, separator, tag);
}
#endif
