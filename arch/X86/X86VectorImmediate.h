/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#ifndef CS_X86_VECTOR_IMMEDIATE_H
#define CS_X86_VECTOR_IMMEDIATE_H

/* The only immediate in these register rows is an unsigned byte. */
static inline char *writeVectorImmediateByte(char *out, uint8_t value)
{
	if (value <= HEX_THRESHOLD) {
		*out = (char)('0' + value);
	} else {
		static const char digits[] = "0123456789abcdef";
		memcpy(out, "0x", 2);
		out += 2;
		if (value >= 16)
			*out++ = digits[value >> 4];
		*out = digits[value & 15];
	}
	return out + 1;
}

#endif
