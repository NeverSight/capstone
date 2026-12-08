/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#ifndef CS_X86_VECTOR_REGISTER_WRITER_H
#define CS_X86_VECTOR_REGISTER_WRITER_H

#if defined(X86_AMD64_PACKED_VECTOR_REGISTER_NAME) && defined(X86_AMD64_PACKED_HEX)
static inline char *writePackedVectorRegister(char *out, unsigned length_code,
					      unsigned number)
{
	/* The SIMD banks use at most two decimal digits. Write the whole
	 * name at once and leave the byte after single-digit names zero. */
	extern CAPSTONE_INTERNAL const char x86_vector_register_digits[64];
	uint16_t digits;
	memcpy(&digits, x86_vector_register_digits + 2 * number, sizeof(digits));
	const uint32_t head = (uint8_t)"xyz"[length_code] | UINT32_C(0x006d6d00) |
			      ((uint32_t)(digits & 0xff) << 24);
	memcpy(out, &head, sizeof(head));
	out[4] = (char)(digits >> 8);
	return out + 4 + (number >= 10);
}
#endif

static char *writeVectorRegister(char *out, unsigned length_code,
				 unsigned number)
{
#ifdef X86_VEX_MEMORY_REGISTER_NAMES
	/* Copy the last four bytes of the VEX register name. For a
	 * single digit, the width letter replaces the leading space. */
	static const char tails[] =
		" mm0 mm1 mm2 mm3 mm4 mm5 mm6 mm7"
		" mm8 mm9mm10mm11mm12mm13mm14mm15";
	const unsigned two_digits = number >= 10;
	memcpy(out + two_digits, tails + 4 * number, 4);
	out[0] = "xy"[length_code];
	return out + 4 + two_digits;
#elif defined(X86_AMD64_PACKED_VECTOR_REGISTER_NAME) && defined(X86_AMD64_PACKED_HEX) && \
	!defined(X86_AMD64_PACKED_MEMORY_VECTOR_NAME_ONLY)
	return writePackedVectorRegister(out, length_code, number);
#else
	*out++ = "xyz"[length_code];
	*out++ = 'm';
	*out++ = 'm';
	if (number >= 10)
		*out++ = (char)('0' + number / 10);
	*out++ = (char)('0' + number % 10);
	return out;
#endif
}

#endif
