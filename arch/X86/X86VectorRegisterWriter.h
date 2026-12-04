/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#ifndef CS_X86_VECTOR_REGISTER_WRITER_H
#define CS_X86_VECTOR_REGISTER_WRITER_H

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
