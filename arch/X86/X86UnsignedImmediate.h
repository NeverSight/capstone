/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#ifndef CS_X86_UNSIGNED_IMMEDIATE_H
#define CS_X86_UNSIGNED_IMMEDIATE_H

static char *writeUnsignedImmediate(char *out, uint64_t value)
{
	if (value <= HEX_THRESHOLD) {
		*out = (char)('0' + value);
		return out + 1;
	} else {
		static const char digits[] = "0123456789abcdef";
#ifdef X86_MIXED_REGISTER_IMMEDIATE
		/* Count once and write pairs backwards into the final buffer.
		 * An odd leading nibble needs just one digit. */
		memcpy(out, "0x", 2);
		if (value < 16) {
			out[2] = digits[value];
			return out + 3;
		}
		const unsigned count = 16 - CountLeadingZeros_64(value) / 4;
		char *const end = out + 2 + count;
		char *dst = end;
		while (value >= 16) {
			*--dst = digits[value & 15];
			*--dst = digits[(value >> 4) & 15];
			value >>= 8;
		}
		if (value)
			*--dst = digits[value];
		return end;
#else
		char temp[16], *end = temp + sizeof(temp), *start = end;
		uint64_t n = value;
		do {
			*--start = digits[n & 15];
			n >>= 4;
		} while (n);
		memcpy(out, "0x", 2);
		memcpy(out + 2, start, end - start);
		return out + 2 + (end - start);
#endif
	}
}

#endif
