/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#ifndef CS_X86_ADDRESS_BYTES_H
#define CS_X86_ADDRESS_BYTES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Number of bytes following the ModR/M byte in 32- and 64-bit addressing. */
static bool addressBytes(const uint8_t *code, size_t size, unsigned offset,
			 unsigned *tail)
{
	if (size <= offset)
		return false;
	const uint8_t modrm = code[offset];
	if (modrm >= 0xc0) {
		*tail = 0;
		return true;
	}
	static const uint8_t lengths[3][8] = { { 0, 0, 0, 0, 1, 4, 0, 0 },
					       { 1, 1, 1, 1, 2, 1, 1, 1 },
					       { 4, 4, 4, 4, 5, 4, 4, 4 } };
	unsigned length = lengths[modrm >> 6][modrm & 7];
	if ((modrm & 0xc7) == 4) {
		if (size <= offset + 1)
			return false;
		if ((code[offset + 1] & 7) == 5)
			length += 4;
	}
	*tail = length;
	return true;
}

#endif
