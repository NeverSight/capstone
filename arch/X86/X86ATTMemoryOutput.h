/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#ifndef CS_X86_ATT_MEMORY_OUTPUT_H
#define CS_X86_ATT_MEMORY_OUTPUT_H

#include "X86SimpleOutput.h"
#include "X86UnsignedImmediate.h"

static inline char *writeATTRegister(char *out,
				     const struct X86SimpleRegister *reg)
{
	*out++ = '%';
	memcpy(out, reg->name, sizeof(reg->name));
	return out + reg->length;
}

/* An admitted address has either a base register or RIP. */
static inline char *writeATTMemoryAddress(char *out,
					  const struct X86SimpleRegister *base,
					  const struct X86SimpleRegister *index,
					  unsigned scale_bits, bool rip,
					  int32_t displacement)
{
	if (displacement) {
		if (displacement < 0)
			*out++ = '-';
		const uint32_t magnitude = displacement < 0 ?
						   0u - (uint32_t)displacement :
						   (uint32_t)displacement;
		out = writeUnsignedImmediate(out, magnitude);
	}
	*out++ = '(';
	if (rip) {
		memcpy(out, "%rip", 4);
		out += 4;
	} else {
		out = writeATTRegister(out, base);
	}
	if (index) {
		memcpy(out, ", ", 2);
		out = writeATTRegister(out + 2, index);
		if (scale_bits) {
			memcpy(out, ", ", 2);
			out[2] = (char)('0' + (1u << scale_bits));
			out += 3;
		}
	}
	*out++ = ')';
	return out;
}

#endif
