/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef CS_X86_ATT_ADDRESS_H
#define CS_X86_ATT_ADDRESS_H

#include "X86SimpleOutput.h"
#include "X86UnsignedImmediate.h"

static char *writeATTMemoryRegister(char *out, const struct X86SimpleRegister *reg)
{
	*out++ = '%';
	memcpy(out, reg->name, reg->length);
	return out + reg->length;
}

/* A missing base denotes the RIP-relative form. The caller owns the
 * ModR/M and SIB bounds and leaves absolute no-base forms to the printer. */
static char *writeATTAddress(char *out, const struct X86SimpleRegister *base,
			     const struct X86SimpleRegister *index,
			     unsigned scale_bits, int32_t displacement)
{
	if (displacement) {
		int64_t value = displacement;
		if (value < 0) {
			*out++ = '-';
			value = -value;
		}
		out = writeUnsignedImmediate(out, (uint64_t)value);
	}
	*out++ = '(';
	if (!base) {
		memcpy(out, "%rip", 4);
		out += 4;
	} else {
		out = writeATTMemoryRegister(out, base);
	}
	if (index) {
		memcpy(out, ", ", 2);
		out = writeATTMemoryRegister(out + 2, index);
		if (scale_bits) {
			memcpy(out, ", ", 2);
			out += 2;
			*out++ = (char)('0' + (1 << scale_bits));
		}
	}
	*out++ = ')';
	return out;
}

#endif
