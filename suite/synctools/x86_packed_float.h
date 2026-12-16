/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#ifndef CS_X86_PACKED_FLOAT_H
#define CS_X86_PACKED_FLOAT_H

#include <algorithm>
#include <cstdint>
#include <iterator>

// Packed floating-point operations shared by the unprefixed and 66 maps.
inline bool x86_packed_float(unsigned opcode)
{
	constexpr std::uint8_t packed[] = { 0x10, 0x11, 0x14, 0x15, 0x28, 0x29,
					    0x54, 0x55, 0x56, 0x57, 0x58, 0x59,
					    0x5c, 0x5d, 0x5e, 0x5f };
	return std::find(std::begin(packed), std::end(packed), opcode) !=
	       std::end(packed);
}

#endif
