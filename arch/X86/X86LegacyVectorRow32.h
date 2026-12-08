/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#ifndef CS_X86_LEGACY_VECTOR_ROW32_H
#define CS_X86_LEGACY_VECTOR_ROW32_H

struct X86LegacyVectorRow32 {
	uint16_t id;
	char mnemonic[12];
	uint8_t group_count, groups[4], sizes[3], access[3];
	bool immediate, store;
};

CAPSTONE_INTERNAL bool
X86_writeMovapsBase32(const uint8_t *code, size_t size, cs_insn *insn,
		      uint16_t *length, const struct X86LegacyVectorRow32 *row);

#endif
