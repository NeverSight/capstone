/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#ifndef CS_X86_ATT32_LEGACY_WRITER_TYPE_H
#define CS_X86_ATT32_LEGACY_WRITER_TYPE_H

struct X86ATT32LegacyRow {
	uint16_t id;
	char mnemonic[12];
	uint8_t group_count, groups[4], sizes[3], access[3];
	bool immediate, store;
};

#endif
