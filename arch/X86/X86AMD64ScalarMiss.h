/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#ifndef CS_X86_AMD64_SCALAR_MISS_H
#define CS_X86_AMD64_SCALAR_MISS_H

#include "../../cs_disasm_internal.h"

CAPSTONE_INTERNAL CS_PRESERVE_MOST bool
X86_decodeIntel64ScalarMiss(cs_struct *handle, const uint8_t *code, size_t size,
			   cs_insn *insn, uint16_t *length, cs_record_request request);

CAPSTONE_INTERNAL CS_PRESERVE_MOST bool
X86_decodeATT64ScalarMiss(cs_struct *handle, const uint8_t *code, size_t size,
			 cs_insn *insn, uint16_t *length, cs_record_request request);

CAPSTONE_INTERNAL bool
X86_writeNopMemory64(const uint8_t *code, size_t size, cs_insn *insn,
		     uint16_t *length, bool att);

#endif
