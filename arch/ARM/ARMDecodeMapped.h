/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#ifndef CS_ARM_DECODE_MAPPED_H
#define CS_ARM_DECODE_MAPPED_H

#include "ARMLinkage.h"
#include "ARMMapping.h"

static inline bool
ARM_decodeMappedInstruction(csh handle, const uint8_t *code, size_t code_len,
			    MCInst *instr, uint16_t *size, uint64_t address,
			    void *info)
{
	DecodeStatus Result = ARM_LLVM_getInstruction(
		handle, code, code_len, instr, size, address, info);
	ARM_set_instr_map_data(instr);
	if (Result == MCDisassembler_SoftFail) {
		MCInst_setSoftFail(instr);
	}
	return Result != MCDisassembler_Fail;
}

#endif
