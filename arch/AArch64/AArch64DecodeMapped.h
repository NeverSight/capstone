/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#ifndef CS_AARCH64_DECODE_MAPPED_H
#define CS_AARCH64_DECODE_MAPPED_H

#include "AArch64Linkage.h"
#include "AArch64Mapping.h"

#define AARCH64_EMPTY_VECTOR_INDEX (-1)

static inline bool
AArch64_decodeMappedInstruction(csh handle, const uint8_t *code, size_t code_len,
				MCInst *MI, uint16_t *size, uint64_t address, void *info)
{
	DecodeStatus Result = AArch64_LLVM_getInstruction(
		handle, code, code_len, MI, size, address, info);
	AArch64_set_instr_map_data(MI);
	if (Result == MCDisassembler_SoftFail) {
		MCInst_setSoftFail(MI);
	}
	return Result != MCDisassembler_Fail;
}

CAPSTONE_INTERNAL bool AArch64_getInstructionDetail(csh handle, const uint8_t *code,
						    size_t code_len, MCInst *MI,
						    uint16_t *size, uint64_t address, void *info);

#ifdef CAPSTONE_AARCH64_MIXED_SCAN
CAPSTONE_INTERNAL void AArch64_restoreScanDecoder(cs_struct *handle);
CAPSTONE_INTERNAL void AArch64_selectScanDecoder(cs_struct *handle);
#endif

#endif
