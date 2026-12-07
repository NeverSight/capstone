/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#pragma clang section text = ".cs_aarch64_detail_init_text" rodata = ".cs_aarch64_detail_init_rodata"

#include <string.h>
#include "../../Mapping.h"
#include "../../utils.h"
#include "AArch64DecodeMapped.h"

bool AArch64_getInstructionDetail(csh handle, const uint8_t *code, size_t code_len,
				   MCInst *MI, uint16_t *size, uint64_t address, void *info)
{
	if (detail_is_set(MI)) {
		cs_detail *detail = get_detail(MI);
		memset(detail, 0, offsetof(cs_detail, aarch64) + sizeof(cs_aarch64));
		for (size_t i = 0; i < ARR_SIZE(detail->aarch64.operands); ++i) {
			cs_aarch64_op *op = &detail->aarch64.operands[i];
			op->type = AARCH64_OP_INVALID;
			op->vector_index = AARCH64_EMPTY_VECTOR_INDEX;
		}
		detail->aarch64.cc = AArch64CC_Invalid;
	}
	return AArch64_decodeMappedInstruction(handle, code, code_len, MI, size, address, info);
}
