/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef CS_RISCV_SCAN_H
#define CS_RISCV_SCAN_H

#include "RISCVModule.h"

#if !defined(CAPSTONE_DIET) && (defined(CAPSTONE_RISCV_ONLY) || \
	defined(RISCV_MIXED_UNCONDITIONAL_OPCODES))
/* The ordinary decoder retains reserved immediates, zero-register hints
 * and encodings whose operation differs between RV32 and RV64. */
static unsigned scanCompressedOpcode(uint16_t word, cs_mode mode)
{
	const unsigned encoding = ((word >> 13) << 2) | (word & 3);
	const unsigned rd = (word >> 7) & 31;
	switch (encoding) {
	case 0: /* C.ADDI4SPN requires a nonzero stack offset. */
		return word & 0x1fe0 ? RISCV_C_ADDI4SPN : 0;
	case (5 << 2) | 1:
		return RISCV_C_J;
	case (6 << 2) | 1:
		return RISCV_C_BEQZ;
	case (7 << 2) | 1:
		return RISCV_C_BNEZ;
	case (2 << 2) | 0:
		return RISCV_C_LW;
	case (6 << 2) | 0:
		return RISCV_C_SW;
	case (6 << 2) | 2:
		return RISCV_C_SWSP;
#ifdef CAPSTONE_RISCV_SCAN_COMPRESSED_UPPER
	case (3 << 2) | 1:
		/* The six immediate bits must encode a nonzero value in both
		 * forms. Keep x0 hints and reserved immediates in the decoder. */
		if (!rd || !(word & 0x107c))
			return 0;
		return rd == 2 ? RISCV_C_ADDI16SP : RISCV_C_LUI;
#endif
	case (2 << 2) | 1:
		return rd ? RISCV_C_LI : 0;
	case (4 << 2) | 2:
		if (!rd)
			return 0;
		if (!(word & 0x7c))
			return (word & 0x1000) ? RISCV_C_JALR : RISCV_C_JR;
		return (word & 0x1000) ? RISCV_C_ADD : RISCV_C_MV;
	case (0 << 2) | 1:
		return rd && (word & 0x107c) ? RISCV_C_ADDI : 0;
	case (2 << 2) | 2:
		return rd ? RISCV_C_LWSP : 0;
	case (3 << 2) | 0:
		return RISCV_getFeatureBits(mode, RISCV_Feature64Bit) ?
			       RISCV_C_LD :
			       0;
	case (7 << 2) | 0:
		return RISCV_getFeatureBits(mode, RISCV_Feature64Bit) ?
			       RISCV_C_SD :
			       0;
	case (3 << 2) | 2:
		return rd && RISCV_getFeatureBits(mode, RISCV_Feature64Bit) ?
			       RISCV_C_LDSP :
			       0;
	case (7 << 2) | 2:
		return RISCV_getFeatureBits(mode, RISCV_Feature64Bit) ?
			       RISCV_C_SDSP :
			       0;
	default:
		return 0;
	}
}

#endif

/* The scanner is selected for little-endian, non-E modes without output.
 * Its generated rows contain only instructions unaffected by the unread bits. */
#ifdef RISCV_MIXED_UNCONDITIONAL_OPCODES
#define RISCV_SCAN_TEXT __attribute__((nouwtable, section(".cs_riscv_mixed_scan_text")))
#else
#define RISCV_SCAN_TEXT
#endif
static RISCV_SCAN_TEXT bool getScanInstruction(csh handle, const uint8_t *code, size_t length,
			       MCInst *inst, uint16_t *size, uint64_t address,
			       void *info)
{
#if !defined(CAPSTONE_DIET) && (defined(CAPSTONE_RISCV_ONLY) || \
	defined(RISCV_MIXED_UNCONDITIONAL_OPCODES))
	if (length < 2 || inst->flat_insn->detail)
		goto full;
	if ((code[0] & 3) != 3) {
		const uint16_t word = code[0] | ((uint16_t)code[1] << 8);
		const unsigned opcode = scanCompressedOpcode(word, inst->csh->mode);
		if (opcode &&
		    (RISCV_getFeatureBits(inst->csh->mode, RISCV_FeatureStdExtC) ||
		     RISCV_getFeatureBits(inst->csh->mode, RISCV_FeatureStdExtZca))) {
			MCInst_setOpcode(inst, opcode);
			*size = 2;
			return true;
		}
		goto full;
	}
	if (length >= 4) {
#else
	if (length >= 4 && (code[0] & 3) == 3 && !inst->flat_insn->detail) {
#endif
		/* Only base encodings with unconditional GPR and immediate
		 * operands reach this row. Feature predicates, reserved fields
		 * and overlapping extension tables keep the full decoder. */
		const unsigned opcode =
			RISCVScanOpcodes[(code[0] & 0x7f) >> 2][(code[1] >> 4) & 7];
		if (!opcode)
			goto full;
		MCInst_setOpcode(inst, opcode);
		*size = 4;
		return true;
	}
full:
	;
#ifdef RISCV_MIXED_UNCONDITIONAL_OPCODES
	__attribute__((musttail))
#endif
	return RISCV_LLVM_getInstruction(handle, code, length, inst, size,
					 address, info);
}

RISCV_SCAN_TEXT void RISCV_selectScanDecoder(cs_struct *handle)
{
	if (handle->disasm == RISCV_LLVM_getInstruction ||
	    handle->disasm == getScanInstruction) {
		const bool scan = handle->no_text && !handle->detail_opt &&
				  !(handle->mode & CS_MODE_BIG_ENDIAN) &&
				  !RISCV_getFeatureBits(handle->mode,
							RISCV_FeatureRVE);
		handle->disasm = scan ? getScanInstruction :
					RISCV_LLVM_getInstruction;
	}
}

#undef RISCV_SCAN_TEXT

#endif
