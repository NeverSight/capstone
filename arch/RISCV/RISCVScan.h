/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef CS_RISCV_SCAN_H
#define CS_RISCV_SCAN_H

#include "RISCVModule.h"

#if !defined(CAPSTONE_DIET) && (defined(CAPSTONE_RISCV_ONLY) || \
				defined(RISCV_MIXED_UNCONDITIONAL_OPCODES) || \
				defined(CAPSTONE_MIXED_NATIVE_OPERANDS))
#if defined(CAPSTONE_RISCV_SCAN_COMPRESSED_UPPER) || \
	defined(CAPSTONE_MIXED_NATIVE_OPERANDS)
static inline unsigned scanCompressedUpper(uint16_t word, unsigned rd)
{
	/* Keep x0 hints and reserved zero immediates in the decoder. */
	if (!rd || !(word & 0x107c))
		return 0;
	return rd == 2 ? RISCV_C_ADDI16SP : RISCV_C_LUI;
}
#endif

#ifdef CAPSTONE_MIXED_NATIVE_OPERANDS
/* Only the mixed base-mode scanner reaches these cases. Leave RV32 shift
 * restrictions and all hints to the canonical decoder. */
static inline unsigned scanCompressedExtra(uint16_t word, cs_mode mode,
					    unsigned index, unsigned rd)
{
	const bool rv64 = RISCV_getFeatureBits(mode, RISCV_Feature64Bit);
	if (index == 0x05) {
		if (!rv64)
			return RISCV_C_JAL;
		return rd ? RISCV_C_ADDIW : 0;
	}
	if (index == 0x0d)
		return scanCompressedUpper(word, rd);
	if ((word & 0xec03) == 0x8801)
		return RISCV_C_ANDI;
	if (index == 0x02 && rd && (word & 0x107c) && rv64)
		return RISCV_C_SLLI;
	return 0;
}
#else
#define scanCompressedExtra(word, mode, index, rd) 0
#endif

#ifdef RISCV_MIXED_COMPRESSED_SCAN_ROWS
/* The high half of each row is a nonzero-field test. Setting a field mask
 * for every row avoids a separate branch for the unconditional forms. */
#define RISCV_SCAN_ROW(index, opcode, mask) \
	[index] = ((uint32_t)(mask) << 16) | (opcode)
#define RISCV_SCAN_COMPRESSED_ROWS \
	RISCV_SCAN_ROW(0x00, RISCV_C_ADDI4SPN, 0x1fe0), \
	RISCV_SCAN_ROW(0x08, RISCV_C_LW, 0xffff), \
	RISCV_SCAN_ROW(0x18, RISCV_C_SW, 0xffff), \
	RISCV_SCAN_ROW(0x09, RISCV_C_LI, 0x0f80), \
	RISCV_SCAN_ROW(0x15, RISCV_C_J, 0xffff), \
	RISCV_SCAN_ROW(0x19, RISCV_C_BEQZ, 0xffff), \
	RISCV_SCAN_ROW(0x1d, RISCV_C_BNEZ, 0xffff), \
	RISCV_SCAN_ROW(0x0a, RISCV_C_LWSP, 0x0f80), \
	RISCV_SCAN_ROW(0x1a, RISCV_C_SWSP, 0xffff)

__attribute__((section(".cs_riscv_compressed_scan_rodata")))
static const uint32_t compressedScanRows[2][32] = {
	{ RISCV_SCAN_COMPRESSED_ROWS },
	{ RISCV_SCAN_COMPRESSED_ROWS,
	  RISCV_SCAN_ROW(0x0c, RISCV_C_LD, 0xffff),
	  RISCV_SCAN_ROW(0x1c, RISCV_C_SD, 0xffff),
	  RISCV_SCAN_ROW(0x0e, RISCV_C_LDSP, 0x0f80),
	  RISCV_SCAN_ROW(0x1e, RISCV_C_SDSP, 0xffff) },
};

#undef RISCV_SCAN_ROW
#undef RISCV_SCAN_COMPRESSED_ROWS
_Static_assert(INSTRUCTION_LIST_END <= UINT16_MAX,
	       "compressed scan opcode fits its row");

/* Compound layouts need individual field checks after the row lookup. */
static unsigned scanCompressedOpcode(uint16_t word, cs_mode mode)
{
	const unsigned index = ((word >> 13) << 2) | (word & 3);
	const uint32_t row =
		compressedScanRows[RISCV_getFeatureBits(mode, RISCV_Feature64Bit)][index];
	if (word & (row >> 16))
		return (uint16_t)row;

	const unsigned rd = (word >> 7) & 31;
	if (index == 0x01)
		return rd && (word & 0x107c) ? RISCV_C_ADDI : 0;
	if (index == 0x12 && rd) {
		if (!(word & 0x7c))
			return (word & 0x1000) ? RISCV_C_JALR : RISCV_C_JR;
		return (word & 0x1000) ? RISCV_C_ADD : RISCV_C_MV;
	}
	return scanCompressedExtra(word, mode, index, rd);
}
#else
/* The ordinary decoder retains reserved immediates and zero-register hints. */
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
		return scanCompressedUpper(word, rd);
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
		return scanCompressedExtra(word, mode, encoding, rd);
	}
}
#endif

#endif

#ifdef CAPSTONE_MIXED_NATIVE_OPERANDS
/* Only the base modes may use this projection. Leave vendor extensions,
 * the embedded register file and long or truncated encodings to LLVM. */
unsigned RISCV_scanID(const cs_struct *handle, const uint8_t *code, size_t size,
		      uint16_t *length)
{
	const cs_mode mode = handle->mode;
	if (size < 2 || ((mode & ~CS_MODE_RISCV_C) != CS_MODE_RISCV32 &&
			 (mode & ~CS_MODE_RISCV_C) != CS_MODE_RISCV64))
		return 0;
	unsigned opcode;
	if ((code[0] & 3) != 3) {
		if (!(mode & CS_MODE_RISCV_C))
			return 0;
		opcode = scanCompressedOpcode(code[0] | (uint16_t)code[1] << 8,
					      mode);
		*length = 2;
	} else {
		if (size < 4)
			return 0;
		opcode = RISCVScanOpcodes[(code[0] & 0x7f) >> 2]
					 [(code[1] >> 4) & 7];
	}
	return opcode ? RISCV_insns[opcode].mapid : 0;
}
#else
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


#ifdef RISCV_MIXED_COMPRESSED_SCAN_ROWS
/* Keep the adjacent mixed decoder at its original address. */
__asm__(".pushsection .cs_riscv_mixed_scan_text,\"ax\",@progbits\n"
	".subsection 1\n"
	".fill 119, 1, 0x90\n"
	".popsection");
#endif

#undef RISCV_SCAN_TEXT
#endif

#endif
