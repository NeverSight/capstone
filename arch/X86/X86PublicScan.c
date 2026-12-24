/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#include "../../cs_priv.h"
#include "X86Disassembler.h"

#ifndef CS_X86_WORD_EVEX
#pragma clang section text = ".cs_x86_single_scan_text" rodata = ".cs_x86_single_scan_rodata"

#define X86_EVEX_SCAN_RODATA ".cs_x86_single_scan_rodata"
#define X86_EVEX_TRANSFER_RODATA X86_EVEX_SCAN_RODATA
#endif
#define X86_EVEX_BATCH_PACKED
#define X86_EVEX_SCAN_PACKED_RESULT
#include "X86EvexScanPlan.h"
#undef X86_EVEX_SCAN_PACKED_RESULT
#undef X86_EVEX_BATCH_PACKED

#define X86_ROUNDED_SCAN_IDS
#include "X86RoundedRegisterPlan.h"
#undef X86_ROUNDED_SCAN_IDS
#define X86_SHIFT_SCAN_IDS
#include "X86GenEvexShiftOutput.inc"
#undef X86_SHIFT_SCAN_IDS

/* Number of bytes following the ModR/M byte in 32- and 64-bit addressing. */
static bool addressBytes(const uint8_t *code, size_t size, unsigned offset,
			 unsigned *tail)
{
	if (size <= offset)
		return false;
	const unsigned modrm = code[offset];
	static const uint8_t extents[32] = {
		0, 0, 0, 0,  9, 4, 0, 0,
		1, 1, 1, 1,  2, 1, 1, 1,
		4, 4, 4, 4,  5, 4, 4, 4,
		0, 0, 0, 0,  0, 0, 0, 0,
	};
	unsigned length = extents[((modrm >> 3) & 24) | (modrm & 7)];
	if (length & 8) {
		if (size <= offset + 1)
			return false;
		length = (code[offset + 1] & 7) == 5 ? 5 : 1;
	}
	*tail = length;
	return true;
}

/* The existing EVEX FMA rows use the same ID at every legal length. */
#ifdef X86_AMD64_EARLY_BARE_SCAN
__attribute__((noinline, section(".cs_x86_early_evex_scan_text")))
#endif
static uint32_t readEvexFmaRecord64(const uint8_t *code, size_t size)
{
	const unsigned opcode = code[4];
	const unsigned order = (opcode >> 4) - 9u, operation = opcode & 15;
	if ((code[1] & 15) != 2 || order >= 3 || operation < 8 || (operation & 1) ||
	    X86_EVEX_REGISTER_PREFIX_REJECTS(code, size))
		return 0;
	/* A register form has no address tail. Memory uses the ordinary
	 * ModR/M extent, including an optional SIB. */
	unsigned length = 6;
	unsigned tail;
	if (!addressBytes(code, size, 5, &tail))
		return 0;
	length += tail;
	static const uint16_t fma[3][4][2] = {
		{ { X86_INS_VFMADD132PS, X86_INS_VFMADD132PD }, { X86_INS_VFMSUB132PS, X86_INS_VFMSUB132PD }, { X86_INS_VFNMADD132PS, X86_INS_VFNMADD132PD }, { X86_INS_VFNMSUB132PS, X86_INS_VFNMSUB132PD } },
		{ { X86_INS_VFMADD213PS, X86_INS_VFMADD213PD }, { X86_INS_VFMSUB213PS, X86_INS_VFMSUB213PD }, { X86_INS_VFNMADD213PS, X86_INS_VFNMADD213PD }, { X86_INS_VFNMSUB213PS, X86_INS_VFNMSUB213PD } },
		{ { X86_INS_VFMADD231PS, X86_INS_VFMADD231PD }, { X86_INS_VFMSUB231PS, X86_INS_VFMSUB231PD }, { X86_INS_VFNMADD231PS, X86_INS_VFNMADD231PD }, { X86_INS_VFNMSUB231PS, X86_INS_VFNMSUB231PD } },
	};
	return length <= size ? (fma[order][(operation - 8) >> 1][code[2] >> 7] << 8) | length : 0;
}

#include "X86GenPublicEvexRecords.inc"

/* The exact-format register generator has already verified the public ID,
 * operand numbering and full immediate domain for these rows. */

/* These transfers have the same ID and extent with a writemask. The
 * EVEX.66/F3/F2 move table owns the width and element-size selection. */
static uint32_t readMaskedEvexTransfer64(const uint8_t *code, size_t size)
{
	const unsigned p1 = code[2], pp = p1 & 3, p2 = code[3];
	const unsigned opcode = code[4];
	const unsigned ll = (p2 >> 5) & 3;
	const bool store = opcode == 0x7f;
	if ((code[1] & 15) != 1 || (opcode != 0x6f && !store) ||
	    (p1 & 0x7c) != 0x7c || !pp || !(p2 & 7) ||
	    (p2 & 0x18) != 8 || ll == 3 || (store && (p2 & 0x80)))
		return 0;
	unsigned tail;
	if (!addressBytes(code, size, 5, &tail) || size < 6 + tail)
		return 0;
	const unsigned id = evex_transfer_scan_ids[pp][p1 >> 7][ll];
	return (id << 8) | (6 + tail);
}

#include "X86GenPublicEvexMemory.inc"

/* Only a bare unmasked memory form can reach this reader. The table
 * proves both the opcode and any reserved source selector. */
static uint32_t readEvexPublicMemory64(const uint8_t *code, size_t size)
{
	const unsigned map = (code[1] & 15) - 1u, flags = code[2], evex = code[3];
	if (map >= 3 || X86_EVEX_PREFIX_REJECTS(code, size, flags & 3))
		return 0;
	const unsigned index = public_evex_memory_index[map][code[4]];
	const unsigned key = ((flags >> 7) * 4 + (flags & 3)) * 3 + (evex >> 5);
	const unsigned word = public_evex_memory_rows[index][key];
	if (!word ||
	    ((word & 2) && X86_EVEX_EXTRACT_SOURCE_REJECTS(code)))
		return 0;
	unsigned length = evex_transfer_lengths[((code[5] >> 3) & 24) | (code[5] & 7)];
	if (!length) {
		if (size < 7)
			return 0;
		length = 7 + 4 * ((code[6] & 7) == 5);
	}
	length += word & 1;
	return length <= size ? ((word >> 2) << 8) | length : 0;
}

static uint32_t readPlainEvexPublicRecord64(const uint8_t *code, size_t size)
{
	const unsigned map = code[1] & 15, flags = code[2], evex = code[3];
	if (map < 1 || map > 3 || code[5] < 0xc0 ||
	    X86_EVEX_PREFIX_REJECTS(code, size, flags & 3))
		return 0;
	const unsigned index = x86PublicEvexRegisterIndex[map - 1][code[4]];
	/* Each W:pp record contains an 11-bit ID, three L'L admission bits,
	 * the reserved-source check and the immediate size. */
	_Static_assert(X86_INS_ENDING <= 2048, "EVEX scan ID exceeds 11 bits");
	const unsigned key = (flags >> 7) * 4 + (flags & 3);
	const unsigned word = x86PublicEvexRegisterRows[index][key];
	const unsigned length = 6 + (word & 1);
	if (!(word & (4u << (evex >> 5))) || length > size ||
	    ((word & 2) && X86_EVEX_EXTRACT_SOURCE_REJECTS(code)))
		return 0;
	return ((word >> 5) << 8) | length;
}

/* The caller owns admission and source-extension precedence. */
#ifdef X86_AMD64_EARLY_BARE_SCAN
__attribute__((always_inline)) inline
#endif
static uint32_t readEvexPublicScan(const uint8_t *code, size_t size)
{
	if (size < 6 || code[0] != 0x62)
		return 0;
	if ((code[3] & 0x10) && code[5] >= 0xc0) {
		const unsigned row = X86_roundedRegisterRow(code);
		return row ? ((uint32_t)evex_rounded_ids[row] << 8) | 6 : 0;
	}
	/* Register/immediate group opcodes use the ModR/M reg field as
	 * the operation selector. All 32 source and destination registers
	 * have been checked by the canonical output generator. */
	if (code[4] >= 0x71 && code[4] <= 0x73 && size >= 7 &&
	    code[5] >= 0xc0 && (code[1] & 0x9f) == 0x91 &&
	    !X86_EVEX_REGISTER_PREFIX_REJECTS(code, size)) {
		const unsigned row =
			evex_shift_plans[code[4] - 0x71][(code[5] >> 3) & 7]
				       [(code[2] >> 7) * 3 + (code[3] >> 5)];
		if (row)
			return ((uint32_t)evex_shift_ids[row] << 8) | 7;
	}
	const uint32_t projected = X86_readEvexScanPlanPacked(code, size);
	if (projected)
		return projected;
	if (code[3] & 7)
		return readMaskedEvexTransfer64(code, size);
	if (code[5] < 0xc0) {
		const uint32_t mem = readEvexPublicMemory64(code, size);
		if (mem)
			return mem;
	}
	const uint32_t fma = readEvexFmaRecord64(code, size);
	return fma ? fma : readPlainEvexPublicRecord64(code, size);
}

#ifndef CS_X86_WORD_EVEX
CAPSTONE_INTERNAL bool
__real_X86_getInstructionAfterExtensions(csh ud, const uint8_t *code,
					 size_t size, MCInst *instr, uint16_t *length,
					 uint8_t opcode);

/* Both callers already tried source extensions and are reading a scan
 * result. Unsupported modes and table misses retain the existing decoder. */
CAPSTONE_INTERNAL __attribute__((section(".cs_x86_single_scan_text"))) bool
__wrap_X86_getInstructionAfterExtensions(csh ud, const uint8_t *code,
					 size_t size, MCInst *instr, uint16_t *length,
					 uint8_t opcode)
{
	const cs_struct *handle = (const cs_struct *)(uintptr_t)ud;
	if (opcode == 0x62 && handle->mode == CS_MODE_64) {
		const uint32_t record = readEvexPublicScan(code, size);
		if (record) {
			instr->Opcode = 0;
			instr->OpcodePub = record >> 8;
			instr->popcode_adjust = 0;
			*length = (uint8_t)record;
			return true;
		}
	}
	__attribute__((musttail)) return __real_X86_getInstructionAfterExtensions(
		ud, code, size, instr, length, opcode);
}

#endif

#if defined(X86_AMD64_EARLY_BARE_SCAN) || defined(CS_X86_WORD_EVEX)
extern CAPSTONE_INTERNAL const uint8_t X86_evex_feature_maps[256];

/* The caller checked an unprefixed AMD64 EVEX instruction and six bytes. */
#ifdef CS_X86_WORD_EVEX
CAPSTONE_INTERNAL uint32_t X86_readWordEvexScan(const uint8_t *code, size_t size)
#else
CAPSTONE_INTERNAL __attribute__((section(".cs_x86_early_evex_scan_text"))) uint32_t
X86_decodeEarlyEVEXScan(const uint8_t *code, size_t size)
#endif
{
	const unsigned map = code[1] & 15;
	if (map < 1 || map > 3 || (X86_evex_feature_maps[code[4]] & (1u << map)))
		return 0;
#ifdef CS_X86_WORD_EVEX
	/* A miss must let the ordinary iterator own extension dispatch. */
	return readEvexPublicScan(code, size);
#else
	const uint32_t record = readEvexPublicScan(code, size);
	return record ? record : X86_EARLY_EVEX_CANONICAL;
#endif
}
#endif
