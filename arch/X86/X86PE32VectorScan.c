/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#include "../../cs_disasm_internal.h"
#include "X86FeatureExtension.h"

#pragma clang section text = ".cs_x86_pe32_fallback_text" rodata = ".cs_x86_pe32_fallback_rodata"

#define X86_DEFINE_VEX2_PUBLIC_PLANS
#include "X86GenVexPublicPlans.inc"
#undef X86_DEFINE_VEX2_PUBLIC_PLANS
#define CAPSTONE_PE32_SECONDARY_SCAN
#define X86_PE32_SCAN_DATA __attribute__((section(".cs_x86_pe32_fallback_rodata")))
#define X86_COMPACT_REPEAT64_SCAN
#define X86_REPEAT64_SCAN_DATA __attribute__((section(".cs_x86_amd64_repeat_scan_rodata")))
#include "X86GenBatchPrimary.inc"
#undef X86_REPEAT64_SCAN_DATA
#undef X86_PE32_SCAN_DATA

#define X86_PACKED_REPEAT64
#include "X86PackedScanPlan.h"
#undef X86_PACKED_REPEAT64
#undef X86_COMPACT_REPEAT64_SCAN
#undef CAPSTONE_PE32_SECONDARY_SCAN

#define X86_DEFINE_VEX3_PUBLIC_PLANS32
#include "X86GenVexPublicPlans32.inc"
#undef X86_DEFINE_VEX3_PUBLIC_PLANS32
/* The legacy 32-bit LDS/LES opcodes share these initial bytes.
 * Both inverted address extensions must be set before resolving VEX3. */
static inline __attribute__((always_inline)) uint32_t readVex3Plan32(const uint8_t *code, size_t size)
{
	if (size < 4 || (code[1] & 0xc0) != 0xc0)
		return 0;
	const unsigned map = code[1] & 31;
	const unsigned payload = code[2], opcode = code[3];
	if (map < 2 || map > 3 ||
	    X86_vexFeatureFamily(map, opcode) != X86_VEX_FEATURE_NONE)
		return 0;
	/* For W=1, use a row only when both legacy-mode lookups agree. */
	const unsigned selector = (payload & 7) | ((payload >> 4) & 8);
	const unsigned row = x86Vex3OpcodeRows32[map - 1][opcode];
	unsigned plan = x86Vex3PublicRows32[row][selector];
	if (plan & 0x8000) {
		if (size < 5)
			return 0;
		plan = x86Vex3FormPlans32[plan & 0x7fff][code[4] >= 0xc0];
	}
	return finishVexPlan(code, size, 4, payload, plan);
}

#ifdef X86_MIXED_PUBLIC_PACKED_SCAN
/* The public scan dispatcher already checked the exact mode and bare C4. */
CAPSTONE_INTERNAL __attribute__((nouwtable, section(".cs_x86_public_packed_scan_text")))
uint32_t X86_readBareVex3Scan32(const uint8_t *code, size_t size)
{
	return readVex3Plan32(code, size);
}
#endif

/* Only complete VEX encodings and known secondary SIMD records are fast. */
static bool tryPE32VectorScan(const uint8_t *code, size_t size, MCInst *instr, uint16_t *length)
{
	uint32_t record = 0;
	if (code[0] == 0xc4)
		record = readVex3Plan32(code, size);
	else if (code[0] == 0xc5 && size >= 3 && (code[1] & 0xc0) == 0xc0)
		record = readVex2Plan(code, size);
	else if (code[0] == 0x66 || code[0] == 0xf2 || code[0] == 0xf3)
		record = readSecondary32(code, size);
	if (!record)
		return false;
	instr->Opcode = 0;
	instr->OpcodePub = record >> 8;
	instr->popcode_adjust = 0;
	*length = (uint8_t)record;
	return true;
}

CAPSTONE_INTERNAL bool
X86_decodeGenericScanCanonical(const uint8_t *code, size_t size, cs_mode mode,
			       MCInst *instr, uint16_t *length);

static __attribute__((noinline, nouwtable, section(".cs_x86_amd64_repeat_scan_text")))
bool decodeGenericScanOtherMode(const uint8_t *code, size_t size, cs_mode mode,
                                MCInst *instr, uint16_t *length)
{
	if (mode == CS_MODE_64 && size >= 3 && (code[0] & 0xfe) == 0xf2) {
		const uint32_t record = readRepeatSecondary64(code, size);
		if (record) {
			instr->Opcode = 0;
			instr->OpcodePub = record >> 8;
			instr->popcode_adjust = 0;
			*length = (uint8_t)record;
			return true;
		}
	}
	__attribute__((musttail)) return X86_decodeGenericScanCanonical(
		code, size, mode, instr, length);
}

CAPSTONE_INTERNAL bool
X86_decodeGenericScanWithPE32(const uint8_t *code, size_t size, cs_mode mode,
			     MCInst *instr, uint16_t *length)
{
	if (mode != CS_MODE_32) {
		__attribute__((musttail)) return decodeGenericScanOtherMode(
			code, size, mode, instr, length);
	}
	if (size && tryPE32VectorScan(code, size, instr, length))
		return true;
	__attribute__((musttail)) return X86_decodeGenericScanCanonical(
		code, size, mode, instr, length);
}

/* The generated plan excludes source-owned VEX families and incomplete
 * records. Bare C4 cannot have duplicate leading prefixes. */
CAPSTONE_INTERNAL __attribute__((nouwtable, section(".cs_x86_pe32_vex_entry_text"))) x86_feature_decode_result
X86_decodeLegacyOrVexScanFeature(csh ud, const uint8_t *code, size_t size, MCInst *instr,
		     uint16_t *length, uint8_t opcode)
{
	const cs_struct *handle = (const cs_struct *)(uintptr_t)ud;
	if (opcode == 0xc4 && handle->mode == CS_MODE_32 && size >= 4 && code[0] == 0xc4) {
		const uint32_t record = readVex3Plan32(code, size);
		if (record) {
			instr->Opcode = 0;
			instr->OpcodePub = record >> 8;
			instr->popcode_adjust = 0;
			*length = (uint8_t)record;
			return X86_FEATURE_DECODED;
		}
	}
	__attribute__((musttail)) return X86_decodeFeatureExtensionSlow(
		ud, code, size, instr, length, opcode);
}

#define CAPSTONE_PE32_SECONDARY_SCAN
#define X86_PE32_SCAN_PREFIX_ONLY
#include "X86PackedScanPlan.h"
#undef X86_PE32_SCAN_PREFIX_ONLY
#undef CAPSTONE_PE32_SECONDARY_SCAN


CAPSTONE_INTERNAL CS_PRESERVE_MOST bool
X86_decodeLegacyPrefixedCanonical(csh ud, const uint8_t *code, size_t size,
			      cs_insn *insn, X86ScanResult *result);

/* The original prefix owner is retained for encodings outside the packed rows. */
CAPSTONE_INTERNAL CS_PRESERVE_MOST __attribute__((nouwtable,
    section(".cs_x86_pe32_sse_scan_text"))) bool
X86_decodePE32MandatoryPrefix(csh ud, const uint8_t *code, size_t size,
			   cs_insn *insn, X86ScanResult *result)
{
	if (((const cs_struct *)(uintptr_t)ud)->mode == CS_MODE_32 &&
	    size >= 3 && code[1] == 0x0f &&
	    (code[0] == 0x66 || (code[0] & 0xfe) == 0xf2)) {
		const uint32_t record = readEarlySSE32(code, size);
		if (record) {
			*result = (X86ScanResult){ 0, record >> 8, (uint8_t)record, 0 };
			return true;
		}
	}
	__attribute__((musttail)) return X86_decodeLegacyPrefixedCanonical(
		ud, code, size, insn, result);
}
