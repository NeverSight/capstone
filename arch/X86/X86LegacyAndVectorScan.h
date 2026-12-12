/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#ifndef CS_X86_LEGACY_AND_VECTOR_SCAN_H
#define CS_X86_LEGACY_AND_VECTOR_SCAN_H

static uint32_t readVex3Plan(const uint8_t *code, size_t size)
{
	if (size < 4)
		return 0;
	const unsigned map = code[1] & 31;
	const unsigned payload = code[2], opcode = code[3];
	if (map < 1 || map > 3 ||
	    X86_vexFeatureFamily(map, opcode) != X86_VEX_FEATURE_NONE)
		return 0;
	/* Map 0F with W=0 shares all public decisions with two-byte VEX. */
	if (map == 1 && !(payload & 0x80)) {
		const uint32_t word = readVex2Plan(code + 1, size - 1);
		return word ? word + 1 : 0;
	}
	const unsigned selector = (payload & 7) | ((payload >> 4) & 8);
	const unsigned row = x86Vex3OpcodeRows[map - 1][opcode];
	unsigned plan = x86Vex3PublicRows[row][selector];
	if (plan & 0x8000) {
		if (size < 5)
			return 0;
		plan = x86Vex3FormPlans[plan & 0x7fff][code[4] >= 0xc0];
	}
	return finishVexPlan(code, size, 4, payload, plan);
}

#ifdef X86_MIXED_PUBLIC_PACKED_SCAN
CS_DECODE_INLINE uint32_t readFirst32(const uint8_t *code, size_t size)
#else
static uint32_t readFirst32(const uint8_t *code, size_t size)
#endif
{
	const unsigned plan = x86Batch32Primary[code[0]];
	if (plan)
		return readPrimary(code, size, plan);
	if (code[0] == 0xc5 && size >= 3 && (code[1] & 0xc0) == 0xc0)
		return readVex2Plan(code, size);
#ifdef CAPSTONE_PE32_SECONDARY_SCAN
	return readSecondary32(code, size);
#else
	return 0;
#endif
}

/* The offset includes the 0F escape. All extents in the projected
 * descriptors start at the secondary opcode, just as readPrimary expects. */
static uint32_t readSecondary64(const uint8_t *code, size_t size,
				unsigned offset, bool wide_operand,
				bool operand_prefix)
{
	if (offset >= size)
		return 0;
	const uint32_t *plans;
	if (operand_prefix)
		plans = wide_operand ? x86Batch64RexWOpSizeSecondary :
				       x86Batch64OpSizeSecondary;
	else
		plans = wide_operand ? x86Batch64RexWSecondary :
				       x86Batch64Secondary;
	const unsigned plan = plans[code[offset]];
	const uint32_t word =
		plan ? readPrimary(code + offset, size - offset, plan) : 0;
	return word ? word + offset : 0;
}

#ifdef X86_MIXED_PUBLIC_PACKED_SCAN
CS_DECODE_INLINE uint32_t readFirst64(const uint8_t *code, size_t size)
#else
static uint32_t readFirst64(const uint8_t *code, size_t size)
#endif
{
	const unsigned byte = code[0];
	if ((byte & 0xf0) == 0x40) {
		if (size < 2)
			return 0;
		const unsigned opcode = code[1];
		if (opcode == 0x0f)
			return readSecondary64(code, size, 2, byte & 8, false);
		/* getIDForMode repairs 90 with REX.B to XCHG. */
		if (opcode == 0x90 && (byte & 1))
			return 0;
		const unsigned plan = (byte & 8 ? x86Batch64RexWPrimary :
						  x86Batch64Primary)[opcode];
		const uint32_t word =
			plan ? readPrimary(code + 1, size - 1, plan) : 0;
		return word ? word + 1 : 0;
	}
	const unsigned primary = x86Batch64Primary[byte];
	if (primary)
		return readPrimary(code, size, primary);
	if (byte == 0x0f)
		return readSecondary64(code, size, 1, false, false);
	if (byte == 0x66 && size >= 3) {
		const bool rex = (code[1] & 0xf0) == 0x40;
		if (code[1 + rex] == 0x0f)
			return readSecondary64(code, size, 2 + rex,
					       rex && (code[1] & 8), true);
	}
	if (byte == 0xc5)
		return readVex2Plan(code, size);
	if (byte == 0xc4)
		return readVex3Plan(code, size);
#ifdef X86_BATCH_EVEX_PLANS
	if (byte == 0x62 && size >= 6) {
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
		unsigned id, length;
		if (X86_readEvexScanPlan(code, size, &id, &length))
			return (id << 8) | length;
	}
#endif
	if ((byte & 0xfe) == 0xf2 && size >= 3)
		return readRepeatSecondary64(code, size);
	return 0;
}

#ifdef X86_SHARED_PACKED_SCAN
/* Return the same public opcode and extent that the native batch loop uses. */
uint32_t X86_readPackedScanRecord(cs_mode mode, const uint8_t *code, size_t size)
{
	if (mode == CS_MODE_64)
		return readFirst64(code, size);
	if (mode == CS_MODE_32)
		return readFirst32(code, size);
	return 0;
}
#endif

#endif
