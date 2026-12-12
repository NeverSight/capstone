/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#if !defined(CS_X86_PACKED_SCAN_PLAN_H) || defined(X86_PE32_SCAN_PREFIX_ONLY)
#define CS_X86_PACKED_SCAN_PLAN_H
#ifndef X86_PE32_SCAN_PREFIX_ONLY

/* Number of bytes following the ModR/M byte in 32- and 64-bit addressing. */
static bool addressBytes(const uint8_t *code, size_t size, unsigned offset,
			 unsigned *tail)
{
	if (size <= offset)
		return false;
	const uint8_t modrm = code[offset];
	if (modrm >= 0xc0) {
		*tail = 0;
		return true;
	}
	static const uint8_t lengths[3][8] = { { 0, 0, 0, 0, 1, 4, 0, 0 },
					       { 1, 1, 1, 1, 2, 1, 1, 1 },
					       { 4, 4, 4, 4, 5, 4, 4, 4 } };
	unsigned length = lengths[modrm >> 6][modrm & 7];
	if ((modrm & 0xc7) == 4) {
		if (size <= offset + 1)
			return false;
		if ((code[offset + 1] & 7) == 5)
			length += 4;
	}
	*tail = length;
	return true;
}

static uint32_t readPrimary(const uint8_t *code, size_t size, unsigned plan)
{
	if (plan & X86_BATCH_REG_GROUP) {
		if (size < 2)
			return 0;
		const uint8_t mr = code[1];
		plan = x86BatchRegGroups[plan & ~X86_BATCH_REG_GROUP]
					[((mr >> 3) & 7) + (mr >= 0xc0 ? 8 : 0)];
		if (!plan)
			return 0;
	}
	unsigned length = plan & 15;
	if (plan & 0x10) {
		unsigned tail;
		if (!addressBytes(code, size, 1, &tail))
			return 0;
		length += tail;
	}
	return length <= size ? (plan & ~0xffu) | length : 0;
}

#ifdef X86_PACKED_REPEAT64
/* The caller already checked for F2/F3 and at least three bytes. The
 * secondary plans encode the same public ID and bounded length as the
 * canonical scan. A zero record leaves the instruction to that scan. */
CS_DECODE_INLINE uint32_t readRepeatSecondary64(const uint8_t *code, size_t size)
{
	const bool rex = (code[1] & 0xf0) == 0x40;
	const unsigned offset = 2 + rex;
	if (code[offset - 1] != 0x0f || size <= offset)
		return 0;
	const bool wide = rex && (code[1] & 8);
#ifdef X86_COMPACT_REPEAT64_SCAN
	const uint16_t *plans =
#else
	const uint32_t *plans =
#endif
		code[0] == 0xf2 ?
			(wide ? x86Batch64RexWF2Secondary : x86Batch64F2Secondary) :
			(wide ? x86Batch64RexWF3Secondary : x86Batch64F3Secondary);
	unsigned plan = plans[code[offset]];
#ifdef X86_COMPACT_REPEAT64_SCAN
	/* Group records have no length. Direct rows keep a nonzero extent. */
	if ((plan & 15) == 0 && plan)
		plan = X86_BATCH_REG_GROUP | ((plan >> 5) - 1);
	else
		plan = ((plan & ~31u) << 3) | (plan & 31);
#endif
	const uint32_t word = plan ? readPrimary(code + offset, size - offset, plan) : 0;
	return word ? word + offset : 0;
}

#endif

CS_DECODE_INLINE uint32_t finishVexPlan(const uint8_t *code, size_t size,
					unsigned modrm_offset, unsigned payload,
					unsigned plan)
{
	if (!plan)
		return 0;
	if ((plan & 2) && (payload & 0x78) != 0x78)
		return 0;
	unsigned end = modrm_offset;
	if (plan & 4) {
		unsigned tail;
		if (!addressBytes(code, size, modrm_offset, &tail))
			return 0;
		end = modrm_offset + 1 + tail;
	}
	end += plan & 1;
	if (end > size)
		return 0;
	return ((plan >> 3) << 8) | end;
}

/* Every admitted plan has the same public ID, reserved-vvvv rule and
 * immediate extent as all of its canonical ModR/M outcomes. */
static uint32_t readVex2Plan(const uint8_t *code, size_t size)
{
	if (size < 3)
		return 0;
	const unsigned payload = code[1];
	unsigned plan = x86Vex2PublicPlans[payload & 3][code[2]];
	if (plan & (X86_VEX2_PUBLIC_LENGTH | X86_VEX2_PUBLIC_GROUP)) {
#if X86_HAS_VEX2_LENGTH_PLANS
		if (plan & X86_VEX2_PUBLIC_LENGTH)
			plan = x86Vex2LengthPlans[plan &
						  (X86_VEX2_PUBLIC_LENGTH - 1)]
						 [(payload >> 2) & 1];
#endif
#if X86_HAS_VEX2_PUBLIC_GROUPS
		if (plan & X86_VEX2_PUBLIC_GROUP) {
			if (size < 4)
				return 0;
			const unsigned modrm = code[3];
			plan = x86Vex2PublicGroups[plan &
						   (X86_VEX2_PUBLIC_GROUP - 1)]
						  [((modrm >> 3) & 7) +
						   (modrm >= 0xc0 ? 8 : 0)];
		}
#endif
	}
	return finishVexPlan(code, size, 3, payload, plan);
}

#endif

#ifdef CAPSTONE_PE32_SECONDARY_SCAN
/* The legacy SSE prefix selects a projected 32-bit 0F map. All
 * packed extents start at the secondary opcode, as in the 64-bit reader. */
#if defined(X86_PE32_SCAN_PREFIX_ONLY)
static inline __attribute__((always_inline)) uint32_t
readEarlySSE32(const uint8_t *code, size_t size)
#else
static inline uint32_t readSecondary32(const uint8_t *code, size_t size)
#endif
{
	const uint32_t *plans;
	unsigned offset;
	const unsigned lead = code[0];

	if (lead == 0x0f) {
		offset = 1;
		plans = x86Batch32Secondary;
	} else {
		if (size < 3 || code[1] != 0x0f)
			return 0;
		offset = 2;
		if (lead == 0x66)
			plans = x86Batch32OpSizeSecondary;
		else if (lead == 0xf2)
			plans = x86Batch32F2Secondary;
		else if (lead == 0xf3)
			plans = x86Batch32F3Secondary;
		else
			return 0;
	}
	if (size <= offset)
		return 0;
	unsigned plan = plans[code[offset]];
	if (plan & X86_BATCH_REG_GROUP) {
		if (size <= offset + 1)
			return 0;
		const unsigned mr = code[offset + 1];
		plan = x86Batch32LegacyGroups[plan & ~X86_BATCH_REG_GROUP]
					    [((mr >> 3) & 7) + (mr >= 0xc0 ? 8 : 0)];
	}
	const uint32_t word = plan ? readPrimary(code + offset, size - offset, plan) : 0;
	return word ? word + offset : 0;
}
#endif

#endif
