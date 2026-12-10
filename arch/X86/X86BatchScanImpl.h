/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#ifndef CAPSTONE_X86_BATCH_SCAN_IMPL_H
#define CAPSTONE_X86_BATCH_SCAN_IMPL_H

#ifdef CAPSTONE_HAS_X86
/* Keep the optional static iterator and its tables in their own ELF sections. */
#if defined(__ELF__) && defined(__clang__)
#ifdef X86_PE32_BATCH_READER
#pragma clang section text = ".cs_x86_pe32_scan_text" rodata = \
	".cs_x86_pe32_scan_rodata"
#else
#pragma clang section text = ".cs_x86_native_batch_text" rodata = \
	".cs_x86_native_batch_rodata"
#endif
#endif
#include "X86ScanAdapter.h"
#include "../../cs_priv.h"

#if !defined(CAPSTONE_X86_REDUCE) && !defined(CAPSTONE_X86_SCAN_ADAPTER)
#include "../../cs_disasm_internal.h"
#define X86_DEFINE_VEX3_PUBLIC_PLANS
#define X86_DEFINE_VEX2_PUBLIC_PLANS
#include "X86GenVexPublicPlans.inc"
#undef X86_DEFINE_VEX2_PUBLIC_PLANS
#undef X86_DEFINE_VEX3_PUBLIC_PLANS
#ifdef CAPSTONE_PE32_SECONDARY_SCAN
#if defined(__ELF__)
#define X86_PE32_SCAN_DATA __attribute__((section(".cs_x86_pe32_scan_rodata")))
#else
#define X86_PE32_SCAN_DATA
#endif
#endif
#include "X86GenBatchPrimary.inc"
#undef X86_PE32_SCAN_DATA
#include "X86FeatureExtension.h"
#if !defined(CAPSTONE_DIET) && defined(CAPSTONE_USE_SYS_DYN_MEM) && \
	!defined(CAPSTONE_HAS_OSXKERNEL) && !defined(_KERNEL_MODE) && \
	!defined(_WIN32_WCE)
#define X86_BATCH_EVEX_PLANS
#define X86_EVEX_SCAN_RODATA ".cs_x86_native_batch_rodata"
#define X86_EVEX_TRANSFER_RODATA X86_EVEX_SCAN_RODATA
#define X86_EVEX_BATCH_PACKED
#include "X86EvexScanPlan.h"
#define X86_ROUNDED_SCAN_IDS
#include "X86RoundedRegisterPlan.h"
#undef X86_ROUNDED_SCAN_IDS
#include "X86EvexAdmission.h"
#define X86_SHIFT_SCAN_IDS
#include "X86GenEvexShiftOutput.inc"
#undef X86_SHIFT_SCAN_IDS
#endif

#include "X86PackedScanPlan.h"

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

static uint32_t readFirst32(const uint8_t *code, size_t size)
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

static uint32_t readFirst64(const uint8_t *code, size_t size)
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
	if ((byte & 0xfe) == 0xf2 && size >= 3) {
		const bool rex = (code[1] & 0xf0) == 0x40;
		const unsigned offset = 2 + rex;
		if (code[offset - 1] == 0x0f && size > offset) {
			const bool wide = rex && (code[1] & 8);
			const uint32_t *plans =
				byte == 0xf2 ?
					(wide ? x86Batch64RexWF2Secondary :
						x86Batch64F2Secondary) :
					(wide ? x86Batch64RexWF3Secondary :
						x86Batch64F3Secondary);
			const unsigned plan = plans[code[offset]];
			const uint32_t word = plan ? readPrimary(code + offset,
								 size - offset,
								 plan) :
						     0;
			return word ? word + offset : 0;
		}
	}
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

CS_DECODE_INLINE X86ScanBatchResult scanBatch(csh ud, const uint8_t *code,
					      size_t size, uint64_t address,
					      uint32_t *output, size_t capacity,
					      bool wide)
{
	cs_struct *handle = (cs_struct *)(uintptr_t)ud;
	X86ScanBatchResult batch = { 0, 0 };
	cs_insn insn = { 0 };
	handle->errnum = CS_ERR_OK;
	while (batch.count < capacity && size) {
		uint32_t packed = wide ? readFirst64(code, size) :
					 readFirst32(code, size);
		if (!packed) {
#ifdef X86_BATCH_FALLBACK_ADDRESS
			insn.address = address + batch.bytes;
#else
			insn.address = address;
#endif
			X86ScanResult result;
			if (!X86_getInstructionScanResult(ud, code, size, &insn,
							  &result))
				break;
			finish_x86_scan(handle, &insn, &result, code, false,
					false);
			packed = (insn.id << 8) | result.length;
		}
		output[batch.count++] = packed;
		const unsigned length = packed & 0xff;
		batch.bytes += length;
		code += length;
		size -= length;
#ifndef X86_BATCH_FALLBACK_ADDRESS
		address += length;
#endif
	}
	return batch;
}

#ifndef X86_PE32_BATCH_READER
/* The width is constant throughout this loop. */
#if defined(__ELF__) && defined(__clang__)
__attribute__((noinline, section(".cs_x86_batch32_text")))
#elif defined(_MSC_VER)
__declspec(noinline)
#elif defined(__GNUC__)
__attribute__((noinline))
#endif
static X86ScanBatchResult scanBatch32(csh ud, const uint8_t *code, size_t size,
				      uint64_t address, uint32_t *output,
				      size_t capacity)
{
	return scanBatch(ud, code, size, address, output, capacity, false);
}

/* The width is constant throughout this loop. */
#if defined(__ELF__) && defined(__clang__)
__attribute__((noinline, section(".cs_x86_batch64_text")))
#elif defined(_MSC_VER)
__declspec(noinline)
#elif defined(__GNUC__)
__attribute__((noinline))
#endif
static X86ScanBatchResult scanBatch64(csh ud, const uint8_t *code, size_t size,
				      uint64_t address, uint32_t *output,
				      size_t capacity)
{
	return scanBatch(ud, code, size, address, output, capacity, true);
}
#endif
#endif

#if !defined(CAPSTONE_X86_REDUCE) && !defined(CAPSTONE_X86_SCAN_ADAPTER)
static inline bool canScanNativeBatch(cs_struct *handle, const uint8_t *code,
				       size_t size, uint32_t *output, size_t capacity)
{
	return handle && use_x86_scan(handle) && !handle->skipdata && code &&
	       output && capacity && size && handle->insn_id == X86_get_insn_id &&
	       handle->disasm == X86_getInstruction;
}
#endif

#ifndef X86_PE32_BATCH_READER
CAPSTONE_INTERNAL
X86ScanBatchResult X86_scanNativeBatch(csh ud, const uint8_t *code, size_t size,
				       uint64_t address, uint32_t *output,
				       size_t capacity)
{
#if !defined(CAPSTONE_X86_REDUCE) && !defined(CAPSTONE_X86_SCAN_ADAPTER)
	cs_struct *handle = (cs_struct *)(uintptr_t)ud;
	if (canScanNativeBatch(handle, code, size, output, capacity)) {
		if (handle->mode == CS_MODE_32)
			return scanBatch32(ud, code, size, address, output,
					   capacity);
		if (handle->mode == CS_MODE_64)
			return scanBatch64(ud, code, size, address, output,
					   capacity);
	}
#endif
	return X86_scanBatch(ud, code, size, address, output, capacity);
}

#ifdef X86_PE32_SCAN_BASELINE_ALIAS
CAPSTONE_INTERNAL X86ScanBatchResult
X86_scanBaselineBatch(csh ud, const uint8_t *code, size_t size, uint64_t address,
		      uint32_t *output, size_t capacity)
	__attribute__((alias("X86_scanNativeBatch")));
#endif

#else
CAPSTONE_INTERNAL X86ScanBatchResult
X86_scanBaselineBatch(csh ud, const uint8_t *code, size_t size, uint64_t address,
		      uint32_t *output, size_t capacity);

/* The mixed static link selects the extended reader once per native batch. */
CAPSTONE_INTERNAL X86ScanBatchResult
__wrap_X86_scanNativeBatch(csh ud, const uint8_t *code, size_t size,
			  uint64_t address, uint32_t *output, size_t capacity)
{
	cs_struct *handle = (cs_struct *)(uintptr_t)ud;
	if (canScanNativeBatch(handle, code, size, output, capacity) &&
	    handle->mode == CS_MODE_32)
		return scanBatch(ud, code, size, address, output, capacity, false);

	return X86_scanBaselineBatch(ud, code, size, address, output, capacity);
}
#endif
#endif

#endif
