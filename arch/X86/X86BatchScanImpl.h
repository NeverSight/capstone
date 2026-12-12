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

#define X86_PACKED_REPEAT64
#include "X86PackedScanPlan.h"
#undef X86_PACKED_REPEAT64

#include "X86LegacyAndVectorScan.h"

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
