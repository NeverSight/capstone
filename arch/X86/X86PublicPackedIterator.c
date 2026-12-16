/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#pragma clang section text = ".cs_x86_public_packed_scan_text" rodata = ".cs_x86_public_packed_scan_rodata"
#define CAPSTONE_PE32_SECONDARY_SCAN
#include "X86ScanAdapter.h"
#include "../../cs_priv.h"

#include "../../cs_disasm_internal.h"
#define X86_DEFINE_VEX3_PUBLIC_PLANS
#define X86_DEFINE_VEX2_PUBLIC_PLANS
#include "X86GenVexPublicPlans.inc"
#undef X86_DEFINE_VEX2_PUBLIC_PLANS
#undef X86_DEFINE_VEX3_PUBLIC_PLANS
#ifdef CAPSTONE_PE32_SECONDARY_SCAN
#if defined(__ELF__)
#define X86_PE32_SCAN_DATA __attribute__((section(".cs_x86_public_packed_scan_rodata")))
#else
#define X86_PE32_SCAN_DATA
#endif
#endif
#define X86_LEGACY16_SCAN __attribute__((section(".cs_x86_legacy16_scan_rodata")))
#include "X86GenBatchPrimary.inc"
#undef X86_LEGACY16_SCAN
#undef X86_PE32_SCAN_DATA
#include "X86FeatureExtension.h"
#if !defined(CAPSTONE_DIET) && defined(CAPSTONE_USE_SYS_DYN_MEM) && \
	!defined(CAPSTONE_HAS_OSXKERNEL) && !defined(_KERNEL_MODE) && \
	!defined(_WIN32_WCE)
#define X86_BATCH_EVEX_PLANS
#define X86_EVEX_SCAN_RODATA ".cs_x86_public_packed_scan_rodata"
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

CAPSTONE_INTERNAL bool
cs_disasm_iter_default(csh ud, const uint8_t **code, size_t *size,
		      uint64_t *address, cs_insn *insn);

CAPSTONE_INTERNAL uint32_t
X86_readBareVex3Scan32(const uint8_t *code, size_t size);

CAPSTONE_INTERNAL
__attribute__((nouwtable, section(".cs_x86_public_packed_scan_text")))
bool X86_disasmIterPacked32(csh ud, const uint8_t **code, size_t *size,
			   uint64_t *address, cs_insn *insn)
{
	cs_struct *handle = (cs_struct *)(uintptr_t)ud;
	handle->errnum = CS_ERR_OK;
	insn->address = *address;
	const uint8_t *const first = *code;
	const size_t available = *size;
	const uint32_t word = *first == 0xc4 ? X86_readBareVex3Scan32(first, available) :
					    readFirst32(first, available);
	if (!word)
		__attribute__((musttail)) return cs_disasm_iter_default(
			ud, code, size, address, insn);

	const uint16_t length = (uint8_t)word;
	insn->id = word >> 8;
	insn->size = length;
	fill_insn_without_text(insn, 0, first, true);
	cs_disasm_iter_advance(code, size, address, length);
	return true;
}

CAPSTONE_INTERNAL
__attribute__((nouwtable, section(".cs_x86_public_packed_scan_text")))
bool X86_disasmIterPacked64(csh ud, const uint8_t **code, size_t *size,
			   uint64_t *address, cs_insn *insn)
{
	cs_struct *handle = (cs_struct *)(uintptr_t)ud;
	handle->errnum = CS_ERR_OK;
	insn->address = *address;
	const uint8_t *const first = *code;
	const size_t available = *size;
	const uint32_t word = readFirst64(first, available);
	if (!word)
		__attribute__((musttail)) return cs_disasm_iter_default(
			ud, code, size, address, insn);

	const uint16_t length = (uint8_t)word;
	insn->id = word >> 8;
	insn->size = length;
	fill_insn_without_text(insn, 0, first, true);
	cs_disasm_iter_advance(code, size, address, length);
	return true;
}

#include "X86Legacy16Output.h"
