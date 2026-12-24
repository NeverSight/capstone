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
/* Only the mixed reader has the expanded projections. In the raw
 * archive the weak entry returns zero and we keep the normal fallback. */
CAPSTONE_INTERNAL uint32_t
X86_decodeEarlyEVEXScan(const uint8_t *code, size_t size);

static bool X86_readAdditionalEVEXScan(const uint8_t *code, size_t size,
				       unsigned *id, unsigned *length);

#include "X86EvexTransfer.h"
#define X86_EVEX_SCAN_MISS X86_readAdditionalEVEXScan
#define X86_BATCH_EVEX_PLANS
#define X86_EVEX_SCAN_RODATA ".cs_x86_public_packed_scan_rodata"
#define X86_EVEX_TRANSFER_RODATA X86_EVEX_SCAN_RODATA
#define X86_EVEX_BATCH_PACKED
#include "X86EvexScanPlan.h"
#undef X86_EVEX_SCAN_MISS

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

#ifdef X86_BATCH_EVEX_PLANS
static __attribute__((noinline, nouwtable,
		      section(".cs_x86_amd64_mask_text"))) bool
X86_readAdditionalEVEXScan(const uint8_t *code, size_t size, unsigned *id,
			   unsigned *length)
{
	if (code[5] < 0xc0) {
		const unsigned transfer = (code[3] & 7) ?
						  X86_maskedMoveID(code) :
						  X86_evexTransferID(code);
		if (transfer) {
			unsigned tail;
			if (!addressBytes(code, size, 5, &tail) || size < 6 + tail)
				return false;
			*id = transfer;
			*length = 6 + tail;
			return true;
		}
	}
	if (X86_EVEX_PREFIX_REJECTS(code, size, code[2] & 3))
		return false;
	const uint32_t record = X86_decodeEarlyEVEXScan(code, size);
	/* Zero and the canonical decoder sentinel have no instruction ID. */
	if (!(record >> 8))
		return false;
	*id = record >> 8;
	*length = (uint8_t)record;
	return true;
}
#endif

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

/* These records are only considered after the ordinary plans declined
 * a bare AMD64 opcode. VEX3 uses a separate byte for inverted R. */
static inline __attribute__((always_inline)) uint32_t
readOther64(const uint8_t *p, size_t size)
{
	if (p[0] == 0xc5) {
		/* Non-extended mask register, reserved vvvv and L=0.
		 * 90 accepts a register or memory, 91 stores to memory
		 * and 92 reads a general register. Leave 93 to its plan. */
		if (size < 4 || (p[1] & 0xfe) != 0xf8 || p[2] - 0x90u > 2)
			return 0;
		const unsigned id = (p[1] & 1) ? X86_INS_KMOVB : X86_INS_KMOVW;
		if (p[3] >= 0xc0)
			return p[2] == 0x91 ? 0 : (id << 8) | 4;
		unsigned tail;
		if (p[2] == 0x92 || !addressBytes(p, size, 3, &tail) ||
		    size < 4 + tail)
			return 0;
		return (id << 8) | (4 + tail);
	}
	if (p[0] == 0x66 && size >= 2) {
		if (p[1] == 0x90)
			return (X86_INS_NOP << 8) | 2;
		/* 66 [66] 2E 0F 1F /0. A segment override doesn't change
		 * address length, including mod=00 with no SIB base. */
		const unsigned cs = 1 + (p[1] == 0x66);
		if (size < cs + 4 || p[cs] != 0x2e || p[cs + 1] != 0x0f ||
		    p[cs + 2] != 0x1f || (p[cs + 3] & 0x38) ||
		    p[cs + 3] >= 0xc0)
			return 0;
		unsigned tail;
		if (!addressBytes(p, size, cs + 3, &tail) ||
		    size < cs + 4 + tail)
			return 0;
		return (X86_INS_NOP << 8) | (cs + 4 + tail);
	}
	if (p[0] == 0xf3 && size >= 4 && p[1] == 0x0f && p[2] == 0x1e &&
	    (p[3] & 0xfe) == 0xfa)
		return ((p[3] == 0xfa ? X86_INS_ENDBR64 : X86_INS_ENDBR32)
			<< 8) |
		       4;
	if (p[0] != 0x62 || size < 6)
		return 0;
	const unsigned map = p[1] & 15, op = p[4];
	/* EVEX.512 register shuffles have an imm8 even with a merge mask. */
	if (map == 1 && op == 0xc6 && (p[2] & 0x87) == 4 &&
	    (p[3] & 0xf0) == 0x40 && p[5] >= 0xc0 && size >= 7)
		return (X86_INS_VSHUFPS << 8) | 7;
	if (map != 2 || (p[2] & 7) != 5 || (p[3] & 0xe7) != 0x40)
		return 0;
	const bool wide = (p[2] & 0x80) != 0;
	if (p[5] >= 0xc0) {
		if (op != 0x7f || (p[3] & 0x10))
			return 0;
		return ((wide ? X86_INS_VPERMT2PD : X86_INS_VPERMT2PS) << 8) |
		       6;
	}
	/* Unmasked packed ZMM multiply-adds: b only changes the tuple
	 * scale; the compressed displacement still occupies a single byte. */
	unsigned id;
	if (op == 0xa6)
		id = wide ? X86_INS_VFMADDSUB213PD : X86_INS_VFMADDSUB213PS;
	else if (op == 0xa7)
		id = wide ? X86_INS_VFMSUBADD213PD : X86_INS_VFMSUBADD213PS;
	else if (op == 0xb8 && (p[3] & 0x10))
		id = wide ? X86_INS_VFMADD231PD : X86_INS_VFMADD231PS;
	else
		return 0;
	unsigned tail;
	if (!addressBytes(p, size, 5, &tail) || size < 6 + tail)
		return 0;
	return (id << 8) | (6 + tail);
}

static __attribute__((noinline, nouwtable,
		      section(".cs_x86_amd64_vex_text"))) bool
scanOther64(csh ud, const uint8_t **code, size_t *size, uint64_t *address,
	    cs_insn *insn)
{
	const uint8_t *p = *code;
	/* The generated AMD64 FE/FF groups cover every ModR/M. A miss on
	 * either bare opcode is invalid or truncated. Keep skip-data on
	 * the ordinary path, including callbacks with retained detail. */
	if (p[0] >= 0xfe && !((cs_struct *)(uintptr_t)ud)->skipdata)
		return false;
	const uint32_t word = readOther64(p, *size);
	if (!word) {
		__attribute__((musttail)) return cs_disasm_iter_default(
			ud, code, size, address, insn);
	}
	const uint16_t length = (uint8_t)word;
	insn->id = word >> 8;
	insn->size = length;
	fill_insn_without_text(insn, 0, p, true);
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
		__attribute__((musttail)) return scanOther64(ud, code, size,
							      address, insn);

	const uint16_t length = (uint8_t)word;
	insn->id = word >> 8;
	insn->size = length;
	fill_insn_without_text(insn, 0, first, true);
	cs_disasm_iter_advance(code, size, address, length);
	return true;
}

#include "X86Legacy16Output.h"

CAPSTONE_INTERNAL void X86_selectLegacy16(cs_struct *handle)
{
	cs_public_iter_reader reader = legacy16Reader(handle);
	if (reader)
		handle->public_iter = reader;
}
