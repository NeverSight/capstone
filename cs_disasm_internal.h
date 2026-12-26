/* Capstone Disassembly Engine */
/* By Nguyen Anh Quynh <aquynh@gmail.com>, 2013-2019 */
/* SPDX-License-Identifier: BSD-3-Clause */

#ifndef CS_DISASM_INTERNAL_H
#define CS_DISASM_INTERNAL_H

#include <string.h>
#include "cs_priv.h"
#include "utils.h"
#ifdef CAPSTONE_HAS_X86
#include "arch/X86/X86Mapping.h"
#include "arch/X86/X86Disassembler.h"
#endif

/* The core owns output and iterator policy in one implementation. With x86
 * enabled, the decoder translation unit instantiates the iterator core so
 * the compiler can combine scan and output state without an extra boundary.
 * Otherwise cs.c instantiates the same iterator. Input validation, option
 * selection and callbacks keep their original order. */
#ifdef X86_SHARED_PACKED_SCAN
CAPSTONE_INTERNAL uint32_t X86_readPackedScanRecord(cs_mode mode,
	const uint8_t *code, size_t size);
#endif
#ifdef CAPSTONE_X86_PUBLIC_OUTPUT
CAPSTONE_INTERNAL CS_PRESERVE_MOST bool
X86_decodePublicRecord(cs_struct *handle, const uint8_t *code, size_t size,
		       cs_insn *insn, uint16_t *insn_size, bool batch);
#endif
/* The public iterator can enter a fixed x86 reader once. Misses from that
 * reader call the same full decoder with the ordinary iterator request. */
#if defined(CAPSTONE_X86_PUBLIC_FIXED_RECORD) && !defined(CS_X86_SHARED_ITERATOR)
typedef uint8_t cs_record_request;
enum { CS_RECORD_PUBLIC_ITER = 2 };
#else
typedef bool cs_record_request;
#endif
#if defined(CAPSTONE_X86_PUBLIC_FIXED_RECORD) || defined(CAPSTONE_X86_DIRECT_PUBLIC_RECORD)
CAPSTONE_INTERNAL bool X86_decodeFixedRecord32(cs_struct *handle,
		const uint8_t *code, size_t size, cs_insn *insn, uint16_t *length);
/* Keep live iterator state in registers across this fixed record so the
 * public dispatcher can tail-call it on AArch64. */
#if defined(CAPSTONE_X86_PRESERVE_FIXED_RECORD) && defined(CAPSTONE_X86_DIRECT_PUBLIC_RECORD)
#define X86_FIXED_RECORD_CC64 CS_PRESERVE_MOST
#else
#define X86_FIXED_RECORD_CC64
#endif
CAPSTONE_INTERNAL X86_FIXED_RECORD_CC64 bool X86_decodeFixedRecord64(cs_struct *handle,
		const uint8_t *code, size_t size, cs_insn *insn, uint16_t *length);
#endif
CAPSTONE_INTERNAL CS_PRESERVE_MOST bool
cs_decode_full_insn(cs_struct *handle, const uint8_t *code, size_t size,
		    cs_insn *insn, uint16_t *insn_size, cs_record_request request);
#if defined(CAPSTONE_X86_DEDICATED_OUTPUT) && defined(__clang__) && \
	defined(__x86_64__)
CAPSTONE_INTERNAL CS_PRESERVE_MOST bool
cs_decode_full_insn_body(cs_struct *handle, const uint8_t *code, size_t size,
			 cs_insn *insn, uint16_t *insn_size, bool batch);
#endif
CAPSTONE_INTERNAL CS_PRESERVE_MOST bool
cs_disasm_iter_skipdata(struct cs_struct *handle, const uint8_t **code,
			size_t *size, uint64_t *address, cs_insn *insn);
#ifndef CAPSTONE_DIET
CAPSTONE_INTERNAL void cs_skipdata_opstr(char *opstr, const uint8_t *buffer,
					 size_t size);
#endif

/* Keep successful compact decoding contiguous with cached mapping and
 * short copies; cold fallback blocks otherwise split the inline path. */
#if defined(__GNUC__)
#define CS_DECODE_LIKELY(x) __builtin_expect(!!(x), 1)
#define CS_DECODE_UNLIKELY(x) __builtin_expect(!!(x), 0)
#else
#define CS_DECODE_LIKELY(x) (x)
#define CS_DECODE_UNLIKELY(x) (x)
#endif

static inline CS_PRESERVE_MOST void map_insn_id(cs_struct *handle,
						cs_insn *insn, unsigned int id)
{
#ifdef CAPSTONE_HAS_X86
	/* The LUT contains only generated 16-bit opcodes; source-owned
	 * feature opcodes exceed its bound and keep the normal mapper. */
	if (CS_DECODE_LIKELY(handle->arch == CS_ARCH_X86 &&
			     X86_get_insn_id_no_detail(handle, insn, id)))
		return;
#endif
	handle->insn_id(handle, insn, id);
}

static inline bool use_x86_scan(const cs_struct *handle)
{
	return handle->arch == CS_ARCH_X86 && handle->no_text &&
	       !handle->detail_opt;
}

/* Keep the compact decode and bounded copy in the caller. Outlining either
 * wrapper gives short instructions an extra call and saved-register frame. */
#if defined(_MSC_VER)
#define CS_DECODE_INLINE static __forceinline
#elif defined(__GNUC__)
#define CS_DECODE_INLINE static inline __attribute__((always_inline))
#else
#define CS_DECODE_INLINE static inline
#endif

/* Successful compact x86 decoding guarantees at most 15 bytes. */
CS_DECODE_INLINE uint16_t copy_insn_bytes(cs_insn *insn, const uint8_t *code,
					  bool short_insn)
{
	uint16_t copy_size = short_insn ? insn->size :
					  MIN(sizeof(insn->bytes), insn->size);
	code += insn->size - copy_size;
#ifdef CAPSTONE_MIXED_NATIVE_OPERANDS
	/* Text and scan readers both see fixed-width instructions. Avoid
	 * copying the same four bytes twice as the head and the tail. */
	if (copy_size == 4) {
		memcpy(insn->bytes, code, 4);
		return 4;
	}
#endif
	/* Constant-size chunks let short copies inline. The head and tail may
	 * overlap, but both stay within the instruction. */
	if (CS_DECODE_UNLIKELY(copy_size >= 8)) {
		if (!short_insn && CS_DECODE_UNLIKELY(copy_size > 16)) {
			memcpy(insn->bytes, code, 16);
			memcpy(insn->bytes + copy_size - 16,
			       code + copy_size - 16, 16);
		} else {
			memcpy(insn->bytes, code, 8);
			memcpy(insn->bytes + copy_size - 8,
			       code + copy_size - 8, 8);
		}
	} else if (copy_size >= 4) {
		memcpy(insn->bytes, code, 4);
		memcpy(insn->bytes + copy_size - 4, code + copy_size - 4, 4);
	} else if (copy_size >= 2) {
		memcpy(insn->bytes, code, 2);
		memcpy(insn->bytes + copy_size - 2, code + copy_size - 2, 2);
	} else if (copy_size) {
		insn->bytes[0] = code[0];
	}
	return copy_size;
}

// fill the parts of insn that do not come from printing it, for a handle
// with CS_OPT_TEXT off
CS_DECODE_INLINE void fill_insn_without_text(cs_insn *insn, unsigned opcode_pub,
					     const uint8_t *code,
					     bool short_insn)
{
	uint16_t copy_size = copy_insn_bytes(insn, code, short_insn);
	if (!short_insn)
		insn->size = copy_size;
	insn->mnemonic[0] = '\0';
	insn->op_str[0] = '\0';

	// alias instruction might have ID saved in OpcodePub
	if (CS_DECODE_UNLIKELY(opcode_pub))
		insn->id = opcode_pub;
}

/* A decoder translation unit may bind an inline scan or a private output
 * implementation. Other users retain the normal private decoder entry. */
#ifndef CS_DECODE_SCAN
#define CS_DECODE_SCAN X86_getInstructionScanResult
#endif
#ifdef CAPSTONE_HAS_X86
CS_DECODE_INLINE void finish_x86_scan(cs_struct *handle, cs_insn *insn,
				      const X86ScanResult *result,
				      const uint8_t *code, bool batch,
				      bool store_bytes)
{
	insn->size = result->length;
	if (CS_DECODE_LIKELY(result->opcode_pub))
		insn->id = result->opcode_pub;
	else
		map_insn_id(handle, insn, result->opcode);
	if (store_bytes)
		fill_insn_without_text(insn, 0, code, !batch);
	if (!batch || insn->id != X86_INS_VCMP)
		insn->id += result->popcode_adjust;
}
#endif

CS_DECODE_INLINE bool decode_insn(cs_struct *handle, const uint8_t *code,
				  size_t size, cs_insn *insn,
				  uint16_t *insn_size, bool scan, bool batch)
{
#ifdef CAPSTONE_HAS_X86
	if (CS_DECODE_LIKELY(scan)) {
#ifdef CS_DECODE_SCAN_IMPL
		return CS_DECODE_SCAN_IMPL(handle, code, size, insn, insn_size,
					   batch);
#else
		X86ScanResult result;
		if (CS_DECODE_UNLIKELY(!CS_DECODE_SCAN(
			    (csh)(uintptr_t)handle, code, size, insn, &result)))
			return false;
		*insn_size = result.length;
		finish_x86_scan(handle, insn, &result, code, batch, true);
		return true;
#endif
	}
#endif
#ifdef CS_DECODE_TRY_OUTPUT
	if (CS_DECODE_TRY_OUTPUT(handle, code, size, insn, insn_size))
		return true;
#endif
#ifdef CS_DECODE_OUTPUT_MISS
	return CS_DECODE_OUTPUT_MISS(handle, code, size, insn, insn_size, batch);
#elif defined(CS_PUBLIC_FIXED_RECORD)
	return cs_decode_full_insn(handle, code, size, insn, insn_size,
				   batch ? true : CS_RECORD_PUBLIC_ITER);
#else
	return cs_decode_full_insn(handle, code, size, insn, insn_size, batch);
#endif
}
#undef CS_DECODE_SCAN

CS_DECODE_INLINE void cs_disasm_iter_advance(const uint8_t **code, size_t *size,
					      uint64_t *address, uint16_t length)
{
	*code += length;
	*size -= length;
	*address += length;
}

CS_DECODE_INLINE bool cs_disasm_iter_body(struct cs_struct *handle,
					  const uint8_t **code, size_t *size,
					  uint64_t *address, cs_insn *insn,
						  bool allow_scan)
{
	uint16_t insn_size;
	bool r;

	handle->errnum = CS_ERR_OK;

#ifndef CS_PUBLIC_ITER_SELECT
	const bool scan = allow_scan && use_x86_scan(handle);
#endif
	insn->address = *address;
#ifdef CAPSTONE_DIET
	// zero out mnemonic & op_str
	insn->mnemonic[0] = '\0';
	insn->op_str[0] = '\0';
#endif

#ifdef CS_PUBLIC_ITER_SELECT
	switch (handle->iter_record) {
	case CS_ITER_SCAN:
		r = decode_insn(handle, *code, *size, insn, &insn_size, true, false);
		break;
	case CS_ITER_INTEL32:
		r = X86_decodeFixedRecord32(handle, *code, *size, insn, &insn_size);
		break;
	case CS_ITER_INTEL64:
		r = X86_decodeFixedRecord64(handle, *code, *size, insn, &insn_size);
		break;
	default:
		r = cs_decode_full_insn(handle, *code, *size, insn, &insn_size, false);
		break;
	}
#else
	r = decode_insn(handle, *code, *size, insn, &insn_size, scan, false);
#endif
	if (CS_DECODE_LIKELY(r)) {
		cs_disasm_iter_advance(code, size, address, insn_size);
	} else {
		return cs_disasm_iter_skipdata(handle, code, size, address,
					       insn);
	}

	return true;
}

/* Packed scanners and generated writers can return without entering
 * the ordinary decoder. Reset a reused record at admission, not in the
 * fallback. MCInst_setSoftFail only sets the flag. */
CS_DECODE_INLINE bool cs_disasm_iter_begin(const cs_struct *handle,
					   const size_t *size, cs_insn *insn)
{
	if (!handle || !*size)
		return false;
	insn->illegal = false;
	return true;
}

CS_DECODE_INLINE bool cs_disasm_iter_valid(struct cs_struct *handle,
						 const uint8_t **code, size_t *size,
						 uint64_t *address, cs_insn *insn,
						 bool allow_scan)
{
	cs_detail *detail;
	bool r;
	// An instruction cs_malloc() allocated while detail was on keeps its
	// detail after detail is turned off.  Much of the decoder tests only
	// whether that pointer is set, so a decode without detail hides it, as
	// cs_disasm() never allocates it then; the detail is left as it was.
	detail = insn->detail;
#ifdef CS_DECODE_FIXED_TEXT_ITERATOR
	/* The fixed writers use the live detail pointer and leave it intact.
	 * Fall back with the original iterator behavior for custom callbacks. */
	const bool hide_detail = detail && !handle->detail_opt;
	if (CS_DECODE_UNLIKELY(hide_detail))
		insn->detail = NULL;
	handle->errnum = CS_ERR_OK;
	insn->address = *address;
	if (CS_DECODE_LIKELY(CS_DECODE_TRY_OUTPUT(handle, *code, *size, insn,
						 &insn->size))) {
		cs_disasm_iter_advance(code, size, address, insn->size);
		if (CS_DECODE_UNLIKELY(hide_detail))
			insn->detail = detail;
		return true;
	}
	uint16_t insn_size;
	r = CS_DECODE_OUTPUT_MISS(handle, *code, *size, insn, &insn_size, false);
	if (CS_DECODE_LIKELY(r))
		cs_disasm_iter_advance(code, size, address, insn_size);
	else
		r = cs_disasm_iter_skipdata(handle, code, size, address, insn);
	insn->detail = detail;
#else
	/* An ordinary scan already has a null detail pointer. Avoid
	 * writing it twice per instruction, but still undo changes by
	 * a replacement decoder or a skip-data callback. */
	if (CS_DECODE_UNLIKELY(detail && !handle->detail_opt))
		insn->detail = NULL;
	r = cs_disasm_iter_body(handle, code, size, address, insn, allow_scan);
	if (CS_DECODE_UNLIKELY(insn->detail != detail))
		insn->detail = detail;
#endif
	return r;
}

CS_DECODE_INLINE bool cs_disasm_iter_core(csh ud, const uint8_t **code,
						  size_t *size, uint64_t *address,
						  cs_insn *insn)
{
	struct cs_struct *handle = (struct cs_struct *)(uintptr_t)ud;
	if (!cs_disasm_iter_begin(handle, size, insn))
		return false;
	return cs_disasm_iter_valid(handle, code, size, address, insn, true);
}

#endif
