/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#ifdef CAPSTONE_HAS_X86
/* Keep the optional vector fallback in its own ELF sections. */
#if defined(__ELF__) && defined(__clang__)
#pragma clang section text = ".cs_x86_vector_fallback64_text" rodata = \
	".cs_x86_vector_fallback64_rodata"
#endif

#ifdef X86_AMD64_PACKED_HEX
/* Preserve the neighboring readers after specializing the displacement writer. */
__asm__(".pushsection .cs_x86_vector_fallback64_text,\"ax\",@progbits\n"
	".subsection 1\n"
	".fill 261, 1, 0x90\n"
	".popsection");
#endif
#include "../../cs_priv.h"
#if !defined(CAPSTONE_DIET) && !defined(CAPSTONE_X86_REDUCE) && \
	defined(CAPSTONE_USE_SYS_DYN_MEM) && \
	!defined(CAPSTONE_HAS_OSXKERNEL) && !defined(_KERNEL_MODE) && \
	!defined(_WIN32_WCE)
#include "X86OutputOptions.h"
#include "X86EvexAdmission.h"
#define X86_AMD64_PACKED_VECTOR_REGISTER_NAME
#include "X86SimpleOutput.h"
#include "X86VectorRegisterOutput.h"
/* Only the mixed AMD64 reader groups the register-immediate selectors
 * with its other small operand lookups. The scan copies stay local. */
#ifdef X86_AMD64_FINAL_SCALAR_MISS
#define X86_VECTOR_SELECTOR_DATA \
	__attribute__((section(".cs_x86_vector_immediate_plans")))
#endif
#include "X86GenEvexShiftOutput.inc"

#ifdef X86_AMD64_FINAL_SCALAR_MISS
/* The mixed AT&T writer uses these same immutable register rows. */
extern CAPSTONE_INTERNAL __typeof__(evex_shift_plans) X86_evex_shift_plans
	__attribute__((alias("evex_shift_plans")));
extern CAPSTONE_INTERNAL __typeof__(evex_shift_rows) X86_evex_shift_rows
	__attribute__((alias("evex_shift_rows")));
#endif

#include "../../cs_disasm_internal.h"
#ifdef X86_AMD64_FINAL_SCALAR_MISS
#include "X86AMD64ScalarMiss.h"
#endif
#ifdef CAPSTONE_X86_EVEX_MEMORY_OUTPUT
#define X86_EVEX_INDEXED_SIB
#define X86_EVEX_MEMORY_DATA
#include "X86EvexMemoryRecord.h"
#undef X86_EVEX_INDEXED_SIB
#undef X86_EVEX_MEMORY_DATA
#endif

#include "X86GenSimpleOutput.inc"

#ifdef CS_X86_WORD_EVEX
bool X86_writeAdmittedEvexMemory(const uint8_t *code, size_t size,
				 cs_insn *insn, uint16_t *insn_size)
{
	return X86_writeEvexMemoryDispatch(code, size, insn, insn_size,
					   x86_simple_registers[3]);
}
#endif

#if defined(CAPSTONE_X86_ONLY) || defined(X86_VEX3_BASE_MEMORY)
#include "X86VexBaseMemory.h"
#endif
#define X86_LEGACY_PACKED_MEMORY
#ifdef X86_AMD64_PACKED_HEX
#define X86_LEGACY_INDEXED_MEMORY
#endif
#include "X86PackedMemoryOutput.h"
#undef X86_LEGACY_INDEXED_MEMORY
#undef X86_LEGACY_PACKED_MEMORY
#ifdef X86_AMD64_PACKED_HEX
/* Append the additional records after the established decoder tables. */
#define X86_LEGACY_TRANSFER_DATA \
	__attribute__((section(".cs_x86_legacy_transfer_data")))
#else
#define X86_LEGACY_TRANSFER_DATA
#endif
#include "X86GenLegacyPackedMemory.inc"
#undef X86_LEGACY_TRANSFER_DATA

#include "X86GenLegacyRegisterImmediates.inc"
#undef X86_VECTOR_SELECTOR_DATA
#include "X86GenLegacyMap38Registers.inc"

static void setLegacyRegisterOpcode(cs_insn *insn, const uint8_t *opcode,
				    unsigned count)
{
	if (insn->detail) {
		cs_x86 *x = &insn->detail->x86;
		x->prefix[2] = 0x66;
		memset(x->opcode, 0, sizeof(x->opcode));
		memcpy(x->opcode, opcode, count);
	}
}

/* The caller has checked the escape and the entire register encoding. */
static bool writeLegacyMap38Registers(const uint8_t *code, cs_insn *insn,
				      uint16_t *insn_size, unsigned offset,
				      uint8_t rex)
{
	const unsigned plan = legacy_map38_plans[code[offset - 1]];
	if (!plan)
		return false;
	const unsigned mr = code[offset];
	const unsigned reg = ((mr >> 3) & 7) | ((rex & 4) << 1);
	const unsigned rm = (mr & 7) | ((rex & 1) << 3);
	const unsigned regs[] = { plan & 128 ? rm : reg,
				  plan & 128 ? reg : rm };
	writeVectorRegisters(code, insn, insn_size,
			     &legacy_map38_rows[plan & 127], offset - 1, 0, rex,
			     0, regs, 2);
	setLegacyRegisterOpcode(insn, code + offset - 3, 3);
	return true;
}

/* The caller checked a complete 66 [REX] 0F 70..73 /r ib register form. */
static bool writeLegacyRegisterImmediate(const uint8_t *code, cs_insn *insn,
					 uint16_t *insn_size, unsigned offset,
					 uint8_t rex)
{
	const unsigned opcode = code[offset - 2], mr = code[offset - 1];
	const unsigned field = (mr >> 3) & 7;
	const unsigned plan = legacy_immediate_plans[opcode - 0x70][field];
	if (!plan)
		return false;
	const unsigned rm = (mr & 7) | ((rex & 1) << 3);
	const bool shuffle = opcode == 0x70;
	const unsigned regs[] = { shuffle ? field | ((rex & 4) << 1) : rm, rm };
	writeVectorRegisters(code, insn, insn_size,
			     &legacy_immediate_rows[plan - 1], offset - 2, 0,
			     rex, 0, regs, shuffle ? 2 : 1);
	setLegacyRegisterOpcode(insn, code + offset - 3, 2);
	return true;
}

/* This writer belongs to the private mixed-library reader. In dedicated
 * builds the public iterator shares the same fallback object. */
#ifndef CAPSTONE_X86_PUBLIC_OUTPUT
/* VMOVDQU8 keeps the unmasked transfer's address, length and operands.
 * Insert the writemask after its destination. Only a register destination
 * can request zeroing or read through the mask. */
static bool writeMaskedByteMove(cs_struct *handle, const uint8_t *code,
				size_t size, cs_insn *insn, uint16_t *insn_size)
{
	const unsigned mask = code[3] & 7, ll = (code[3] >> 5) & 3;
	const bool zero = (code[3] & 0x80) != 0;
	const bool memory = code[5] < 0xc0, store = code[4] == 0x7f;
	if (!mask || ll == 3 || (code[1] & 15) != 1 || code[2] != 0x7f ||
	    (code[3] & 0x18) != 8 || (store && (!memory || zero)) ||
	    X86_OUTPUT_UNSUPPORTED(handle, false))
		return false;
	/* The longest transfer uses a SIB and a four-byte displacement. */
	uint8_t plain[11];
	const size_t available = memory ? MIN(size, sizeof(plain)) : 6;
	memcpy(plain, code, available);
	plain[3] &= 0x78;
	if (memory) {
#ifdef CAPSTONE_X86_EVEX_MEMORY_OUTPUT
		if (!X86_writeEvexMemoryOutput(plain, available, insn, insn_size,
					       x86_simple_registers[3]) &&
		    !writeIndexedEvexMemory(plain, available, insn, insn_size,
					    x86_simple_registers[3]))
			return false;
#else
		return false;
#endif
	} else if (!X86_writeAdmittedEvexRegisters(plain, available, insn,
						   insn_size)) {
		return false;
	}
	insn->bytes[3] = code[3];
#ifdef X86_FIXED_MASKED_SUFFIX
	/* The writers clear op_str before emitting two operands. A vector
	 * destination is four or five characters. Only stores put the
	 * variable-length address before the comma. */
	char *comma = store ? strchr(insn->op_str, ',') :
		insn->op_str + 4 + (insn->op_str[4] != ',');
	const unsigned gap = zero ? 9 : 5;
	if (memory && !store) {
		/* The widest source has a base, a scaled index and a disp32. */
		memmove(comma + gap, comma,
			sizeof(", zmmword ptr [r15 + r15*8 - 0x80000000]"));
	} else {
		memmove(comma + gap, comma, sizeof(", zmm31"));
	}
#else
	/* The underlying writer emitted exactly two operands. Their longest
	 * address and vector name leave room for both decorators. */
	char *comma = strchr(insn->op_str, ',');
	memmove(comma + (zero ? 9 : 5), comma, strlen(comma) + 1);
#endif
	memcpy(comma, " {k0}", 5);
	comma[3] = (char)('0' + mask);
	if (zero)
		memcpy(comma + 5, " {z}", 4);
	if (insn->detail) {
		cs_x86 *x = &insn->detail->x86;
		x->opcode[3] = code[3];
		x->operands[2] = x->operands[1];
		cs_x86_op *k = &x->operands[1];
		memset(k, 0, sizeof(*k));
		k->type = X86_OP_REG;
		k->reg = (x86_reg)(X86_REG_K0 + mask);
		k->size = (uint8_t)(2u << ll);
		k->access = CS_AC_READ;
		k->avx_zero_opmask = zero;
		x->op_count = 3;
		if (!store && !zero)
			x->operands[0].access = (cs_ac_type)(CS_AC_READ | CS_AC_WRITE);
	}
	return true;
}
#endif

#ifdef X86_MIXED_PUBLIC_ITER_ROUTE
/* Scalar SSE register and memory forms share groups, access and
 * instruction ID. A register source is always the entire XMM register.
 * Exclude the scalar MOV merge forms, whose access differs by ModR/M. */
static CS_PRESERVE_MOST __attribute__((noinline, nouwtable,
				       section(".cs_x86_amd64_integer_text"))) bool
writeScalarRegisters64(cs_struct *handle, const uint8_t *code, size_t size,
		       cs_insn *insn, uint16_t *length,
		       cs_record_request request)
{
	/* The caller checked F2/F3, optional REX, 0F and a register ModR/M. */
	if (!request && handle->mode == CS_MODE_64 &&
	    (!insn->detail || (handle->detail_opt & CS_OPT_ON))) {
		const uint8_t rex = (code[1] & 0xf0) == 0x40 ? code[1] : 0;
		const unsigned end = 4 + (rex != 0);
		const unsigned op = code[end - 2];
		const bool scalar = (op - 0x58u < 2 || op - 0x5cu < 4 ||
				     op == 0x12 ||
				     (code[0] == 0xf3 && op == 0x7e));
		if (scalar && !X86_OUTPUT_UNSUPPORTED(handle, false)) {
			const unsigned row =
				legacy_packed_plans[1 + (code[0] & 1)]
						   [op];
			const struct X86SimpleOutput *record =
				&legacy_packed_rows[row].output;
			const uint8_t mr = code[end - 1];
			const unsigned dst = ((mr >> 3) & 7) |
					     ((rex & 4) << 1),
				       src = (mr & 7) |
					     ((rex & 1) << 3);
			insn->id = record->id;
			*length = insn->size = (uint16_t)end;
			copyPackedEncoding(insn->bytes, code, end);
			memset(insn->mnemonic, 0,
			       sizeof(insn->mnemonic));
			memcpy(insn->mnemonic, record->mnemonic,
			       sizeof(record->mnemonic));
			memset(insn->op_str, 0, sizeof(insn->op_str));
			char *out = writePackedVectorRegister(
				insn->op_str, 0, dst);
			memcpy(out, ", ", 2);
			writePackedVectorRegister(out + 2, 0, src);
			if (insn->detail) {
				[[clang::always_inline]] X86_writeSimpleDetail(
					insn->detail, record, 0x0f, rex,
					mr, X86_REG_XMM0 + dst,
					X86_REG_XMM0 + src);
				cs_x86 *x = &insn->detail->x86;
				x->opcode[1] = (uint8_t)op;
				x->encoding.modrm_offset =
					(uint8_t)(end - 1);
				x->operands[1].size = 16;
			}
			return true;
		}
	}
	__attribute__((musttail)) return X86_decodeIntel64ScalarMiss(
		handle, code, size, insn, length, request);
}
#endif

/* The fixed-width AMD64 iterator has already tried its common records. */
CAPSTONE_INTERNAL CS_PRESERVE_MOST bool
X86_decodeOutputMiss64(cs_struct *handle, const uint8_t *code, size_t size,
		       cs_insn *insn, uint16_t *insn_size, bool batch)
{
#ifdef X86_EARLY_INTEL_PRINTER
	/* All vector records below use Intel operand order and spelling. */
	if (handle->printer != X86_Intel_printInst)
		goto fallback;
#endif
	if (size >= 7 && code[0] == 0x62 && code[5] >= 0xc0 &&
	    (code[1] & 0x9f) == 0x91 && code[4] >= 0x71 && code[4] <= 0x73 &&
	    !X86_EVEX_REGISTER_PREFIX_REJECTS(code, size) &&
	    !X86_OUTPUT_UNSUPPORTED(handle, false)) {
		const unsigned opcode = code[4];
		const unsigned ll = code[3] >> 5, w = code[2] >> 7;
		const unsigned plan =
			evex_shift_plans[opcode - 0x71][(code[5] >> 3) & 7]
					[w * 3 + ll];
		if (!plan)
			goto fallback;
		const unsigned rxb = (~(unsigned)code[1] >> 5) & 7;
		const unsigned regs[] = { ((~(unsigned)code[2] >> 3) & 15) |
						  ((~(unsigned)code[3] & 8)
						   << 1),
					  (code[5] & 7) | ((rxb & 3) << 3) };
		return writeVectorRegisters(code, insn, insn_size,
					    &evex_shift_rows[plan - 1], 4, ll,
					    0x40 | (w << 3) | rxb, ll, regs, 2);
	}
#ifdef CAPSTONE_X86_EVEX_MEMORY_OUTPUT
	if (size >= 7 && code[0] == 0x62 && code[5] < 0xc0 &&
	    (code[5] & 7) == 4 && !X86_OUTPUT_UNSUPPORTED(handle, false) &&
	    writeIndexedEvexMemory(code, size, insn, insn_size,
				   x86_simple_registers[3]))
		return true;
#endif
	if (size >= 6 && code[0] == 0x62 && code[5] >= 0xc0 &&
	    !X86_OUTPUT_UNSUPPORTED(handle, false) &&
	    X86_writeAdmittedEvexRegisters(code, size, insn, insn_size))
		return true;
#ifndef CAPSTONE_X86_PUBLIC_OUTPUT
	if (size >= 6 && code[0] == 0x62 && (code[3] & 7) &&
	    (code[4] | 0x10) == 0x7f &&
	    writeMaskedByteMove(handle, code, size, insn, insn_size))
		return true;
#endif
	if (size >= 10 && code[0] == 0x62 && (code[5] & 0xc7) == 5 &&
	    X86_writeEvexRipMemory(handle, code, insn, insn_size))
		return true;
#ifdef X86_VEX3_BASE_MEMORY
	/* AT&T requests skip the Intel writer's remaining option checks. */
	if (size >= 9 && code[0] == 0xc4 && (code[2] & 3) == 1 &&
	    handle->printer == X86_Intel_printInst &&
	    !X86_OUTPUT_UNSUPPORTED(handle, false) &&
	    writeVexBaseMemory(code, size, 3, insn, insn_size,
			       x86_simple_registers[3]))
		return true;
#endif
#ifdef X86_VEX3_MEMORY_RECORD
	if ((code[0] & 0xfe) == 0xc4 &&
	    X86_writeVexOutputMiss(handle, code, size, insn, insn_size,
				   x86_simple_registers, true))
		return true;
#else
	if (code[0] == 0xc4 &&
	    X86_writeVexRegisterImmediate(handle, code, size, insn, insn_size,
					  x86_simple_registers, true))
		return true;
#endif
	if (size >= 4 && (code[0] == 0x66 || (code[0] & 0xfe) == 0xf2)) {
		const uint8_t rex = (code[1] & 0xf0) == 0x40 ? code[1] : 0;
		const unsigned offset = 4 + (rex != 0);
		if (size >= offset && code[offset - 3] == 0x0f) {
			const unsigned opcode = code[offset - 2];
			if (opcode == 0x38 && code[0] == 0x66) {
				if (size > offset && code[offset] >= 0xc0 &&
				    !X86_OUTPUT_UNSUPPORTED(handle, false) &&
				    writeLegacyMap38Registers(
					    code, insn, insn_size, offset, rex))
					return true;
			} else if (code[offset - 1] < 0xc0) {
				const unsigned bank =
					code[0] == 0x66 ? 0 : 1 + (code[0] & 1);
				const unsigned row =
					legacy_packed_plans[bank][opcode];
				if (row && !X86_OUTPUT_UNSUPPORTED(handle, false)) {
					const struct X86SseRegisterOutput *record;
					if (row < X86_LEGACY_TRANSFER_FIRST) {
						record = &legacy_packed_rows[row];
					} else {
						const unsigned width = row >= X86_LEGACY_TRANSFER_WIDTH ?
								       (rex >> 3) & 1 : 0;
						record = &legacy_transfer_rows[
							row - X86_LEGACY_TRANSFER_FIRST + width];
					}
					if (writePackedMemory(code, insn, insn_size, record,
							      rex, offset, size, false))
						return true;
				}
#ifdef X86_MIXED_PUBLIC_ITER_ROUTE
			} else if (code[0] != 0x66) {
				return writeScalarRegisters64(
					handle, code, size, insn, insn_size,
					batch);
#endif
			} else if (code[0] == 0x66 && opcode >= 0x70 &&
				   opcode <= 0x73 && size > offset &&
				   !X86_OUTPUT_UNSUPPORTED(handle, false) &&
				   writeLegacyRegisterImmediate(
					   code, insn, insn_size, offset, rex))
				return true;
		}
	}
#ifdef CAPSTONE_X86_ONLY
	if ((code[0] & 0xfe) == 0xc4) {
		const unsigned prefix = code[0] == 0xc5 ? 2 : 3;
		if (size >= prefix + 2 && code[prefix + 1] < 0xc0 &&
		    !X86_OUTPUT_UNSUPPORTED(handle, false) &&
		    writeVexBaseMemory(code, size, prefix, insn, insn_size,
				       x86_simple_registers[3]))
			return true;
	}
#endif
fallback:
#if defined(CAPSTONE_X86_DEDICATED_OUTPUT) && defined(__clang__) && \
	defined(__x86_64__)
	/* The fixed AMD64 decoder has just tried the shared output plans.
	 * Its VEX2 helper also tries the shared writer on a miss. Only its
	 * EVEX register-rounding override can decline before that writer. */
	if (!(size >= 6 && code[0] == 0x62 && code[5] >= 0xc0 &&
	      (code[3] & 0x10)))
		return cs_decode_full_insn_body(handle, code, size, insn,
						insn_size, batch);
#endif
#if defined(X86_AMD64_FINAL_SCALAR_MISS) && !defined(CAPSTONE_X86_DEDICATED_OUTPUT)
	return X86_decodeIntel64ScalarMiss(handle, code, size, insn, insn_size, batch);
#else
	return cs_decode_full_insn(handle, code, size, insn, insn_size, batch);
#endif
}
#endif
#endif
