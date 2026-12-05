/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#ifdef CAPSTONE_HAS_X86
/* Keep this optional static member out of the ordinary ELF decoder sections. */
#if defined(__ELF__) && defined(__clang__)
#pragma clang section text=".cs_x86_i386_text" rodata=".cs_x86_i386_rodata"
#endif
#include "../../cs_priv.h"
#include "X86ScanAdapter.h"
#if !defined(CAPSTONE_DIET) && !defined(CAPSTONE_X86_REDUCE) && \
	defined(CAPSTONE_USE_SYS_DYN_MEM) && \
	!defined(CAPSTONE_HAS_OSXKERNEL) && !defined(_KERNEL_MODE) && \
	!defined(_WIN32_WCE)
#include "X86OutputOptions.h"
#include "X86SimpleOutput.h"
#include "X86GenSimpleOutput.inc"
#include "X86VectorRegisterWriter.h"
#define X86_MEMORY32_OUTPUT writeMemory32
#define X86_MEMORY_IMMEDIATE writeMemoryImmediate32
#define X86_IMMEDIATE_WIDE 0
#include "X86MemoryOutputImpl.h"
#undef X86_IMMEDIATE_WIDE
#undef X86_MEMORY_IMMEDIATE
#ifdef X86_COPY_I386_MEMORY_FIELDS
/* The base-memory reader has consumed a two-byte opcode and ModR/M
 * header, optionally followed by a SIB and a one- or four-byte displacement. */
static inline void copyMemory32Bytes(uint8_t *out, const uint8_t *code,
				     unsigned offset, unsigned disp_size)
{
	memcpy(out, code, 2);
	if (offset == 3)
		out[2] = code[2];
	if (disp_size == 1)
		out[offset] = code[offset];
	else if (disp_size == 4)
		memcpy(out + offset, code + offset, 4);
}

#define X86_COPY_MEMORY_BYTES(out, code, length, offset, disp_size) \
	copyMemory32Bytes(out, code, offset, disp_size)
#endif
#define X86_BASE_ONLY_SIB
#include "X86MemoryOutputImpl.h"
#undef X86_BASE_ONLY_SIB
#undef X86_COPY_MEMORY_BYTES

#define X86_EXTEND32_MEMORY writeExtendMemory32
#include "X86MemoryOutputImpl.h"
#undef X86_EXTEND32_MEMORY
#include "X86GenExtend32Output.inc"
#include "X86ExtendRegisterOutput.h"

#include "X86GenVex32MemoryOutput.inc"

#include "X86VexMemoryOutputImpl.h"
#ifdef CAPSTONE_X86_MIXED_ITERATOR
#define X86_ATT_VECTOR_MEMORY
#include "X86VexMemoryOutputImpl.h"
#undef X86_ATT_VECTOR_MEMORY
#endif

/* 0F B6/B7 and BE/BF read a byte or word and write a 32-bit register.
 * The ordinary i386 address writer owns the memory addressing rules. */
static bool writeExtend32(const uint8_t *code, size_t size, cs_insn *insn,
			  uint16_t *insn_size)
{
	const uint8_t opcode = code[1], mr = code[2];
	const struct X86SimpleOutput *row =
		&x86_extend32[(opcode & 1) | ((opcode & 8) >> 2)];
	if (mr < 0xc0)
		return writeExtendMemory32(code, size, insn, insn_size, row,
					   x86_simple_registers);
	const struct X86SimpleRegister *dst =
		&x86_simple_registers[2][(mr >> 3) & 7];
	const struct X86SimpleRegister *src =
		&(opcode & 1 ? x86_extend32_words :
			       x86_simple_registers[0])[mr & 7];
	writeExtendRegisters(code, 3, insn, insn_size, row, dst, src, 0, opcode,
			     mr, true);
	return true;
}

static bool writeExtraOutput32(cs_struct *handle, const uint8_t *code,
			       size_t size, cs_insn *insn, uint16_t *insn_size)
{
	/* C4/C5 introduce VEX. The /0 forms of C6/C7 encode MOV r/m, immediate. */
	if ((code[0] & 0xfc) != 0xc4)
		return code[0] == 0x0f && size >= 3 &&
		       (code[1] & 0xf6) == 0xb6 &&
		       !X86_OUTPUT_UNSUPPORTED(handle, false) &&
		       writeExtend32(code, size, insn, insn_size);
	if (X86_OUTPUT_UNSUPPORTED(handle, false))
		return false;
	if (code[0] & 2) {
		if (size < 2 || code[1] >= 0xc0 || (code[1] & 0x38))
			return false;
		const unsigned opcode = 0x88 | (code[0] & 1);
#ifdef X86_I386_MODRM_PLANS
		const unsigned row = (x86_i386_modrm_plans[0][opcode] &
				      X86_SCALAR_PLAN_MASK) >> 2;
#else
		const unsigned row = x86_simple_plans[0][0][opcode] >> 2;
#endif
		return writeMemoryImmediate32(code, size, insn, insn_size,
					      &x86_simple_outputs[row],
					      x86_simple_registers);
	}
	const unsigned prefix = code[0] == 0xc5 ? 2 : 3;
	/* LDS/LES, extended registers and W=1 retain the
     * canonical reader. The admitted rows use only XMM/YMM0..7. */
	if (size < prefix + 2 ||
	    (prefix == 2 ?
		     (code[1] & 0xc0) != 0xc0 :
		     (code[1] & 0xe0) != 0xe0 || (code[2] & 0xc0) != 0x40))
		return false;
	if (code[prefix + 1] < 0xc0)
		return prefix == 2 &&
		       writeVex32Memory(code, size, insn, insn_size);
	if (!X86_writeVectorOutput(code, size, insn, insn_size, NULL, true))
		return false;
	if (insn->detail) {
		insn->detail->x86.rex = 0;
		insn->detail->x86.addr_size = 4;
	}
	return true;
}

#define X86_FIXED_OUTPUT tryOutput32
#define X86_FIXED_WIDE false
#define X86_OUTPUT_MISS writeExtraOutput32
#include "X86SimpleOutputImpl.h"
#undef X86_OUTPUT_MISS
#undef X86_FIXED_WIDE
#undef X86_FIXED_OUTPUT
#define CS_DECODE_TRY_OUTPUT tryOutput32
#define CS_DECODE_OUTPUT_MISS X86_decodeOutputMiss32
#include "../../cs_disasm_internal.h"
#undef CS_DECODE_OUTPUT_MISS

#if defined(CAPSTONE_X86_PUBLIC_FIXED_RECORD) || defined(CAPSTONE_X86_DIRECT_PUBLIC_RECORD)
bool X86_decodeFixedRecord32(cs_struct *handle, const uint8_t *code, size_t size,
			     cs_insn *insn, uint16_t *length)
{
	return decode_insn(handle, code, size, insn, length, false, false);
}
#endif
#endif

CAPSTONE_INTERNAL bool X86_disasmIter32(csh ud, const uint8_t **code,
					size_t *size, uint64_t *address,
					cs_insn *insn)
{
#ifdef CS_DECODE_TRY_OUTPUT
	cs_struct *handle = (cs_struct *)(uintptr_t)ud;
	if (handle && handle->arch == CS_ARCH_X86 &&
	    handle->mode == CS_MODE_32 && !handle->no_text)
		return cs_disasm_iter_core(ud, code, size, address, insn);
#endif
	return X86_disasmIter(ud, code, size, address, insn);
}
#endif
