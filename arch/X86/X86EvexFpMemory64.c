/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#pragma clang section text = ".cs_x86_amd64_evex_fp_memory_text" rodata = ".cs_x86_amd64_evex_fp_memory_rodata"
#include "X86OutputOptions.h"
#define X86_AMD64_PACKED_HEX
#define X86_AMD64_OUTLINE_PACKED_HEX
#define X86_AMD64_PACKED_VECTOR_REGISTER_NAME
#include "X86SimpleOutput.h"
#include "X86VectorRegisterWriter.h"
#include "X86EvexAdmission.h"
#define X86_VECTOR_MEMORY_EVEX
#define X86_VECTOR_MEMORY_PACKED_FP
#include "X86VectorMemoryOutput.h"
#include "X86GenEvexPackedFpMemory64.inc"
#include "X86GenEvexIfmaMemory64.inc"

CAPSTONE_INTERNAL bool X86_writeEvexMemoryOutput(const uint8_t *code,
	size_t size, cs_insn *insn, uint16_t *length,
	const struct X86SimpleRegister *regs);

/* The caller selected bare EVEX map 1 with a six-byte memory form. */
CAPSTONE_INTERNAL bool
X86_writePackedFpMemory64(const uint8_t *code, size_t size, cs_insn *insn,
			    uint16_t *length, const struct X86SimpleRegister *regs)
{
	const unsigned p1 = code[2], pp = p1 & 3, w = p1 >> 7;
	const unsigned mr = code[5], mod = mr >> 6, rm = mr & 7;
	if (pp != w || X86_EVEX_PREFIX_REJECTS(code, size, pp) ||
	    mod == 3 || rm == 4)
		return X86_writeEvexMemoryOutput(code, size, insn, length, regs);

	const bool rip = !mod && rm == 5;
	const unsigned disp_size = mod == 2 || rip ? 4 : mod;
	if (size < 6 + disp_size)
		return false;
	static const struct X86SimpleRegister rip_reg = { X86_REG_RIP, 3, "rip" };
	const unsigned rxb = (~(unsigned)code[1] >> 5) & 7;
	const unsigned ll = code[3] >> 5;
	const unsigned dst = ((mr >> 3) & 7) | ((rxb & 4) << 1) | (~(unsigned)code[1] & 16);
	const unsigned src = ((~p1 >> 3) & 15) | ((~(unsigned)code[3] & 8) << 1);
	const unsigned operation = code[4] == 0x5c ? 2 : code[4] & 1;
	const int32_t disp = disp_size == 4 ? X86_readDisp32(code + 6) :
			     disp_size == 1 ? (int8_t)code[6] * (16 << ll) : 0;
	const struct X86SimpleRegister *base = rip ? &rip_reg : &regs[rm | ((rxb & 1) << 3)];
	return writeVectorMemory(code, insn, length, &evex_packed_fp_memory64[operation][w][ll],
				 4, ll, 0x40 | (w << 3) | rxb, dst, src, base,
				 disp_size, disp);
}

/* The memory dispatcher selected an unmasked full-width tuple. */
static inline __attribute__((always_inline)) bool
writeEvexThreeMemory64(const uint8_t *code, size_t size, cs_insn *insn,
		       uint16_t *length, const struct X86SimpleRegister *regs,
		       const struct VectorOutputRow *row, unsigned ll)
{
	const unsigned p1 = code[2], w = p1 >> 7;
	const unsigned mr = code[5], mod = mr >> 6, rm = mr & 7;
	const bool rip = !mod && rm == 5;
	const unsigned disp_size = mod == 2 || rip ? 4 : mod;
	if (size < 6 + disp_size)
		return false;
	static const struct X86SimpleRegister rip_reg = { X86_REG_RIP, 3, "rip" };
	const unsigned rxb = (~(unsigned)code[1] >> 5) & 7;
	const unsigned dst = ((mr >> 3) & 7) | ((rxb & 4) << 1) | (~(unsigned)code[1] & 16);
	const unsigned src = ((~p1 >> 3) & 15) | ((~(unsigned)code[3] & 8) << 1);
	const int32_t disp = disp_size == 4 ? X86_readDisp32(code + 6) :
			     disp_size == 1 ? (int8_t)code[6] * (16 << ll) : 0;
	const struct X86SimpleRegister *base = rip ? &rip_reg : &regs[rm | ((rxb & 1) << 3)];
	return writeVectorMemory(code, insn, length, row, 4, ll, 0x40 | (w << 3) | rxb,
				 dst, src, base, disp_size, disp);
}

/* The caller selected a six-byte EVEX.66.0F38 VPMADD52 memory form. */
CAPSTONE_INTERNAL bool
X86_writeEvexIfmaMemory64(const uint8_t *code, size_t size, cs_insn *insn,
			    uint16_t *length, const struct X86SimpleRegister *regs)
{
	if (!(code[2] & 0x80) || X86_EVEX_REGISTER_PREFIX_REJECTS(code, size) ||
	    (code[5] & 7) == 4)
		return false;

	const unsigned ll = code[3] >> 5;
	return writeEvexThreeMemory64(code, size, insn, length, regs,
				      &evex_ifma_memory64[code[4] & 1], ll);
}
