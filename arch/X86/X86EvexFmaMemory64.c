/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#include "../../cs_priv.h"

/* The map dispatch removes 41 bytes from the established EVEX section.
 * Leave that extent at the end so the following PE32 readers stay put. */
__asm__(".pushsection .cs_x86_evex_output,\"ax\",@progbits\n"
	".fill 41, 1, 0x90\n"
	".popsection");

static inline __attribute__((always_inline)) char *
X86_writeDisplacement(char *out, int32_t displacement);

#include "X86SimpleOutput.h"
#include "X86VectorRegisterWriter.h"

#pragma clang section text = ".cs_x86_evex_fma_text" rodata = ".cs_x86_evex_fma_rodata"
#define X86_VECTOR_MEMORY_EVEX
#include "X86VectorMemoryOutput.h"
#undef X86_VECTOR_MEMORY_EVEX
#include "X86GenEvexFmaMemory64.inc"

static const struct X86SimpleRegister evex_rip = { X86_REG_RIP, 3, "rip" };

/* The memory dispatcher already checked the EVEX lead byte and six-byte extent. */
bool X86_writeEvexFmaMemory64(const uint8_t *code, size_t size, cs_insn *insn,
			     uint16_t *insn_size, const struct X86SimpleRegister *regs)
{
	const unsigned order = (code[4] >> 4) - 9u;
	const unsigned operation = (code[4] & 15) - 8u;
	const unsigned ll = (code[3] >> 5) & 3;
	const unsigned modrm = code[5];
	const unsigned rm = modrm & 7, mod = modrm >> 6;
	if (order >= 3 || operation >= 8 || (operation & 1) || ll >= 3 ||
	    (code[2] & 7) != 5 || (code[3] & 0x97) || rm == 4 || mod == 3)
		return false;

	const unsigned disp_size = mod == 2 || (mod == 0 && rm == 5) ? 4 : mod;
	if (size < 6 + disp_size)
		return false;
	const unsigned w = code[2] >> 7;
	const unsigned rxb = (~(unsigned)code[1] >> 5) & 7;
	const unsigned dst = ((modrm >> 3) & 7) | ((rxb & 4) << 1) |
			     (~(unsigned)code[1] & 16);
	const unsigned src = ((~(unsigned)code[2] >> 3) & 15) |
			     ((~(unsigned)code[3] & 8) << 1);
	const struct X86SimpleRegister *base = mod == 0 && rm == 5 ?
		&evex_rip : &regs[rm | ((rxb & 1) << 3)];
	const int32_t disp = disp_size == 1 ? (int8_t)code[6] * (16 << ll) :
			     disp_size == 4 ? X86_readDisp32(code + 6) : 0;
	const struct VectorOutputRow *row =
		&evex_fma_memory64[order][operation >> 1][w][ll];
	return writeVectorMemory(code, insn, insn_size, row, 4, ll,
				 0x40 | (w << 3) | rxb, dst, src, base, disp_size, disp);
}
