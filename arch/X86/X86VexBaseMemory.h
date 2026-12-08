/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef CS_X86_VEX_BASE_MEMORY_H
#define CS_X86_VEX_BASE_MEMORY_H
#include "X86SimpleOutput.h"
#include "X86VectorRegisterWriter.h"
#include "X86GenVexBaseMemory.inc"
#ifdef X86_PLAIN_VEX_FLOAT_MEMORY
static __attribute__((noinline, section(".cs_x86_vex_extra_transfer_text")))
const struct VectorOutputRow *lookupVexPlainFloatMemory(unsigned flags, unsigned opcode,
							bool short_prefix)
{
	if (!short_prefix || (flags & 3) || opcode - 0x54u >= 12)
		return NULL;
	const struct VectorOutputRow *row = &vex_plain_float_memory[opcode - 0x54];
	return row->id ? row : NULL;
}
#endif
#if defined(X86_STATIC_INDEXED_MOVES) && \
	defined(CAPSTONE_X86_DIRECT_PUBLIC_RECORD) && defined(__linux__) && \
	defined(__x86_64__)
#include "X86VexSibTransfer.h"
#endif

static const struct X86SimpleRegister vector_rip = { X86_REG_RIP, 3, "rip" };

#include "X86VectorMemoryOutput.h"

/* The fixed VEX3 caller has verified the 66 mandatory prefix. Other
 * callers have already checked that the ModR/M selects memory. */
#ifdef X86_PLAIN_VEX_FLOAT_MEMORY
__attribute__((minsize))
#endif
static bool writeVexBaseMemory(const uint8_t *code, size_t size, unsigned prefix,
			    cs_insn *insn, uint16_t *insn_size,
			    const struct X86SimpleRegister *regs)
{
	const bool short_prefix = prefix == 2;
	const unsigned flags = code[prefix - 1];
	const unsigned map = short_prefix ? 1 : code[1] & 31;
#if defined(CS_X86_VEX_SIB_TRANSFER_H) || defined(X86_PLAIN_VEX_FLOAT_MEMORY)
	if (map < 1 || map > 3)
#elif defined(X86_VEX3_BASE_MEMORY)
	if (map < 1 || map > 3 || code[prefix + 1] >= 0xc0)
#else
	if (map < 1 || map > 3 || (flags & 3) != 1)
#endif
		return false;
	const unsigned w = short_prefix ? 0 : flags >> 7;
	const unsigned ll = (flags >> 2) & 1, wl = w * 2 + ll,
		       opcode = code[prefix];
#ifdef X86_PLAIN_VEX_FLOAT_MEMORY
	/* The no-prefix packed-single rows use the same operand widths as
	 * the original mandatory-66 memory writer. */
	const struct VectorOutputRow *row;
	if (flags & 1) {
		if (flags & 2)
			return false;
		const unsigned plan = vex_base_plans[map - 1][opcode];
		const unsigned index = vex_base_widths[plan][wl];
		if (!index)
			return false;
		row = &vex_base_rows[index];
	} else {
		row = lookupVexPlainFloatMemory(flags, opcode, short_prefix);
		if (!row)
			return false;
	}
#else
	const unsigned plan = vex_base_plans[map - 1][opcode];
#ifdef CS_X86_VEX_SIB_TRANSFER_H
	/* Transfer opcodes lack the three-operand base-memory row. Keep
	 * admitted arithmetic on its original writer. */
	const unsigned index = (flags & 3) == 1 ? vex_base_widths[plan][wl] : 0;
	if (!index) {
		return map == 1 && (code[prefix + 1] & 7) == 4 &&
		       size >= prefix + 3 &&
		       writeVexSibTransfer(code, size, prefix, insn, insn_size, regs);
	}
#else
	const unsigned index = vex_base_widths[plan][wl];
	if (!index)
		return false;
#endif
	const struct VectorOutputRow *row = &vex_base_rows[index];
#endif
	const unsigned rxb = (~(unsigned)code[1] >> 5) & (short_prefix ? 4 : 7);
	const unsigned dst = ((code[prefix + 1] >> 3) & 7) | ((rxb & 4) << 1);
	const unsigned mod = code[prefix + 1] >> 6;
	const unsigned rm = code[prefix + 1] & 7;
	if (rm == 4)
		return false;
	const bool rip = mod == 0 && rm == 5;
	const unsigned disp_size = rip || mod == 2 ? 4 : mod;
	const unsigned offset = prefix + 2;
	if (size < offset + disp_size)
		return false;
	const int32_t disp = disp_size == 4 ? X86_readDisp32(code + offset) :
			     disp_size == 1 ? (int8_t)code[offset] : 0;
	const struct X86SimpleRegister *base =
		rip ? &vector_rip : &regs[rm | ((rxb & 1) << 3)];
	return writeVectorMemory(code, insn, insn_size, row,
				 prefix, ll, 0x40 | (w << 3) | rxb, dst,
				 (~flags >> 3) & 15, base, disp_size, disp);
}
#endif
