/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#ifndef CAPSTONE_X86_PLAIN_EVEX_REGISTER_IMPL_H
#define CAPSTONE_X86_PLAIN_EVEX_REGISTER_IMPL_H

enum EvexRegisterOrder {
	EVEX_REGISTERS_THREE,
	EVEX_REGISTERS_PAIR,
	EVEX_REGISTERS_REVERSED
};
struct EvexRegisterOutput {
	struct VectorOutputRow instruction;
	uint8_t order;
};
#include "X86GenPlainEvexRegisterOutput.inc"

#ifdef X86_PLAIN_EVEX_ATT
static bool tryATTEvexRegister(cs_struct *handle, const uint8_t *code,
			       size_t size, cs_insn *insn, uint16_t *insn_size)
#else
/* Intel callers checked the live output options, callbacks, six-byte
 * extent, bare EVEX prefix and register ModR/M before entering here. */
bool X86_writeAdmittedEvexRegisters(const uint8_t *code, size_t size,
				    cs_insn *insn, uint16_t *insn_size)
#endif
{
#ifdef X86_PLAIN_EVEX_ATT
	if (size < 6 || code[0] != 0x62 || code[5] < 0xc0)
		return false;
	if (code[3] & 0x10)
		return writeATTRoundedRegisters(handle, code, insn, insn_size);
#endif
	const unsigned map = code[1] & 15, flags = code[2], p2 = code[3];
	const unsigned ll = p2 >> 5;
	if (map < 1 || map > 3 || !(flags & 4) || (p2 & 0x97) || ll >= 3)
		return false;
	const unsigned prefix = plain_evex_opcodes[map - 1][code[4]];
	const unsigned w = flags >> 7;
	const unsigned row =
		plain_evex_prefixes[prefix][(w * 4 + (flags & 3)) * 3 + ll];
	if (!row) {
#ifdef X86_VECTOR_TOKENS_ONLY
		/* Extracts have unequal register widths. Reuse their existing
		 * reader without restarting the public iterator. A register
		 * ModR/M cannot consume an address-register table. */
		if (X86_EVEX_REGISTER_EXTRACT((map << 8) | code[4]))
			return X86_writeVectorOutput(code, size, insn,
						     insn_size, NULL, true);
#endif
		return false;
	}
	const struct EvexRegisterOutput *record = &plain_evex_rows[row - 1];
	const bool pair = record->order != EVEX_REGISTERS_THREE;
	const unsigned src = ((~flags >> 3) & 15) | ((~p2 & 8) << 1);
	if ((record->instruction.immediate && size < 7) || (pair && src != 0))
		return false;
#ifdef X86_PLAIN_EVEX_ATT
	if (X86_ATT64_UNSUPPORTED(handle, insn))
		return false;
#endif
	const unsigned rxb = (~(unsigned)code[1] >> 5) & 7;
	const unsigned reg = ((code[5] >> 3) & 7) | ((rxb & 4) << 1) |
			     (~(unsigned)code[1] & 16);
	const unsigned rm = (code[5] & 7) | ((rxb & 3) << 3);
	const bool reversed = record->order == EVEX_REGISTERS_REVERSED;
	const unsigned regs[] = { reversed ? rm : reg,
				  reversed ? reg : (pair ? rm : src), rm };
#ifdef X86_PLAIN_EVEX_ATT
	return writeATTVectorRegisters(code, insn, insn_size, &record->instruction,
					 4, ll, 0x40 | (w << 3) | rxb, regs, pair ? 2 : 3, 4);
#else
	return writeVectorRegisters(code, insn, insn_size, &record->instruction,
				    4, ll, 0x40 | (w << 3) | rxb, ll, regs,
				    pair ? 2 : 3);
#endif
}

#endif
