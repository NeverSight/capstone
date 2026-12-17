/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#ifndef CS_X86_EVEX_TRANSFER_H
#define CS_X86_EVEX_TRANSFER_H

/* Packed unaligned moves with a memory operand and a nonzero
 * opmask. A masked store cannot use zeroing. Both the public scan
 * and the Intel memory reader provide a complete EVEX and ModR/M. */
static inline unsigned X86_maskedMoveID(const uint8_t *code)
{
	if ((code[1] & 15) != 1 || (code[4] & 0xfe) != 0x10 || !(code[3] & 7) ||
	    (code[3] & 0x18) != 8 || (code[3] & 0x60) == 0x60 ||
	    ((code[3] & 0x80) && (code[4] & 1)))
		return 0;
	return code[2] == 0x7c ? X86_INS_VMOVUPS :
	       code[2] == 0xfd ? X86_INS_VMOVUPD :
				 0;
}

/* Both readers provide a bare EVEX memory form through the ModR/M
 * byte. Only these unmasked loads reserve both source selectors.
 * Match the opcode map too: 0F3A 19 is an extract with an immediate. */
static inline unsigned X86_evexTransferID(const uint8_t *code)
{
	const unsigned ll = code[3] >> 5;
	if ((code[3] & 0x9f) != 8 || ll == 3)
		return 0;
	const unsigned map = code[1] & 15;
	const unsigned op = code[4];
	if (map == 2) {
		if (op == 0x18 && code[2] == 0x7d)
			return X86_INS_VBROADCASTSS;
		if (op == 0x19 && code[2] == 0xfd && ll)
			return X86_INS_VBROADCASTSD;
		if (op == 0x1a && (code[2] & 0x7f) == 0x7d && ll)
			return code[2] >> 7 ? X86_INS_VBROADCASTF64X2 :
					      X86_INS_VBROADCASTF32X4;
	} else if (map == 1) {
		if (op == 0x12 && code[2] == 0xff)
			return X86_INS_VMOVDDUP;
		if ((op & 0xfb) == 0x12 && code[2] == 0x7e)
			return op == 0x12 ? X86_INS_VMOVSLDUP : X86_INS_VMOVSHDUP;
	}
	return 0;
}

#endif
