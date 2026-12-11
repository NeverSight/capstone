/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#ifndef CS_X86_ATT32_WORD_SHUFFLE_H
#define CS_X86_ATT32_WORD_SHUFFLE_H

#include "X86ATT32Options.h"

#define X86_ATT32_WORD_SHUFFLE_ROWS __attribute__((section(".cs_x86_att_word_shuffle_rodata")))
#include "X86GenATT32WordShuffleRows.inc"
#undef X86_ATT32_WORD_SHUFFLE_ROWS

#pragma clang section text = ".cs_x86_att_word_shuffle_text" rodata = ".cs_x86_att_word_shuffle_rodata"
static inline bool writeATT32WordShuffle(const uint8_t *code, size_t size,
					 cs_insn *insn, uint16_t *length)
{
	const unsigned header = 4, opcode = 0x70;
	const unsigned plan = 1 + (code[0] & 1);
#define X86_ATT32_RECORD_ROWS att32_word_shuffle_rows
#include "X86ATT32LegacyWrite.inc"
#undef X86_ATT32_RECORD_ROWS
}

CAPSTONE_INTERNAL CS_PRESERVE_MOST __attribute__((section(".cs_x86_att_word_shuffle_text"), nouwtable))
bool X86_decodeATTWordShuffle32(cs_struct *handle, const uint8_t *code, size_t size,
			       cs_insn *insn, uint16_t *length, cs_record_request request)
{
	if (code && size >= 5 && (code[0] & 0xfe) == 0xf2 &&
	    code[1] == 0x0f && code[2] == 0x70 &&
	    !X86_ATT32_EXTRA_UNSUPPORTED(handle, request) &&
	    (!insn->detail || (handle->detail_opt & CS_OPT_ON)) &&
	    (handle->printer == X86_printATT32Vector || handle->printer == X86_ATT_printInst) &&
	    writeATT32WordShuffle(code, size, insn, length))
		return true;
	__attribute__((musttail)) return cs_decode_full_insn(handle, code, size,
							    insn, length, request);
}

#endif
