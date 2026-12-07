/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#pragma clang section text = ".cs_x86_att_plain32_text" rodata = ".cs_x86_att_plain32_rodata"

#include "../../cs_disasm_internal.h"
#include "X86ATTMemoryOutput.h"
#include "X86ATT32LegacyWriterType.h"
#include "X86OutputOptions.h"
#include "X86GenSimpleOutput.inc"
#include "X86VectorRegisterWriter.h"

#define X86_ATT32_PLAIN_ROWS __attribute__((section(".cs_x86_att_plain32_rodata")))
#include "X86GenATT32PlainRows.inc"
#undef X86_ATT32_PLAIN_ROWS

CAPSTONE_INTERNAL void X86_printATT32Vector(MCInst *mi, SStream *stream, void *info);

/* The dword destination is common to the unprefixed MOVSX and MOVZX forms. */
static const struct X86ATT32LegacyRow att32_extend_memory[][2] = {
	{ { 0 } },
	{ { 0 }, { X86_INS_MOVZX, "movzbl", 0, { 0 }, { 1, 4 }, { CS_AC_READ, CS_AC_WRITE }, false, false } },
	{ { 0 }, { X86_INS_MOVZX, "movzwl", 0, { 0 }, { 2, 4 }, { CS_AC_READ, CS_AC_WRITE }, false, false } },
	{ { 0 }, { X86_INS_MOVSX, "movsbl", 0, { 0 }, { 1, 4 }, { CS_AC_READ, CS_AC_WRITE }, false, false } },
	{ { 0 }, { X86_INS_MOVSX, "movswl", 0, { 0 }, { 2, 4 }, { CS_AC_READ, CS_AC_WRITE }, false, false } },
};

static inline bool writeATT32PlainRecord(const uint8_t *code, size_t size,
					 cs_insn *insn, uint16_t *length)
{
	const unsigned header = 3;
	const unsigned opcode = code[1];
	const bool extend = (opcode & 0xf6) == 0xb6;
	if (extend && code[header - 1] >= 0xc0)
		return false;
	const unsigned plan = extend ? 1 + ((opcode & 8) >> 2) + (opcode & 1) :
					att32_plain_plans[0][opcode];
	const struct X86ATT32LegacyRow (*rows)[2] = extend ? att32_extend_memory : att32_plain_rows;
#define X86_ATT32_INTEGER_DEST extend
#define X86_ATT32_RECORD_ROWS rows
#include "X86ATT32LegacyWrite.inc"
#undef X86_ATT32_RECORD_ROWS
#undef X86_ATT32_INTEGER_DEST
}

/* The existing PE32 miss keeps its canonical target in a raw archive. */
CAPSTONE_INTERNAL CS_PRESERVE_MOST __attribute__((minsize)) bool
__wrap_X86_decodeATT32VectorMiss(cs_struct *handle, const uint8_t *code, size_t size,
				 cs_insn *insn, uint16_t *length, bool batch)
{
	/* The dispatcher selected the unprefixed non-branch 0F map. */
	if (size >= 3 && (!insn->detail || (handle->detail_opt & CS_OPT_ON)) &&
	    (handle->printer == X86_printATT32Vector || handle->printer == X86_ATT_printInst) &&
	    writeATT32PlainRecord(code, size, insn, length))
		return true;
	__attribute__((musttail)) return cs_decode_full_insn(
		handle, code, size, insn, length, batch);
}
