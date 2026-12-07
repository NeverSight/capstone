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

/* Keep the existing unprefixed formatter and its miss edge in place. */
#pragma clang section text = ".cs_x86_att32_plain_memory_text" rodata = ".cs_x86_att32_plain_memory_rodata"
#define X86_SSE32_EXTRA_ROWS __attribute__((section(".cs_x86_att32_plain_memory_rodata")))
#include "X86GenATT32PlainMemoryRows.inc"
#undef X86_SSE32_EXTRA_ROWS

static __attribute__((noinline)) bool
writeATT32PlainMemory(const uint8_t *code, size_t size, cs_insn *insn, uint16_t *length)
{
	const unsigned header = 3;
	const unsigned opcode = code[1];
	const unsigned plan = att32_plain_memory_plans[0][opcode];
#define X86_ATT32_RECORD_ROWS att32_plain_memory_rows
#include "X86ATT32LegacyWrite.inc"
#undef X86_ATT32_RECORD_ROWS
}

static CS_PRESERVE_MOST __attribute__((noinline)) bool
decodeATT32PlainMemoryRecord(cs_struct *handle, const uint8_t *code, size_t size,
			     cs_insn *insn, uint16_t *length, bool batch)
{
	if ((!insn->detail || (handle->detail_opt & CS_OPT_ON)) &&
	    (handle->printer == X86_printATT32Vector || handle->printer == X86_ATT_printInst) &&
	    writeATT32PlainMemory(code, size, insn, length))
		return true;
	__attribute__((musttail)) return cs_decode_full_insn(
		handle, code, size, insn, length, batch);
}

#pragma clang section text = ".cs_x86_att32_mmx_text" rodata = ".cs_x86_att32_mmx_rodata"
#define X86_SSE32_EXTRA_ROWS __attribute__((section(".cs_x86_att32_mmx_rodata")))
#include "X86GenATT32MMXRows.inc"
#undef X86_SSE32_EXTRA_ROWS

static __attribute__((noinline)) bool
writeATT32MMX(const uint8_t *code, size_t size, cs_insn *insn, uint16_t *length)
{
	const unsigned opcode = code[1], header = 3;
	const unsigned plan = att32_mmx_plans[0][opcode];
#define X86_ATT32_MMX
#define X86_ATT32_RECORD_ROWS att32_mmx_rows
#include "X86ATT32LegacyWrite.inc"
#undef X86_ATT32_RECORD_ROWS
#undef X86_ATT32_MMX
}

static CS_PRESERVE_MOST __attribute__((noinline)) bool
decodeATT32MMXMiss(cs_struct *handle, const uint8_t *code, size_t size,
		   cs_insn *insn, uint16_t *length, bool batch)
{
	if (size >= 3 && (unsigned)code[1] - 0x60 < 0x20 &&
	    (!insn->detail || (handle->detail_opt & CS_OPT_ON)) &&
	    (handle->printer == X86_printATT32Vector || handle->printer == X86_ATT_printInst) &&
	    writeATT32MMX(code, size, insn, length))
		return true;
	__attribute__((musttail)) return cs_decode_full_insn(
		handle, code, size, insn, length, batch);
}
#pragma clang section text = ".cs_x86_att32_plain_memory_text" rodata = ".cs_x86_att32_plain_memory_rodata"

static CS_PRESERVE_MOST __attribute__((noinline, minsize)) bool
decodeATT32PlainMemoryMiss(cs_struct *handle, const uint8_t *code, size_t size,
			  cs_insn *insn, uint16_t *length, bool batch)
{
	if (size >= 3 && (code[1] & 0xfa) == 0x12 && code[2] < 0xc0) {
		__attribute__((musttail)) return decodeATT32PlainMemoryRecord(
			handle, code, size, insn, length, batch);
	}
	__attribute__((musttail)) return decodeATT32MMXMiss(
		handle, code, size, insn, length, batch);
}
#pragma clang section text = ".cs_x86_att_plain32_text" rodata = ".cs_x86_att_plain32_rodata"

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
	__attribute__((musttail)) return decodeATT32PlainMemoryMiss(
		handle, code, size, insn, length, batch);
}
