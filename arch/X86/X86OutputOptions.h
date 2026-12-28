/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#ifndef CS_X86_OUTPUT_OPTIONS_H
#define CS_X86_OUTPUT_OPTIONS_H

#include "../../cs_priv.h"
#include "../../utils.h"
#include "X86Disassembler.h"
#include "X86InstPrinter.h"
#include "X86InstPrinterCommon.h"
#include "X86Mapping.h"

/* Called by the static i386 iterator with at least one input byte. */
CAPSTONE_INTERNAL CS_PRESERVE_MOST bool
X86_decodeOutputMiss32(cs_struct *handle, const uint8_t *code, size_t size,
			cs_insn *insn, uint16_t *insn_size, bool batch);

#ifdef X86_I386_SHARED_IMMEDIATE
struct X86SimpleOutput;
/* The caller checked a register-direct ModR/M and the imm8 or imm32 extent. */
CAPSTONE_INTERNAL void X86_writeRegisterImmediate32(
	cs_insn *insn, const struct X86SimpleOutput *row, const uint8_t *code,
	unsigned width, uint16_t *insn_size);
#endif

/* Intel VEX2 memory operand, with the header and ModR/M already checked. */
CAPSTONE_INTERNAL bool X86_writeVex32IndexedMemory(
	const uint8_t *code, size_t size, cs_insn *insn, uint16_t *insn_size);

/* Intel output options and callbacks, 64-bit mode, six readable bytes,
 * bare EVEX and a register ModR/M were checked by the caller. */
CAPSTONE_INTERNAL bool X86_writeAdmittedEvexRegisters(const uint8_t *code,
						      size_t size,
						      cs_insn *insn,
						      uint16_t *insn_size);

/* Same admission, but with a memory ModR/M. The memory reader still
 * checks its entire addressing and immediate extent. */
#ifdef CS_X86_WORD_EVEX
CAPSTONE_INTERNAL bool X86_writeAdmittedEvexMemory(const uint8_t *code,
						   size_t size, cs_insn *insn,
						   uint16_t *insn_size);
#endif

/* Called after the static i386 memory writer declines the encoding. */
CAPSTONE_INTERNAL CS_PRESERVE_MOST bool
X86_decodeRegisterFallback32(cs_struct *handle, const uint8_t *code,
			     size_t size, cs_insn *insn, uint16_t *insn_size,
			     bool batch);

/* Called by the static AMD64 iterator with at least one input byte. */
CAPSTONE_INTERNAL CS_PRESERVE_MOST bool
X86_decodeOutputMiss64(cs_struct *handle, const uint8_t *code, size_t size,
			cs_insn *insn, uint16_t *insn_size, bool batch);

/* Keep the mode, option and callback checks in a single short-circuit chain
 * in both instantiations of the scalar writer. */
#define X86_OUTPUT_OPTIONS_UNSUPPORTED(handle) \
	 ((handle)->imm_unsigned || \
	 (handle)->mnem_list || (handle)->doing_mem || \
	 ((handle)->syntax != CS_OPT_SYNTAX_INTEL && \
	  (handle)->syntax != CS_OPT_SYNTAX_DEFAULT))

#define X86_OUTPUT_UNSUPPORTED(handle, mode_mismatch) \
	((mode_mismatch) || (handle)->no_text || X86_OUTPUT_OPTIONS_UNSUPPORTED(handle) || \
	 (handle)->disasm != X86_getInstruction || \
	 (handle)->insn_id != X86_get_insn_id || \
	 (handle)->printer != X86_Intel_printInst || \
	 (handle)->post_printer != X86_postprinter || \
	 cs_vsnprintf != cs_default_vsnprintf)

#endif
