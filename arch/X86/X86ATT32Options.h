/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#ifndef CS_X86_ATT32_OPTIONS_H
#define CS_X86_ATT32_OPTIONS_H

#define X86_ATT32_EXTRA_UNSUPPORTED(handle, batch) \
	((handle)->syntax != CS_OPT_SYNTAX_ATT || (batch) || (handle)->no_text || \
	    (handle)->mode != CS_MODE_32 || (handle)->imm_unsigned || (handle)->mnem_list || \
	    (handle)->doing_mem || (handle)->disasm != X86_getInstruction || \
	    (handle)->insn_id != X86_get_insn_id || (handle)->post_printer != X86_postprinter || \
	    cs_vsnprintf != cs_default_vsnprintf)

#endif
