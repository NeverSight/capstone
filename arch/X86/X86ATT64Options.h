/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#ifndef CS_X86_ATT64_OPTIONS_H
#define CS_X86_ATT64_OPTIONS_H

#define X86_ATT64_UNSUPPORTED(handle, insn) \
	((handle)->syntax != CS_OPT_SYNTAX_ATT || \
	 (handle)->mode != CS_MODE_64 || (handle)->no_text || \
	 (handle)->imm_unsigned || (handle)->mnem_list || \
	 (handle)->doing_mem || (handle)->disasm != X86_getInstruction || \
	 (handle)->insn_id != X86_get_insn_id || \
	 (handle)->printer != X86_ATT_printInst || \
	 (handle)->post_printer != X86_postprinter || \
	 cs_vsnprintf != cs_default_vsnprintf || \
	 ((insn)->detail && !((handle)->detail_opt & CS_OPT_ON)))

#endif
