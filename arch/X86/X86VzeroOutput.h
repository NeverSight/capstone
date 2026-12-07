/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#ifndef CS_X86_VZERO_OUTPUT_H
#define CS_X86_VZERO_OUTPUT_H

/* The caller validated an unprefixed C5 F8/FC 77 encoding. */
static inline __attribute__((always_inline)) void
X86_writeVzeroRecord(cs_struct *handle, const uint8_t *code, cs_insn *insn,
		   uint16_t *insn_size, bool wide)
{
	const bool all = (code[1] & 4) != 0;
	insn->size = *insn_size = 3;
	memcpy(insn->bytes, code, 3);
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	if (all)
		memcpy(insn->mnemonic, "vzeroall", sizeof("vzeroall"));
	else
		memcpy(insn->mnemonic, "vzeroupper",
		       sizeof("vzeroupper"));
	memset(insn->op_str, 0, sizeof(insn->op_str));
	if (insn->detail) {
		cs_detail *detail = insn->detail;
		memset(detail, 0,
		       offsetof(cs_detail, x86) + sizeof(cs_x86));
		detail->x86.addr_size = wide ? 8 : 4;
		detail->x86.rex = wide ? 0x40 : 0;
		memcpy(detail->x86.opcode, code, 2);
		X86_get_insn_id(handle, insn,
				all ? X86_VZEROALL : X86_VZEROUPPER);
	} else {
		insn->id = all ? X86_INS_VZEROALL : X86_INS_VZEROUPPER;
	}
}

#endif
