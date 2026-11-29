/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#include <capstone/capstone.h>
#include <stdio.h>

static bool check_form(csh handle, bool att, bool pd, bool wide, bool reverse,
		       bool memory)
{
	const uint8_t bytes[] = { 0xc4,
				  0xe3,
				  (uint8_t)(0x49 | (wide << 2) |
					    (reverse << 7)),
				  (uint8_t)(pd ? 0x49 : 0x48),
				  (uint8_t)(memory ? 0x10 : 0xd3),
				  0x43 };
	cs_insn *insn;
	if (cs_disasm(handle, bytes, sizeof(bytes), 0, 1, &insn) != 1)
		return false;
	const unsigned id = pd ? X86_INS_VPERMIL2PD : X86_INS_VPERMIL2PS;
	bool ok = insn->size == sizeof(bytes) && insn->id == id;
	if (!cs_support(CS_SUPPORT_DIET)) {
		const cs_x86 *x = &insn->detail->x86;
		const unsigned rm = reverse ? 3 : 2;
		ok = ok && cs_insn_group(handle, insn, X86_GRP_XOP) &&
		     x->op_count == 5;
		for (unsigned i = 0; ok && i < 5; ++i) {
			const cs_x86_op *op = &x->operands[att ? 4 - i : i];
			if (i == 4)
				ok = op->type == X86_OP_IMM && op->imm == 3;
			else
				ok = op->type == (i == rm && memory ?
							  X86_OP_MEM :
							  X86_OP_REG) &&
				     op->access == (i == 0 ? CS_AC_WRITE :
							     CS_AC_READ) &&
				     op->size == (wide ? 32 : 16);
		}
	}
	if (!ok)
		fprintf(stderr,
			"VPERMIL2 id=%u pp=%02x op=%02x modrm=%02x att=%d\n",
			insn->id, bytes[2], bytes[3], bytes[4], att);
	cs_free(insn, 1);
	return ok;
}

int main(void)
{
	const cs_mode modes[] = { CS_MODE_16, CS_MODE_32, CS_MODE_64 };
	for (unsigned m = 0; m < sizeof(modes) / sizeof(modes[0]); ++m) {
		csh handle;
		if (cs_open(CS_ARCH_X86, modes[m], &handle) ||
		    cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON))
			return 1;
		for (unsigned syntax = 0; syntax < 2; ++syntax) {
			cs_err err = cs_option(handle, CS_OPT_SYNTAX,
					       syntax ? CS_OPT_SYNTAX_ATT :
							CS_OPT_SYNTAX_INTEL);
			if (syntax &&
			    (err == CS_ERR_X86_ATT || err == CS_ERR_DIET))
				continue;
			if (err)
				return 1;
			for (unsigned form = 0; form < 16; ++form)
				if (!check_form(handle, syntax, form & 1,
						form & 2, form & 4, form & 8))
					return 1;
		}
		cs_close(&handle);
	}
	return 0;
}
