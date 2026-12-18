/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#include <capstone/capstone.h>
#include <stdio.h>
#include <string.h>

static bool check(csh handle, cs_insn *insn, size_t syntax, const char *text)
{
	/* add r2, r3, r4 */
	static const uint8_t bytes[] = { 0x7c, 0x43, 0x22, 0x14 };
	const uint8_t *code = bytes;
	size_t size = sizeof(bytes);
	uint64_t address = 0x1000;
	insn->mnemonic[0] = insn->op_str[0] = '\0';
	if (cs_option(handle, CS_OPT_SYNTAX, syntax) != CS_ERR_OK ||
	    !cs_disasm_iter(handle, &code, &size, &address, insn) ||
	    code != bytes + sizeof(bytes) || size || address != 0x1004 ||
	    insn->id != PPC_INS_ADD || insn->size != sizeof(bytes))
		return false;

	bool diet = cs_support(CS_SUPPORT_DIET);
	if (strcmp(insn->mnemonic, diet ? "" : "add") ||
	    strcmp(insn->op_str, diet ? "" : text))
		return false;

	static const ppc_reg regs[] = { PPC_REG_R2, PPC_REG_R3, PPC_REG_R4 };
	const cs_ppc *detail = &insn->detail->ppc;
	if (detail->op_count != sizeof(regs) / sizeof(regs[0]))
		return false;
	for (size_t i = 0; i < detail->op_count; ++i)
		if (detail->operands[i].type != PPC_OP_REG ||
		    detail->operands[i].reg != regs[i])
			return false;
	return true;
}

static bool check_branch_forms(csh handle, cs_insn *insn)
{
	if (cs_support(CS_SUPPORT_DIET))
		return true;
	static const uint8_t code[] = {
		0x41, 0x82, 0x00, 0x08, /* beq */
		0x4e, 0x80, 0x00, 0x20, /* blr */
		0x7c, 0x43, 0x22, 0x14, /* add */
	};
	const uint8_t *next = code;
	size_t size = sizeof(code);
	uint64_t address = 0x1000;
	const cs_ppc *ppc = &insn->detail->ppc;
	if (!cs_disasm_iter(handle, &next, &size, &address, insn) ||
	    !ppc_is_b_form(ppc->format) || ppc->bc.bo != 12 || ppc->bc.bi != 2)
		return false;
	if (!cs_disasm_iter(handle, &next, &size, &address, insn) ||
	    ppc->format != PPC_INSN_FORM_XLFORM_2 || ppc->bc.bo != 20 ||
	    ppc->bc.bi != 0 || ppc->bc.bh != PPC_BH_SUBROUTINE_RET)
		return false;
	return cs_disasm_iter(handle, &next, &size, &address, insn) &&
	       size == 0 && ppc->format == PPC_INSN_FORM_XOFORM_1 &&
	       ppc->bc.bh == PPC_BH_INVALID && ppc->bc.bi == UINT8_MAX;
}

static bool check_cr0_lists(csh handle, cs_insn *insn)
{
	if (cs_support(CS_SUPPORT_DIET))
		return true;
	static const uint8_t code[] = {
		0x7c, 0x43, 0x22, 0x15, /* add. */
		0x7c, 0x43, 0x26, 0x15, /* addo. */
		0x7c, 0x43, 0x24, 0x15, /* addco. */
		0x7c, 0x43, 0x22, 0x14, /* add */
	};
	static const uint16_t writes[] = { PPC_REG_CARRY, PPC_REG_XER,
					   PPC_REG_CR0 };
	const uint8_t *next = code;
	size_t size = sizeof(code);
	uint64_t address = 0x1000;
	const cs_detail *detail = insn->detail;
	for (unsigned int n = 1; n <= 3; ++n) {
		if (!cs_disasm_iter(handle, &next, &size, &address, insn) ||
		    detail->regs_write_count != n || !detail->ppc.update_cr0 ||
		    memcmp(detail->regs_write, writes + (3 - n),
			   n * sizeof(*writes)))
			return false;
	}
	return cs_disasm_iter(handle, &next, &size, &address, insn) && !size &&
	       !detail->ppc.update_cr0 && !detail->regs_write_count &&
	       insn->id == PPC_INS_ADD;
}

int main(void)
{
	csh handle;
	if (cs_open(CS_ARCH_PPC, CS_MODE_32 | CS_MODE_BIG_ENDIAN, &handle) !=
	    CS_ERR_OK)
		return 1;
	if (cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON) != CS_ERR_OK) {
		cs_close(&handle);
		return 1;
	}
	cs_insn *insn = cs_malloc(handle);
	bool ok = insn && check_branch_forms(handle, insn) &&
		  check_cr0_lists(handle, insn) &&
		  check(handle, insn, CS_OPT_SYNTAX_DEFAULT, "r2, r3, r4") &&
		  check(handle, insn, CS_OPT_SYNTAX_PERCENT, "%r2, %r3, %r4") &&
		  check(handle, insn, CS_OPT_SYNTAX_NOREGNAME, "2, 3, 4") &&
		  check(handle, insn,
			CS_OPT_SYNTAX_PERCENT | CS_OPT_SYNTAX_NOREGNAME,
			"2, 3, 4");
	if (insn)
		cs_free(insn, 1);
	cs_close(&handle);
	if (!ok)
		fprintf(stderr,
			"PowerPC register syntax or operand details differ\n");
	return ok ? 0 : 1;
}
