/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#include <capstone/capstone.h>
#include <stdio.h>
#include <string.h>
#include "../../cs_priv.h"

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

static bool check_alias_views(csh handle)
{
	if (cs_support(CS_SUPPORT_DIET))
		return true;
	/* mr r10, r12 is or r10, r12, r12. The canonical operand pass
	 * runs on a closed stream only for real instruction detail. */
	static const uint8_t bytes[] = { 0x7d, 0x8a, 0x63, 0x78 };
	static const size_t views[] = { CS_OPT_DETAIL_REAL, CS_OPT_OFF,
					CS_OPT_ON };
	for (unsigned k = 0; k < sizeof(views) / sizeof(views[0]); ++k) {
		if (cs_option(handle, CS_OPT_DETAIL, views[k]) != CS_ERR_OK)
			return false;
		cs_insn *insn;
		if (cs_disasm(handle, bytes, sizeof(bytes), 0x1000, 1, &insn) !=
		    1)
			return false;
		const bool alias = views[k] == CS_OPT_ON;
		bool ok = insn->id == PPC_INS_OR && insn->is_alias &&
			  insn->alias_id == PPC_INS_ALIAS_MR &&
			  insn->usesAliasDetails == alias &&
			  !strcmp(insn->mnemonic, "mr") &&
			  !strcmp(insn->op_str, "r10, r12") &&
			  !!insn->detail == (views[k] != CS_OPT_OFF);
		if (ok && insn->detail) {
			const cs_ppc *ppc = &insn->detail->ppc;
			ok = ppc->op_count == (alias ? 2 : 3);
			for (unsigned i = 0; ok && i < ppc->op_count; ++i) {
				const cs_ppc_op *op = &ppc->operands[i];
				ok = op->type == PPC_OP_REG &&
				     op->reg ==
					     (i ? PPC_REG_R12 : PPC_REG_R10) &&
				     op->access ==
					     (i ? CS_AC_READ : CS_AC_WRITE);
			}
		}
		cs_free(insn, 1);
		if (!ok)
			return false;
	}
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

/* Make the immediate a tying source and the destination a tied register.
 * A decoder callback can supply ties even on a plain ADDI. */
static Disasm_t ordinary;

static bool decode_with_tie(csh handle, const uint8_t *code, size_t length,
			    MCInst *mi, uint16_t *size, uint64_t address,
			    void *info)
{
	if (!ordinary(handle, code, length, mi, size, address, info))
		return false;
	MCInst_recordTiedOperand(mi, 2, 0);
	return true;
}

static bool check_value_access(csh handle, cs_insn *insn)
{
	/* addi r2, r3, -1 */
	static const uint8_t bytes[] = { 0x38, 0x43, 0xff, 0xff };
	cs_struct *state = (cs_struct *)(uintptr_t)handle;
	ordinary = state->disasm;
	const bool diet = cs_support(CS_SUPPORT_DIET);
	for (unsigned i = 0; i < 3; ++i) {
		const bool tied = i == 1;
		const uint8_t *code = bytes;
		size_t length = sizeof(bytes);
		uint64_t address = 0x1000;
		state->disasm = tied ? decode_with_tie : ordinary;
		bool ok =
			cs_disasm_iter(handle, &code, &length, &address, insn);
		state->disasm = ordinary;
		if (!ok || length || insn->id != PPC_INS_ADDI)
			return false;
		const cs_ppc *ppc = &insn->detail->ppc;
		const cs_ppc_op *op = ppc->operands;
		const cs_ac_type rw = CS_AC_READ | CS_AC_WRITE;
		if (ppc->op_count != 3 || op[0].type != PPC_OP_REG ||
		    op[0].reg != PPC_REG_R2 || op[1].type != PPC_OP_REG ||
		    op[1].reg != PPC_REG_R3 || op[2].type != PPC_OP_IMM ||
		    op[2].imm != -1 ||
		    op[0].access != (diet ? CS_AC_INVALID :
				     tied ? rw :
					    CS_AC_WRITE) ||
		    op[1].access != (diet ? CS_AC_INVALID : CS_AC_READ) ||
		    op[2].access != (diet ? CS_AC_INVALID :
				     tied ? rw :
					    CS_AC_READ))
			return false;
	}
	return true;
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
	bool ok = insn && check_alias_views(handle) &&
		  check_branch_forms(handle, insn) &&
		  check_cr0_lists(handle, insn) &&
		  check_value_access(handle, insn) &&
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
