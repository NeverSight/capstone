/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#include <stdio.h>
#include <string.h>
#include "../../cs_priv.h"

/* An installed decoder callback can inspect the decoded MC operands. It
 * also gives these tests the ordinary table decoder as an independent path. */
static Disasm_t ordinary;
static unsigned operand_count;

static bool inspect_operands(csh handle, const uint8_t *code, size_t length,
			     MCInst *inst, uint16_t *size, uint64_t address,
			     void *info)
{
	bool ok = ordinary(handle, code, length, inst, size, address, info);
	operand_count = MCInst_getNumOperands(inst);
	return ok;
}

static bool compare(csh handles[2], uint32_t word, bool big_endian,
		    size_t length, bool has_operands)
{
	uint8_t code[4];
	for (unsigned i = 0; i < 4; ++i)
		code[big_endian ? 3 - i : i] = (uint8_t)(word >> (8 * i));
	const uint8_t *cursor[2] = { code, code };
	size_t left[2] = { length, length };
	uint64_t pc[2] = { UINT64_MAX - 2, UINT64_MAX - 2 };
	cs_insn insn[2];
	cs_detail detail[2];
	bool ok[2];
	for (unsigned i = 0; i < 2; ++i) {
		memset(&insn[i], 0xa5, sizeof(insn[i]));
		memset(&detail[i], 0x5a, sizeof(detail[i]));
		insn[i].is_alias = insn[i].usesAliasDetails = insn[i].illegal =
			false;
		insn[i].detail = &detail[i];
		ok[i] = cs_disasm_iter(handles[i], &cursor[i], &left[i], &pc[i],
				       &insn[i]);
		if (insn[i].detail != &detail[i])
			return false;
		insn[i].detail = NULL;
	}
	if (ok[0] == ok[1] && left[0] == left[1] && pc[0] == pc[1] &&
	    cursor[0] == cursor[1] &&
	    cs_errno(handles[0]) == cs_errno(handles[1]) &&
	    !memcmp(&insn[0], &insn[1], sizeof(cs_insn)) &&
	    !memcmp(&detail[0], &detail[1], sizeof(cs_detail)) &&
	    (!has_operands || (ok[1] && operand_count > 0)))
		return true;
	fprintf(stderr, "MIPS scan mismatch for %08x, length %zu, %s-endian\n",
		(unsigned)word, length, big_endian ? "big" : "little");
	return false;
}

/* Switch a single live handle between each output form. An installed
 * inspection callback must keep receiving the ordinary operands. */
static bool check_option_changes(csh handles[2], bool big_endian)
{
	const cs_opt_type option[] = { CS_OPT_TEXT, CS_OPT_DETAIL, CS_OPT_TEXT,
				       CS_OPT_DETAIL, CS_OPT_TEXT };
	const cs_opt_value value[] = { CS_OPT_ON, CS_OPT_ON, CS_OPT_OFF,
				       CS_OPT_OFF, CS_OPT_ON };
	for (unsigned i = 0; i < sizeof(option) / sizeof(*option); ++i) {
		for (unsigned h = 0; h < 2; ++h)
			if (cs_option(handles[h], option[i], value[i]) != CS_ERR_OK)
				return false;
		if (((cs_struct *)(uintptr_t)handles[1])->disasm != inspect_operands ||
		    !compare(handles, 0x24080001, big_endian, 4, true))
			return false;
	}
	return true;
}

static bool check_mode(cs_mode mode)
{
	static const uint32_t words[] = {
		0x2128ffff, 0x012a4020, 0x012a4021, 0x012a4022,
		0x012a4023, 0x012a4024, 0x012a4025, 0x012a4026,
		0x012a4027, 0x012a402a, 0x012a402b,
		0x24080001, 0x3128ffff, 0x35080000,
		0x3928ffff, 0x8fa80000, 0xafa8fffc,
		0x10000000, 0x1109ffff, 0x15000004, 0x29080000,
		0x2d28ffff, 0x81a88000, 0x85a87fff, 0x91a80001,
		0x95a8ffff, 0xa1a80000, 0xa5a8ffff,
	};
	static const uint32_t others[] = {
		0x012a4060, 0x012a4067, 0x012a47eb,
		0x6508ffff, 0xdfa80000, 0xffa8fffc, 0x10000002,
		0,	    0x03e00008, 0xffffffff,
	};
	csh handles[2] = { 0 };
	bool success = false, big_endian = (mode & CS_MODE_BIG_ENDIAN) != 0;
	for (unsigned i = 0; i < 2; ++i)
		if (cs_open(CS_ARCH_MIPS, mode, &handles[i]))
			goto done;
	cs_struct *reference = (cs_struct *)(uintptr_t)handles[1];
	ordinary = reference->disasm;
	reference->disasm = inspect_operands;
	for (unsigned options = 0; options < 4; ++options) {
		for (unsigned i = 0; i < 2; ++i)
			if (cs_option(handles[i], CS_OPT_TEXT,
				      options & 1 ? CS_OPT_ON : CS_OPT_OFF) ||
			    cs_option(handles[i], CS_OPT_DETAIL,
				      options & 2 ? CS_OPT_ON : CS_OPT_OFF))
				goto done;
		for (unsigned i = 0; i < sizeof(words) / sizeof(words[0]); ++i)
			for (size_t length = 0; length <= 4; ++length)
				if (!compare(handles, words[i], big_endian,
					     length, length == 4))
					goto done;
		for (unsigned i = 0; i < sizeof(others) / sizeof(others[0]);
		     ++i)
			if (!compare(handles, others[i], big_endian, 4, false))
				goto done;
	}
	success = check_option_changes(handles, big_endian);
done:
	for (unsigned i = 0; i < 2; ++i)
		if (handles[i])
			cs_close(&handles[i]);
	return success;
}

static bool check_sc_ptr64(bool r6, bool big, bool ptr64)
{
	const cs_mode mode = (r6 ? CS_MODE_MIPS64R6 : CS_MODE_MIPS64R2) |
			     (big ? CS_MODE_BIG_ENDIAN : 0) |
			     (ptr64 ? CS_MODE_MIPS_PTR64 : 0);
	csh handle;
	if (cs_open(CS_ARCH_MIPS, mode, &handle))
		return false;
	bool ok = false;
	cs_insn *insn = NULL;
	if (cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON) ||
	    !(insn = cs_malloc(handle)))
		goto done;

	const int offsets[] = { 0, -4, 19, r6 ? -256 : -32768,
				r6 ? 255 : 32767 };
	for (unsigned j = 0; j < sizeof(offsets) / sizeof(offsets[0]); ++j) {
		const unsigned offset = (unsigned)offsets[j];
		/* sc $v0, offset($a0), with distinct value and base registers. */
		const uint32_t word =
			(4u << 21) | (2u << 16) |
			(r6 ? (31u << 26) | ((offset & 0x1ff) << 7) | 0x26 :
			      (56u << 26) | (offset & 0xffff));
		uint8_t code[4];
		for (unsigned k = 0; k < 4; ++k)
			code[big ? 3 - k : k] = (uint8_t)(word >> (8 * k));
		const uint8_t *at = code;
		size_t left = sizeof(code);
		uint64_t pc = 0x1000;
		if (!cs_disasm_iter(handle, &at, &left, &pc, insn) ||
		    insn->id != MIPS_INS_SC || insn->size != 4 || left ||
		    at != code + 4 || pc != 0x1004)
			goto done;
		const cs_mips *m = &insn->detail->mips;
		if (m->op_count != 2 || m->operands[0].type != MIPS_OP_REG ||
		    m->operands[0].reg != MIPS_REG_V0 ||
		    m->operands[1].type != MIPS_OP_MEM ||
		    m->operands[1].mem.base != MIPS_REG_A0 ||
		    m->operands[1].mem.disp != offsets[j])
			goto done;
#ifndef CAPSTONE_DIET
		if (offsets[j] == -4 && (strcmp(insn->mnemonic, "sc") ||
					 strcmp(insn->op_str, "$v0, -4($a0)")))
			goto done;
#endif
	}
	ok = true;
done:
	if (!ok)
		fprintf(stderr,
			"incorrect SC operands for MIPS mode %u: %s %s\n",
			(unsigned)mode, insn ? insn->mnemonic : "",
			insn ? insn->op_str : "");
	if (insn)
		cs_free(insn, 1);
	cs_close(&handle);
	return ok;
}

#ifndef CAPSTONE_DIET
static bool check_reused_alias(cs_mode mode)
{
	/* Decode a branch alias first, then a common ADDIU scan terminal. */
	const bool big = mode & CS_MODE_BIG_ENDIAN;
	const uint8_t branch[] = { big ? 0x10 : 0x8d, big ? 0 : 4,
				   big ? 4 : 0, big ? 0x8d : 0x10 };
	const uint8_t addiu[] = { big ? 0x24 : 0, big ? 9 : 0,
				  big ? 0 : 9, big ? 0 : 0x24 };
	csh handle;
	if (cs_open(CS_ARCH_MIPS, mode, &handle))
		return false;
	bool ok = false;
	cs_insn *insn = NULL;
	if (cs_option(handle, CS_OPT_DETAIL, CS_OPT_DETAIL_REAL) ||
	    !(insn = cs_malloc(handle)))
		goto done;
	cs_detail *detail = insn->detail;
	const uint8_t *cursor = branch;
	size_t left = sizeof(branch);
	uint64_t address = 0x1000;
	if (!cs_disasm_iter(handle, &cursor, &left, &address, insn) ||
	    !insn->is_alias || insn->alias_id != MIPS_INS_ALIAS_B) {
		fprintf(stderr, "MIPS test did not decode the branch alias\n");
		goto done;
	}
	if (cs_option(handle, CS_OPT_DETAIL, CS_OPT_OFF) ||
	    cs_option(handle, CS_OPT_TEXT, CS_OPT_OFF))
		goto done;
	cursor = addiu;
	left = sizeof(addiu);
	address = 0x1000;
	ok = cs_disasm_iter(handle, &cursor, &left, &address, insn) &&
	     insn->id == MIPS_INS_ADDIU && insn->size == sizeof(addiu) &&
	     !insn->is_alias && !insn->usesAliasDetails && !insn->alias_id &&
	     insn->detail == detail && !insn->mnemonic[0] && !insn->op_str[0];
done:
	if (insn)
		cs_free(insn, 1);
	cs_close(&handle);
	return ok;
}
#endif

int main(void)
{
#ifndef CAPSTONE_DIET
	if (!check_reused_alias(CS_MODE_MIPS32R2) ||
	    !check_reused_alias(CS_MODE_MIPS64R2 | CS_MODE_BIG_ENDIAN)) {
		fprintf(stderr, "MIPS scan retained stale alias state\n");
		return 1;
	}
#endif
	const cs_mode modes[] = { CS_MODE_MIPS32, CS_MODE_MIPS64,
				  CS_MODE_MIPS32 | CS_MODE_BIG_ENDIAN,
				  CS_MODE_MIPS64 | CS_MODE_BIG_ENDIAN };
	for (unsigned i = 0; i < sizeof(modes) / sizeof(modes[0]); ++i)
		if (!check_mode(modes[i]))
			return 1;
	for (unsigned r6 = 0; r6 < 2; ++r6)
		for (unsigned big = 0; big < 2; ++big)
			for (unsigned ptr64 = 0; ptr64 < 2; ++ptr64)
				if (!check_sc_ptr64(r6, big, ptr64))
					return 1;
	return 0;
}
