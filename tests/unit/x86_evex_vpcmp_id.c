/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#include <capstone/capstone.h>

#include <stdbool.h>
#include <stdio.h>
#include <string.h>

static bool check(bool condition, const char *message)
{
	if (!condition)
		fprintf(stderr, "EVEX compare ID check failed: %s\n", message);
	return condition;
}

static bool test_vpcmp(csh handle, bool expect_detail)
{
	// vpcmpnled k1 {k2}, zmm2, zmm3
	static const uint8_t code[] = { 0x62, 0xf3, 0x6d, 0x4a,
					0x1f, 0xcb, 0x06 };
	cs_insn *insn = NULL;
	bool success = true;
	size_t count = cs_disasm(handle, code, sizeof(code), 0x1000, 1, &insn);
	const char *name;

	if (cs_support(CS_SUPPORT_X86_REDUCE)) {
		cs_free(insn, count);
		return check(count == 0, "reduced table omits the EVEX compare");
	}
	if (!check(count == 1, "instruction decodes"))
		return false;
	if (!cs_support(CS_SUPPORT_DIET))
		success &= check(strcmp(insn[0].mnemonic, "vpcmpnled") == 0,
				 "condition-specific mnemonic is preserved");
	success &= check(insn[0].id == X86_INS_VPCMPD,
			 "public ID identifies the packed dword compare family");
	name = cs_insn_name(handle, insn[0].id);
	if (!cs_support(CS_SUPPORT_DIET))
		success &= check(name != NULL && strcmp(name, "vpcmpd") == 0,
				 "public instruction name is vpcmpd");
	success &= check((insn[0].detail != NULL) == expect_detail,
			 "detail availability matches the option");
	if (expect_detail && insn[0].detail != NULL) {
		success &= check(insn[0].detail->x86.avx_cc == X86_AVX_CC_NLE,
				 "predicate detail is NLE");
	}
	if (!success) {
		fprintf(stderr, "actual id=%u name=%s mnemonic=%s operands=%s\n",
			insn[0].id, name ? name : "(null)", insn[0].mnemonic,
			insn[0].op_str);
	}

	cs_free(insn, count);
	return success;
}

/* Both APIs keep the public VCMP alias while the immediate selects the
 * condition in the instruction text and operand details. */
static bool test_floating_compare(csh handle)
{
	static const uint8_t bytes[][7] = {
		{ 0xc5, 0xfb, 0xc2, 0xda, 0x06 },
		{ 0x62, 0xf1, 0x4c, 0x0b, 0xc2, 0xd0, 0xa5 },
	};
	static const size_t sizes[] = { 5, 7 };
	if (cs_support(CS_SUPPORT_X86_REDUCE))
		return true;
	cs_insn *slot = cs_malloc(handle);
	if (!check(slot != NULL, "allocate compare iterator"))
		return false;
	bool ok = true;
	for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); ++i) {
		const uint8_t *cursor = bytes[i];
		size_t left = sizes[i];
		uint64_t address = 0x1000;
		cs_insn *array = NULL;
		size_t count = cs_disasm(handle, cursor, left, address, 1, &array);
		bool decoded = cs_disasm_iter(handle, &cursor, &left,
					      &address, slot);
		ok &= check(count == 1 && decoded && left == 0 &&
				    address == 0x1000 + sizes[i],
			    "both floating compare decoders consume the instruction");
		if (count && decoded) {
			ok &= check(array[0].id == X86_INS_VCMP &&
					    slot->id == array[0].id,
				    "floating predicate keeps its public alias ID");
			ok &= check(strcmp(slot->mnemonic, array[0].mnemonic) == 0 &&
					    strcmp(slot->op_str, array[0].op_str) == 0,
				    "floating predicate text agrees across APIs");
			if (slot->detail && array[0].detail)
				ok &= check(slot->detail->x86.avx_cc ==
						    array[0].detail->x86.avx_cc,
					    "floating predicate detail agrees across APIs");
		}
		cs_free(array, count);
	}
	cs_free(slot, 1);
	return ok;
}

static bool test_integer_scan(csh handle)
{
	static const struct {
		uint8_t opcode;
		unsigned int family[2];
	} forms[] = {
		{ 0x1e, { X86_INS_VPCMPUD, X86_INS_VPCMPUQ } },
		{ 0x1f, { X86_INS_VPCMPD, X86_INS_VPCMPQ } },
		{ 0x3e, { X86_INS_VPCMPUB, X86_INS_VPCMPUW } },
		{ 0x3f, { X86_INS_VPCMPB, X86_INS_VPCMPW } },
	};
	bool ok = true;
	if (!check(cs_option(handle, CS_OPT_TEXT, CS_OPT_OFF) == CS_ERR_OK,
		   "disable instruction text"))
		return false;
	cs_insn *slot = cs_malloc(handle);
	if (!check(slot != NULL, "allocate integer compare iterator"))
		return false;
	for (size_t i = 0; i < sizeof(forms) / sizeof(forms[0]); ++i) {
		for (unsigned int w = 0; w < 2; ++w) {
			uint8_t raw[] = { 0x62, 0xf3, (uint8_t)(0x6d | (w << 7)),
					  0x4a, forms[i].opcode, 0xcb, 0x06 };
			const uint8_t *cursor = raw;
			size_t left = sizeof(raw);
			uint64_t address = 0x1000;
			cs_insn *many = NULL;
			bool found = cs_disasm_iter(handle, &cursor, &left, &address, slot);
			size_t count = cs_disasm(handle, raw, sizeof(raw), 0x1000, 1, &many);
			if (cs_support(CS_SUPPORT_X86_REDUCE)) {
				ok &= check(!found && count == 0, "reduced table omits integer compare");
			} else {
				ok &= check(found && count == 1 && left == 0 && address == 0x1000 + sizeof(raw),
					    "integer scan consumes exactly one instruction");
				if (found && count == 1)
					ok &= check(slot->id == forms[i].family[w] &&
						    many[0].id == forms[i].family[w],
						    "integer scan keeps signedness and element width");
			}
			cs_free(many, count);
		}
	}
	cs_free(slot, 1);
	return ok;
}

int main(void)
{
	csh handle = 0;
	bool success = true;

	if (!check(cs_open(CS_ARCH_X86, CS_MODE_64, &handle) == CS_ERR_OK,
		   "open 64-bit mode"))
		return 1;
	success &= test_vpcmp(handle, false);
	success &= test_floating_compare(handle);
	if (!check(cs_option(handle, CS_OPT_DETAIL,
			    CS_OPT_ON | CS_OPT_DETAIL_REAL) == CS_ERR_OK,
		   "enable detail")) {
		cs_close(&handle);
		return 1;
	}
	success &= test_vpcmp(handle, true);
	success &= test_floating_compare(handle);
#ifndef CAPSTONE_X86_ATT_DISABLE
	cs_err err = cs_option(handle, CS_OPT_SYNTAX, CS_OPT_SYNTAX_ATT);
	if (cs_support(CS_SUPPORT_DIET))
		success &= check(err == CS_ERR_DIET, "DIET omits AT&T syntax");
	else {
		success &= check(err == CS_ERR_OK, "select AT&T syntax");
		success &= test_vpcmp(handle, true);
		success &= test_floating_compare(handle);
	}
#endif
	if (cs_option(handle, CS_OPT_DETAIL, CS_OPT_OFF) == CS_ERR_OK)
		success &= test_integer_scan(handle);
	else
		success = false;
	cs_close(&handle);
	return success ? 0 : 1;
}
