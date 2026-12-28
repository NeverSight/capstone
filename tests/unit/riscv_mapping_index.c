/* SPDX-License-Identifier: BSD-3-Clause */
#include <limits.h>
#include <stdio.h>
#include "../../Mapping.h"
#include "../../utils.h"
#include "../../arch/RISCV/RISCVMapping.h"

#ifndef CAPSTONE_DIET
static bool check_implicit_effects(cs_struct *handle, unsigned id,
				   const insn_map *row)
{
	cs_detail actual;
	memset(&actual, 0xa5, sizeof(actual));
	cs_detail expected;
	memcpy(&expected, &actual, sizeof(expected));
	cs_insn insn = { 0 };
	insn.id = UINT_MAX;
	insn.detail = &actual;
	if (row) {
		memcpy(expected.regs_read, row->regs_use,
		       sizeof(row->regs_use));
		memcpy(expected.regs_write, row->regs_mod,
		       sizeof(row->regs_mod));
		memcpy(expected.groups, row->groups, sizeof(row->groups));
		expected.regs_read_count =
			(uint8_t)count_positive(row->regs_use);
		expected.regs_write_count =
			(uint8_t)count_positive(row->regs_mod);
		expected.groups_count = (uint8_t)count_positive8(row->groups);
		if (row->branch || row->indirect_branch)
			expected.groups[expected.groups_count++] =
				RISCV_GRP_JUMP;
	}
	const bool was_enabled = handle->detail_opt;
	handle->detail_opt = true;
	RISCV_get_insn_id(handle, &insn, id);
	handle->detail_opt = was_enabled;
	return insn.id == (row ? row->mapid : UINT_MAX) &&
	       !memcmp(&actual, &expected, sizeof(actual));
}
#endif

static bool check_id(cs_struct *handle, unsigned id)
{
	const insn_map *expected = lookup_insn_map(handle, id);
#ifndef CAPSTONE_DIET
	if (!check_implicit_effects(handle, id, expected)) {
		fprintf(stderr,
			"RISC-V implicit register or group mismatch for input ID %u\n",
			id);
		return false;
	}
#endif
	cs_insn insn = { 0 };
	insn.id = UINT_MAX;
	RISCV_get_insn_id(handle, &insn, id);
	if (insn.id != (expected ? expected->mapid : UINT_MAX)) {
		fprintf(stderr, "RISC-V mapping mismatch for input ID %u\n",
			id);
		return false;
	}
	return true;
}

#ifndef CAPSTONE_DIET
/* An alias ID must not survive the next ordinary instruction. */
static bool check_alias_reuse(csh handle)
{
	static const uint8_t bytes[] = {
		0x13, 0x00, 0x00, 0x00, /* nop */
		0x33, 0x05, 0xb5, 0x00, /* add a0, a0, a1 */
	};
	for (unsigned pass = 0; pass < 2; ++pass) {
		if (cs_option(handle, CS_OPT_DETAIL,
			      pass ? CS_OPT_ON : CS_OPT_OFF) != CS_ERR_OK)
			return false;
		cs_insn *insn = cs_malloc(handle);
		if (!insn)
			return false;
		const uint8_t *p = bytes;
		size_t n = sizeof(bytes);
		uint64_t pc = 0;
		const bool ok =
			cs_disasm_iter(handle, &p, &n, &pc, insn) &&
			insn->is_alias && insn->alias_id == RISCV_INS_ALIAS_NOP &&
			cs_disasm_iter(handle, &p, &n, &pc, insn) &&
			!insn->is_alias && !insn->alias_id &&
			insn->id == RISCV_INS_ADD &&
			(!pass || (insn->detail &&
				   insn->detail->riscv.op_count == 3));
		cs_free(insn, 1);
		if (!ok)
			return false;
	}
	return cs_option(handle, CS_OPT_DETAIL, CS_OPT_OFF) == CS_ERR_OK;
}

static bool check_alias_names(void)
{
	static const name_map names[] = {
#include "../../arch/RISCV/RISCVGenCSAliasMnemMap.inc"
	};
	cs_struct handle = { 0 };
	cs_insn flat = { 0 };
	MCInst mi = { 0 };
	SStream out = { 0 };
	handle.arch = CS_ARCH_RISCV;
	mi.csh = &handle;
	mi.flat_insn = &flat;
	mi.isAliasInstr = true;
	for (size_t i = 0; i < ARR_SIZE(names); ++i) {
		char *start = out.buffer + 2;
		out.buffer[0] = ' ';
		out.buffer[1] = '\t';
		const size_t len = strlen(names[i].name);
		for (size_t j = 0; j <= len; ++j) {
			for (unsigned c = 0; c <= UCHAR_MAX; ++c) {
				memcpy(start, names[i].name, len + 1);
				start[len + 1] = 0;
				start[j] = (char)c;
				map_set_alias_id(&mi, &out, names, ARR_SIZE(names));
				const uint64_t expected = flat.alias_id;
				RISCV_set_alias_id(&mi, &out);
				if (flat.alias_id != expected)
					return false;
			}
		}
	}
	return true;
}
#endif

int main(void)
{
#ifndef CAPSTONE_DIET
	if (!check_alias_names())
		return 1;
#endif
	for (unsigned i = 0; i < RISCV_insn_count; ++i) {
		if (RISCV_insns[i].id != i) {
			fprintf(stderr,
				"RISC-V mapping is not dense at row %u\n", i);
			return 1;
		}
	}
	const cs_mode modes[] = { CS_MODE_RISCV32, CS_MODE_RISCV64 };
	const unsigned wide_ids[] = { UINT16_MAX + 1U, UINT16_MAX + 2U,
				      UINT16_MAX + RISCV_insn_count, UINT_MAX };
	for (size_t mode = 0; mode < ARR_SIZE(modes); ++mode) {
		csh handle;
		cs_err error = cs_open(CS_ARCH_RISCV, modes[mode], &handle);
		if (error != CS_ERR_OK) {
			fprintf(stderr, "Cannot open RISC-V handle: error %u\n",
				error);
			return 1;
		}
#ifndef CAPSTONE_DIET
		if (!check_alias_reuse(handle)) {
			fprintf(stderr, "RISC-V iterator alias state differs\n");
			cs_close(&handle);
			return 1;
		}
#endif
		for (unsigned id = 0; id <= UINT16_MAX; ++id) {
			if (!check_id((cs_struct *)(uintptr_t)handle, id)) {
				cs_close(&handle);
				return 1;
			}
		}
		for (size_t i = 0; i < ARR_SIZE(wide_ids); ++i) {
			if (!check_id((cs_struct *)(uintptr_t)handle,
				      wide_ids[i])) {
				cs_close(&handle);
				return 1;
			}
		}
		cs_close(&handle);
	}
	return 0;
}
