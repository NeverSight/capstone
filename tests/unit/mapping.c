// SPDX-License-Identifier: BSD-3-Clause

#include "../../Mapping.h"
#include "../../utils.h"
#ifdef CAPSTONE_HAS_POWERPC
#include "../../arch/PowerPC/PPCMapping.h"
#ifndef CAPSTONE_DIET
#ifndef CS_PPC_MCTARGETDESC_H
#define GET_INSTRINFO_ENUM
#include "../../arch/PowerPC/PPCGenInstrInfo.inc"
#endif
extern const insn_map ppc_insns[];
#endif
#endif
#include <limits.h>
#include <stdio.h>
#include <string.h>

static bool check_lookup(const insn_map *table, unsigned size, unsigned opcode,
			 unsigned expected)
{
	unsigned actual = find_cs_id(opcode, table, size);
	if (actual != expected) {
		fprintf(stderr, "Opcode %u: expected index %u, got %u\n",
			opcode, expected, actual);
		return false;
	}

	// Check the externally visible instruction ID, including the preserved ID
	// on a miss. Different entries deliberately have different mapped IDs.
	cs_insn insn = { 0 };
	MCInst MI = { 0 };
	insn.id = UINT_MAX;
	MI.flat_insn = &insn;
	MCInst_setOpcode(&MI, opcode);
	map_cs_id(&MI, table, size);
	unsigned expected_id = expected == UINT_MAX ? UINT_MAX :
						      table[expected].mapid;
	if (insn.id != expected_id) {
		fprintf(stderr, "Opcode %u: expected ID %u, got %u\n", opcode,
			expected_id, insn.id);
		return false;
	}
	return true;
}

static bool test_dense_and_sparse(void)
{
	insn_map dense[6] = { 0 };
	insn_map sparse[4] = { 0 };
	static const unsigned short sparse_ids[] = { 1, 3, 9, USHRT_MAX };
	static const unsigned missing[] = { 0, 2, 4, 8, 10, UINT_MAX };
	for (unsigned i = 0; i < 6; ++i) {
		dense[i].id = i;
		dense[i].mapid = 100 + i;
	}
	for (unsigned i = 0; i < 4; ++i) {
		sparse[i].id = sparse_ids[i];
		sparse[i].mapid = 200 + i;
	}
	for (unsigned i = 0; i < 6; ++i)
		if (!check_lookup(dense, 6, i, i))
			return false;
	for (unsigned i = 0; i < 4; ++i)
		if (!check_lookup(sparse, 4, sparse_ids[i], i))
			return false;
	for (unsigned i = 0; i < sizeof(missing) / sizeof(missing[0]); ++i)
		if (!check_lookup(sparse, 4, missing[i], UINT_MAX))
			return false;
	return check_lookup(dense, 6, 6, UINT_MAX) &&
	       check_lookup(dense, 6, UINT_MAX, UINT_MAX) &&
	       check_lookup(dense, 1, 0, 0) &&
	       check_lookup(dense, 1, 1, UINT_MAX) &&
	       check_lookup(sparse, 1, 1, 0) &&
	       check_lookup(sparse, 1, 0, UINT_MAX);
}

static bool test_duplicate_selection(void)
{
	insn_map zeroes[4] = { 0 };
	insn_map duplicates[7] = { 0 };
	static const unsigned short ids[] = { 0, 1, 1, 1, 4, 5, 5 };
	for (unsigned i = 0; i < 4; ++i)
		zeroes[i].mapid = 100 + i;
	for (unsigned i = 0; i < 7; ++i) {
		duplicates[i].id = ids[i];
		duplicates[i].mapid = 200 + i;
	}
	return check_lookup(zeroes, 4, 0, 1) &&
	       check_lookup(duplicates, 7, 0, 0) &&
	       check_lookup(duplicates, 7, 1, 3) &&
	       check_lookup(duplicates, 7, 4, 4) &&
	       check_lookup(duplicates, 7, 5, 5) &&
	       check_lookup(duplicates, 7, 2, UINT_MAX) &&
	       check_lookup(duplicates, 7, 6, UINT_MAX);
}

static bool test_name_lookup(void)
{
	static const name_map names[] = {
		{ 17, "duplicate" },	{ 0, "" },
		{ 89, "different" },	{ 99, "duplicate" },
		{ INT_MAX, "\x80" },	{ 101, NULL },
		{ 202, "unreachable" },
	};
	static const struct {
		int count;
		const char *name;
		int expected;
	} cases[] = {
		{ -1, "duplicate", -1 },
		{ 0, "duplicate", -1 },
		{ 1, "duplicate", 17 },
		{ 1, "", -1 },
		{ 2, "", 0 },
		{ 2, "different", -1 },
		{ 3, "different", 89 },
		{ 7, "duplicate", 17 },
		{ 7, "\x80", INT_MAX },
		{ 7, "\xff", -1 },
		{ 7, "diff", -1 },
		{ 7, "different_suffix", -1 },
		{ 7, "unreachable", -1 },
		{ 7, "absent", -1 },
	};
	for (unsigned i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
		int actual = name2id(names, cases[i].count, cases[i].name);
		if (actual != cases[i].expected) {
			fprintf(stderr, "Name lookup %u: expected %d, got %d\n",
				i, cases[i].expected, actual);
			return false;
		}
	}
	return true;
}

static bool test_alias_lookup(void)
{
	static const name_map names[] = {
		{ 17, "move" },		  { 23, "move.w" },
		{ 29, "move,pt" },	  { 31, "123456789abcdef" },
		{ 37, "\200" },		  { 0, "zero" },
		{ UINT_MAX, "negative" }, { 41, "" },
		{ 43, "move" },		  { 47, NULL },
		{ 53, "unreachable" },
	};
	static const struct {
		cs_arch arch;
		const char *text;
		int count;
		unsigned expected;
	} cases[] = {
		{ CS_ARCH_ARM, " \tmove.w r0", 11, 17 },
		{ CS_ARCH_AARCH64, "move.w", 11, 17 },
		{ CS_ARCH_MIPS, "move\tr0", 11, 17 },
		{ CS_ARCH_PPC, "move.w r0", 11, 23 },
		{ CS_ARCH_RISCV, "move.w\tr0", 11, 23 },
		{ CS_ARCH_SPARC, "move,pt r0", 11, 17 },
		{ CS_ARCH_SPARC, "move.w r0", 11, 23 },
		{ CS_ARCH_ARM, "move,pt r0", 11, 29 },
		{ CS_ARCH_ARM, "123456789abcdef_suffix", 11, 31 },
		{ CS_ARCH_ARM, "123456789abcde", 11, 0 },
		{ CS_ARCH_ARM, "\200 r0", 11, 37 },
		{ CS_ARCH_ARM, "zero", 11, 0 },
		{ CS_ARCH_ARM, "negative", 11, 0 },
		{ CS_ARCH_ARM, " \t", 11, 41 },
		{ CS_ARCH_ARM, "unreachable", 11, 0 },
		{ CS_ARCH_ARM, "missing", 11, 0 },
		{ CS_ARCH_ARM, "move", INT_MIN, 0 },
		{ CS_ARCH_ARM, "move", 0, 0 },
		{ CS_ARCH_ARM, "move.w", 1, 17 },
		{ CS_ARCH_PPC, "move.w", 1, 0 },
	};
	for (unsigned i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
		cs_struct handle = { 0 };
		cs_insn insn = { 0 };
		MCInst MI = { 0 };
		SStream stream = { 0 };
		handle.arch = cases[i].arch;
		MI.csh = &handle;
		MI.flat_insn = &insn;
		MI.isAliasInstr = true;
		strcpy(stream.buffer, cases[i].text);
		map_set_alias_id(&MI, &stream, names, cases[i].count);
		if (insn.alias_id != cases[i].expected) {
			fprintf(stderr,
				"Alias lookup %u: expected %u, got %llu\n", i,
				cases[i].expected,
				(unsigned long long)insn.alias_id);
			return false;
		}
		// Non-aliases must not inspect a stream, map or architecture.
		MI.isAliasInstr = false;
		MI.csh = NULL;
		insn.alias_id = 99;
		map_set_alias_id(&MI, NULL, NULL, INT_MAX);
		if (insn.alias_id != 0)
			return false;
	}
	return true;
}

#ifdef CAPSTONE_USE_ALIAS_TRIE
static bool test_generated_alias_lookup(void)
{
	static const alias_trie_node trie[] = {
#include "../../arch/AArch64/AArch64GenAliasTrie.inc"
	};
	static const struct {
		const char *text;
		unsigned int expected;
	} cases[] = {
		{ " \tmov.16b v1, v2", AARCH64_INS_ALIAS_MOV },
		{ "bfxil\tx0, x1", AARCH64_INS_ALIAS_BFXIL },
		{ "cmp", AARCH64_INS_ALIAS_CMP },
		{ "cm", 0 }, { "mov_suffix", 0 }, { "\200", 0 }, { "", 0 },
	};
	cs_struct handle = { 0 };
	cs_insn insn = { 0 };
	MCInst mi = { 0 };
	SStream stream = { 0 };
	handle.arch = CS_ARCH_AARCH64;
	mi.csh = &handle;
	mi.flat_insn = &insn;
	mi.isAliasInstr = true;
	for (size_t i = 0; i < ARR_SIZE(cases); ++i) {
		strcpy(stream.buffer, cases[i].text);
		map_set_alias_id_trie(&mi, &stream, trie, ARR_SIZE(trie));
		if (insn.alias_id != cases[i].expected)
			return false;
	}
	mi.isAliasInstr = false;
	insn.alias_id = 99;
	map_set_alias_id_trie(&mi, NULL, NULL, 0);
	return insn.alias_id == 0;
}
#endif

#ifdef PPC_INDEXED_ALIAS_NAMES
static bool test_powerpc_alias_names(void)
{
	static const name_map original[] = {
#include "../../arch/PowerPC/PPCGenCSAliasMnemMap.inc"
		{ PPC_INS_ALIAS_SLWI, "slwi" },
		{ PPC_INS_ALIAS_SRWI, "srwi" },
		{ PPC_INS_ALIAS_SLDI, "sldi" },
		{ PPC_INS_ALIAS_END, NULL },
	};
	static const ppc_alias_name indexed[] = {
#include "../../arch/PowerPC/PPCGenAliasNameIndex.inc"
	};
	cs_struct handle = { 0 };
	cs_insn insn = { 0 };
	MCInst mi = { 0 };
	SStream stream = { 0 };
	handle.arch = CS_ARCH_PPC;
	mi.csh = &handle;
	mi.flat_insn = &insn;
	mi.isAliasInstr = true;
	if (ARR_SIZE(original) != ARR_SIZE(indexed))
		return false;
	for (size_t i = 0; original[i].name; ++i) {
		if (indexed[i].id != original[i].id ||
		    strcmp(indexed[i].name, original[i].name) != 0)
			return false;
		snprintf(stream.buffer, sizeof(stream.buffer), "\t%s r3", original[i].name);
		map_set_alias_id(&mi, &stream, original, ARR_SIZE(original));
		uint64_t expected = insn.alias_id;
		insn.alias_id = UINT64_MAX;
		PPC_setAliasId(&mi, &stream, indexed, PPC_ALIAS_BUCKET_MASK);
		if (insn.alias_id != expected)
			return false;
	}
	return true;
}
#endif

static bool test_full_group_map(void)
{
#ifndef CAPSTONE_DIET
	insn_map row = { 0 };
	cs_detail detail = { 0 };
	cs_insn insn = { 0 };
	MCInst mi = { 0 };
	mi.flat_insn = &insn;
	insn.detail = &detail;
	row.branch = true;
	for (unsigned i = 0; i < MAX_NUM_GROUPS; ++i)
		row.groups[i] = i + 1;

	map_groups(&mi, &row);
	if (detail.groups_count != MAX_NUM_GROUPS ||
	    memcmp(detail.groups, row.groups, sizeof(row.groups)))
		return false;

	/* Preserve the existing group and append as many entries as fit. */
	detail.groups_count = 1;
	detail.groups[0] = 99;
	map_groups(&mi, &row);
	if (detail.groups_count != MAX_NUM_GROUPS || detail.groups[0] != 99 ||
	    memcmp(detail.groups + 1, row.groups, MAX_NUM_GROUPS - 1))
		return false;
#endif
	return true;
}

#if defined(CAPSTONE_HAS_POWERPC) && !defined(CAPSTONE_DIET)
static bool test_powerpc_metadata(void)
{
	cs_struct handle = { 0 };
	handle.arch = CS_ARCH_PPC;
	handle.detail_opt = CS_OPT_ON;
	MCInst mi = { 0 };
	cs_insn insn = { 0 };
	mi.csh = &handle;
	mi.flat_insn = &insn;
	/* A short input isolates the map from byte-derived branch hints. */
	const uint8_t bytes[] = { 0 };
	for (unsigned opcode = 0; opcode < INSTRUCTION_LIST_END; ++opcode) {
		MCInst_setOpcode(&mi, opcode);
		const insn_map *row = &ppc_insns[opcode];
		for (unsigned seeded = 0; seeded < 3; ++seeded) {
			cs_detail actual, expected;
			memset(&actual, 0, sizeof(actual));
			if (seeded == 2) {
				memset(actual.regs_read, 0xa5,
				       sizeof(actual.regs_read));
				memset(actual.regs_write, 0xa5,
				       sizeof(actual.regs_write));
				memset(actual.groups, 0xa5,
				       sizeof(actual.groups));
			} else if (seeded) {
				actual.regs_read[0] = PPC_REG_R3;
				actual.regs_write[0] = PPC_REG_CR0;
				actual.groups[0] = PPC_GRP_JUMP;
				actual.regs_read_count = 1;
				actual.regs_write_count = 1;
				actual.groups_count = 1;
			}
			memcpy(&expected, &actual, sizeof(actual));
			insn.detail = &expected;
			map_implicit_reads(&mi, ppc_insns);
			map_implicit_writes(&mi, ppc_insns);
			map_groups(&mi, ppc_insns);
			PPC_check_updates_cr0(&mi);
			expected.ppc.format = row->suppl_info.ppc.form;
			insn.id = UINT_MAX;
			insn.detail = &actual;
			PPC_set_instr_map_data(&mi, bytes, sizeof(bytes));
			if (row->id != opcode || insn.id != row->mapid ||
			    memcmp(&actual, &expected, sizeof(actual))) {
				fprintf(stderr,
					"PPC metadata mismatch at %u, seeded=%u\n",
					opcode, seeded);
				return false;
			}
		}
	}
	return true;
}
#endif

int main(void)
{
#if defined(CAPSTONE_HAS_POWERPC) && !defined(CAPSTONE_DIET)
	if (!test_powerpc_metadata())
		return 1;
#endif
#ifdef PPC_INDEXED_ALIAS_NAMES
	if (!test_powerpc_alias_names())
		return 1;
#endif
#ifdef CAPSTONE_USE_ALIAS_TRIE
	if (!test_generated_alias_lookup())
		return 1;
#endif
	bool found = true;
	if (enum_map_bin_search(NULL, 0, "missing", &found) != UINT64_MAX ||
	    found)
		return 1;
	return test_full_group_map() && test_name_lookup() && test_alias_lookup() &&
			       test_dense_and_sparse() &&
			       test_duplicate_selection() &&
			       find_cs_id(0, NULL, 0) == UINT_MAX &&
			       find_cs_id(UINT_MAX, NULL, 0) == UINT_MAX ?
		       0 :
		       1;
}
