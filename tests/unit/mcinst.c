// SPDX-License-Identifier: BSD-3-Clause

// Exercise the mixed ARM and AArch64 mapping shortcut in every build.
#define CAPSTONE_SKIP_EMPTY_TIES 1
#define CAPSTONE_AARCH64_INLINE_SLOT 1
#include "../../MCInst.h"
#include "../../MCInstPrinter.h"
#include "../../Mapping.h"
#include "../../cs_priv.h"
#include <limits.h>
#include <stdio.h>
#include <string.h>

static bool check_ties(const MCInst *MI, uint64_t tied, uint64_t tying)
{
	for (unsigned i = 0; i < MAX_MC_OPS; ++i) {
		const bool adjusted = ((tied | tying) >> i) & 1;
		if (mapping_operand_access(MI, i, CS_AC_READ) !=
			    (adjusted ? CS_AC_READ_WRITE : CS_AC_READ) ||
		    mapping_operand_access(MI, i, CS_AC_WRITE) !=
			    (adjusted ? CS_AC_READ_WRITE : CS_AC_WRITE)) {
			fprintf(stderr, "Unexpected access at operand %u\n", i);
			return false;
		}
		if (MCInst_opIsTied(MI, i) != !!(tied & (UINT64_C(1) << i)) ||
		    MCInst_opIsTying(MI, i) != !!(tying & (UINT64_C(1) << i))) {
			fprintf(stderr,
				"Unexpected tie membership at operand %u\n", i);
			return false;
		}
	}
	return true;
}

static bool test_checked_slot(void)
{
	MCInst MI;
	cs_detail detail = { 0 };
	cs_insn insn = { 0 };
	MCInst_Init(&MI, CS_ARCH_AARCH64);
	MI.flat_insn = &insn;
	if (AArch64_get_detail_op(&MI, 0))
		return false;
	insn.detail = &detail;
	detail.aarch64.op_count = 1;
	if (AArch64_get_detail_op(&MI, -2) ||
	    AArch64_get_detail_op(&MI, -1) != detail.aarch64.operands ||
	    AArch64_get_detail_op(&MI, NUM_AARCH64_OPS - 2) !=
		    &detail.aarch64.operands[NUM_AARCH64_OPS - 1] ||
	    AArch64_get_detail_op(&MI, NUM_AARCH64_OPS - 1))
		return false;
	detail.aarch64.op_count = NUM_AARCH64_OPS;
	return AArch64_get_detail_op(&MI, 0) == NULL &&
	       AArch64_get_detail_op(&MI, -1) ==
		       &detail.aarch64.operands[NUM_AARCH64_OPS - 1];
}

static bool test_operand_constraint_bounds(void)
{
	MCInstrDesc desc = { 0 };
	if (MCOperandInfo_getOperandConstraint(&desc, 0, MCOI_TIED_TO) != -1)
		return false;

	const MCOperandInfo op = { .Constraints = CONSTRAINT_MCOI_TIED_TO(15) };
	desc.NumOperands = 1;
	desc.OpInfo = &op;
	return MCOperandInfo_getOperandConstraint(&desc, 0, MCOI_TIED_TO) ==
		       15 &&
	       MCOperandInfo_getOperandConstraint(&desc, 1, MCOI_TIED_TO) == -1;
}

static bool test_tie_membership(void)
{
	MCInst MI;
	cs_detail detail = { 0 };
	cs_insn insn = { 0 };
	struct {
		MCInstrDescRow Insts[1];
		MCOperandInfo OperandInfo[MAX_MC_OPS];
	} descs = { 0 };
	MCOperandInfo *const ops = descs.OperandInfo;
	descs.Insts[0].NumOperands = MAX_MC_OPS;
	insn.detail = &detail;
	MCInst_Init(&MI, CS_ARCH_ARM);
	MI.flat_insn = &insn;
	MCInst_handleWriteback(&MI, descs.Insts, 1);
	if (!check_ties(&MI, 0, 0) || detail.writeback)
		return false;

	ops[MAX_MC_OPS - 1].Constraints = CONSTRAINT_MCOI_TIED_TO(15);
	MCInst_handleWriteback(&MI, descs.Insts, 1);
	if (!check_ties(&MI, UINT64_C(1) << 15,
			UINT64_C(1) << (MAX_MC_OPS - 1)) ||
	    !detail.writeback)
		return false;
	MCInst_clear(&MI);
	if (!check_ties(&MI, UINT64_C(1) << 15,
			UINT64_C(1) << (MAX_MC_OPS - 1)))
		return false;

	MCInst_Init(&MI, CS_ARCH_ARM);
	MI.flat_insn = &insn;
	insn.detail = NULL;
	memset(ops, 0, sizeof(descs.OperandInfo));
	ops[3].Constraints = CONSTRAINT_MCOI_TIED_TO(0);
	ops[5].Constraints = CONSTRAINT_MCOI_TIED_TO(0);
	MCInst_handleWriteback(&MI, descs.Insts, 1);
	if (!check_ties(&MI, 1, (1 << 3) | (1 << 5)))
		return false;

	ops[3].Constraints = CONSTRAINT_MCOI_TIED_TO(1);
	MCInst_handleWriteback(&MI, descs.Insts, 1);
	if (!check_ties(&MI, 3, (1 << 3) | (1 << 5)))
		return false;
	ops[5].Constraints = CONSTRAINT_MCOI_TIED_TO(2);
	MCInst_handleWriteback(&MI, descs.Insts, 1);
	if (!check_ties(&MI, (1 << 1) | (1 << 2), (1 << 3) | (1 << 5)))
		return false;

	// Updating a shorter description preserves previously populated slots.
	descs.Insts[0].NumOperands = 4;
	ops[3].Constraints = CONSTRAINT_MCOI_TIED_TO(3);
	MCInst_handleWriteback(&MI, descs.Insts, 1);
	if (!check_ties(&MI, (1 << 2) | (1 << 3), (1 << 3) | (1 << 5)))
		return false;

	MCInst_Init(&MI, CS_ARCH_ARM);
	return check_ties(&MI, 0, 0);
}

static bool check_alias(cs_struct *handle, const PatternsForOpcode *table,
			unsigned opcode, const int64_t *operand,
			const char *expected)
{
	static const AliasPattern patterns[] = {
		{ 0, 0, 0, 0 },	 { 5, 0, 1, 1 },  { 10, 1, 1, 1 },
		{ 15, 0, 0, 0 }, { 21, 0, 0, 0 }, { 28, 0, 0, 0 },
	};
	static const AliasPatternCond conditions[] = {
		{ AliasPatternCond_K_Imm, 7 },
		{ AliasPatternCond_K_Imm, 9 },
	};
	static const char strings[] = "zero\0imm7\0imm9\0first\0second\0last";
	const AliasMatchingData data = {
		table, patterns, conditions, strings, NULL,
	};
	MCInst MI;
	MCInst_Init(&MI, CS_ARCH_AARCH64);
	MI.csh = handle;
	MCInst_setOpcode(&MI, opcode);
	if (operand)
		MCOperand_CreateImm0(&MI, *operand);
	const char *actual = matchAliasPatterns(&MI, &data);
	if (actual && expected ? strcmp(actual, expected) != 0 :
				 actual != expected) {
		fprintf(stderr, "Unexpected alias for opcode %u\n", opcode);
		return false;
	}
	return true;
}

static bool test_alias_lookup(void)
{
	static const PatternsForOpcode table[] = {
		{ 0, 0, 1 },  { 4, 1, 2 },	    { 19, 3, 1 },
		{ 19, 4, 1 }, { UINT32_MAX, 5, 1 }, { 0, 0, 0 },
	};
	static const PatternsForOpcode other[] = { { 4, 4, 1 }, { 0, 0, 0 } };
	static const PatternsForOpcode empty[] = { { 0, 0, 0 } };
	static const unsigned missing[] = { 1, 3, 5, 18, 20, UINT32_MAX - 1 };
	cs_struct handles[2] = { 0 };
	int64_t seven = 7, eight = 8, nine = 9;

	for (unsigned round = 0; round < 4; ++round) {
		cs_struct *handle = &handles[round % 2];
		if (!check_alias(handle, table, 0, NULL, "zero") ||
		    !check_alias(handle, table, 4, &seven, "imm7") ||
		    !check_alias(handle, table, 4, &nine, "imm9") ||
		    !check_alias(handle, table, 4, &eight, NULL) ||
		    !check_alias(handle, table, 4, NULL, NULL) ||
		    !check_alias(handle, table, 19, NULL, "first") ||
		    !check_alias(handle, table, 19, &seven, NULL) ||
		    !check_alias(handle, table, UINT32_MAX, NULL, "last"))
			return false;
		for (unsigned i = 0; i < sizeof(missing) / sizeof(missing[0]);
		     ++i)
			if (!check_alias(handle, table, missing[i], NULL, NULL))
				return false;
		if (!check_alias(handle, other, 4, NULL, "second") ||
		    !check_alias(handle, empty, 0, NULL, NULL) ||
		    !check_alias(handle, empty, UINT32_MAX, NULL, NULL) ||
		    !check_alias(handle, table, 19, NULL, "first"))
			return false;
	}
	return check_alias(NULL, table, UINT32_MAX, NULL, "last") &&
	       check_alias(NULL, empty, 0, NULL, NULL);
}

/* Partial private initialization must preserve every non-operand default. */
static bool check_init_metadata(void)
{
	for (unsigned arch = 0; arch < CS_ARCH_MAX; ++arch) {
		MCInst full, partial;
		memset(&full, 0x5a, sizeof(full));
		memset(&partial, 0xa5, sizeof(partial));
		MCInst_Init(&full, (cs_arch)arch);
		if (full.Operands[0].Kind != kInvalid ||
		    full.wasm_data.type != WASM_OP_INVALID)
			return false;
		MCInst_InitStorage(&partial, (cs_arch)arch, false);
		const size_t operands_end =
			offsetof(MCInst, Operands) + sizeof(full.Operands);
		if (memcmp(&full, &partial,
			   offsetof(MCInst, Operands) +
				   sizeof(full.Operands[0])) != 0 ||
		    memcmp((char *)&full + operands_end,
			   (char *)&partial + operands_end,
			   sizeof(full) - operands_end) != 0)
			return false;
	}
	return true;
}

/* Every field except the documented x86-unused storage keeps its default.
 * Normalize only that storage so new metadata must still be initialized. */
static bool check_x86_init_metadata(void)
{
	for (unsigned pattern = 0; pattern <= UINT8_MAX; ++pattern) {
		MCInst full, partial;
		MCInst_Init(&full, CS_ARCH_X86);
		memset(&partial, pattern, sizeof(partial));
		MCInst_InitX86(&partial);
		memcpy(&full.Operands[1], &partial.Operands[1],
		       sizeof(full.Operands) - sizeof(full.Operands[0]));
		memcpy(full.tied_op_idx, partial.tied_op_idx,
		       sizeof(full.tied_op_idx));
		memcpy((char *)&full + offsetof(MCInst, evm_data),
		       (char *)&partial + offsetof(MCInst, evm_data),
		       offsetof(MCInst, MRI) - offsetof(MCInst, evm_data));
		memcpy(&full.hppa_ext, &partial.hppa_ext,
		       sizeof(full.hppa_ext));
		if (memcmp(&full, &partial, sizeof(full)) != 0)
			return false;
	}
	return true;
}

/* Check the last valid slot, capacity rejection, and reuse after clearing.
 * Both operand tags matter: different backends inspect different tags. */
static bool check_operands(bool registers_first, bool x86_private)
{
	MCInst inst;
	memset(&inst, 0xa5, sizeof(inst));
	if (x86_private)
		MCInst_InitX86(&inst);
	else
		MCInst_InitStorage(&inst, CS_ARCH_X86, false);
	MCInst_setOpcode(&inst, UINT_MAX);
	MCInst_setOpcodePub(&inst, UINT_MAX - 1);
	for (unsigned i = 0; i < MAX_MC_OPS; ++i) {
		bool reg = (i % 2 == 0) == registers_first;
		if (reg)
			MCOperand_CreateReg0(&inst, UINT_MAX - i);
		else
			MCOperand_CreateImm0(&inst, INT64_MIN + i);
		const MCOperand *op = &inst.Operands[i];
		if (inst.size != i + 1 ||
		    op->Kind != (reg ? kRegister : kImmediate) ||
		    op->MachineOperandType != (reg ? kRegister : kImmediate) ||
		    (reg ? op->RegVal != UINT_MAX - i :
			   op->ImmVal != INT64_MIN + i))
			return false;
	}

#ifndef CAPSTONE_DEBUG
	MCInst full;
	memcpy(&full, &inst, sizeof(full));
	MCOperand_CreateReg0(&inst, 0);
	MCOperand_CreateImm0(&inst, 0);
	if (memcmp(&full, &inst, sizeof(inst)) != 0)
		return false;
#endif

	MCInst_clear(&inst);
	if (inst.size != 0 || MCInst_getOpcode(&inst) != UINT_MAX ||
	    MCInst_getOpcodePub(&inst) != UINT_MAX - 1)
		return false;
	MCOperand_CreateImm0(&inst, INT64_MAX);
	MCOperand_CreateReg0(&inst, UINT_MAX);
	return inst.size == 2 && inst.Operands[0].Kind == kImmediate &&
	       inst.Operands[0].MachineOperandType == kImmediate &&
	       inst.Operands[0].ImmVal == INT64_MAX &&
	       inst.Operands[1].Kind == kRegister &&
	       inst.Operands[1].MachineOperandType == kRegister &&
	       inst.Operands[1].RegVal == UINT_MAX;
}

int main(void)
{
	if (!test_checked_slot()) {
		fprintf(stderr, "Unexpected AArch64 detail slot\n");
		return 1;
	}
	return test_operand_constraint_bounds() && check_init_metadata() &&
			       check_x86_init_metadata() &&
			       test_tie_membership() && test_alias_lookup() &&
			       check_operands(false, false) &&
			       check_operands(true, false) &&
			       check_operands(false, true) &&
			       check_operands(true, true) ?
		       0 :
		       1;
}
