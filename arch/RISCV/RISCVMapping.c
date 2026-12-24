#define CAPSTONE_INDEXED_OPERANDS
#include "capstone/cs_operand.h"
#include "capstone/riscv.h"
#include <stdint.h>
#include <float.h>
#include <math.h>
#ifdef CAPSTONE_HAS_RISCV

#include <string.h>

#include "../../Mapping.h"
#ifndef CAPSTONE_DIET
#include "../../MappingAlias.h"
#endif
#include "../../cs_simple_types.h"
#include "../../utils.h"

#include "RISCVBaseInfo.h"
#include "RISCVMapping.h"

#ifdef CAPSTONE_DIET
#include "RISCVGenCSMappingInsnOpDiet.inc"
#endif

#define GET_INSTRINFO_ENUM
#include "RISCVGenInstrInfo.inc"

#define GET_REGINFO_ENUM
#define GET_REGINFO_MC_DESC
#include "RISCVGenRegisterInfo.inc"

#include "RISCVInstPrinter.h"

const char *RISCV_reg_name(csh handle, unsigned int reg)
{
	int syntax_opt = ((cs_struct *)(uintptr_t)handle)->syntax;

	if (syntax_opt & CS_OPT_SYNTAX_NOREGNAME) {
		return RISCV_LLVM_getRegisterName(reg, RISCV_NoRegAltName);
	}
	return RISCV_LLVM_getRegisterName(reg, RISCV_ABIRegAltName);
}

static const insn_map insns[] = {
#include "RISCVGenCSMappingInsn.inc"
};

const insn_map *RISCV_insns = insns;
const unsigned int RISCV_insn_count = ARR_SIZE(insns);

#ifndef CAPSTONE_DIET
#include "RISCVGenCSMappingInsnOpRows.inc"

static const name_map insn_alias_mnem_map[] = {
#include "RISCVGenCSAliasMnemMap.inc"
};

static const alias_trie_node riscv_alias_trie[] = {
#include "RISCVGenAliasTrie.inc"
};
#endif

#ifdef CAPSTONE_RISCV_INLINE_OPERAND_DETAILS
void RISCV_record_operand_detail(MCInst *MI, riscv_op_group opgroup, unsigned OpNum)
{
#else
void RISCV_add_cs_detail_0(MCInst *MI, riscv_op_group opgroup, unsigned OpNum)
{
	if (!detail_is_set(MI))
		return;
#endif
	// Rounding mode: store in detail, not as a regular operand.
	if (opgroup == RISCV_OP_GROUP_FRMArg ||
	    opgroup == RISCV_OP_GROUP_FRMArgLegacy) {
		unsigned frm = (unsigned)MCInst_getOperand(MI, OpNum)->ImmVal;
		riscv_rounding_mode rm;
		switch (frm) {
		case RISCVFPRndMode_RNE:
			rm = RISCV_RM_RNE;
			break;
		case RISCVFPRndMode_RTZ:
			rm = RISCV_RM_RTZ;
			break;
		case RISCVFPRndMode_RDN:
			rm = RISCV_RM_RDN;
			break;
		case RISCVFPRndMode_RUP:
			rm = RISCV_RM_RUP;
			break;
		case RISCVFPRndMode_RMM:
			rm = RISCV_RM_RMM;
			break;
		case RISCVFPRndMode_DYN:
			rm = RISCV_RM_DYN;
			break;
		default:
			rm = RISCV_RM_INVALID;
			break;
		}
		RISCV_get_detail(MI)->rounding_mode = rm;
		return;
	}

	// unmasked instructions, the mask register is not real
	if (opgroup == RISCV_OP_GROUP_VMaskReg) {
		MCOperand *mask = MCInst_getOperand(MI, OpNum);
		if (MCOperand_isReg(mask) &&
		    MCOperand_getReg(mask) == RISCV_NoRegister)
			return;
	}

	if (opgroup == RISCV_OP_GROUP_FPImmOperand) {
		unsigned Imm = (unsigned)MCInst_getOperand(MI, OpNum)->ImmVal;
		cs_riscv_op *op = RISCV_get_detail_op_at(MI, OpNum);
		op->type = RISCV_OP_FP;
		op->access = (cs_ac_type)map_get_op_access(MI, OpNum);
		switch (Imm) {
		case 1: // min
			switch (MI->Opcode) {
			case RISCV_FLI_S:
				op->dimm = (double)FLT_MIN;
				break;
			case RISCV_FLI_D:
				op->dimm = (double)DBL_MIN;
				break;
			case RISCV_FLI_H:
				op->dimm = 6.103515625e-05;
				break;
			default:
				op->dimm = 0.0;
				break;
			}
			break;
		case 30: // inf
			op->dimm = INFINITY;
			break;
		case 31: // nan
			op->dimm = NAN;
			break;
		default:
			op->dimm = (double)getFPImm(Imm);
			break;
		}
		RISCV_inc_op_count(MI);
		return;
	}
	cs_riscv_op *op = RISCV_get_detail_op_at(MI, OpNum);
#if (defined(CAPSTONE_RISCV_ONLY) || defined(CAPSTONE_RISCV_REUSE_OPERAND_ROW)) && \
	!defined(CAPSTONE_DIET)
	/* Type and access come from one generated operand. Only a tied
	 * operand can change the access recorded in that entry. */
	const mapping_op *mapped = map_indexed_operand(MI, OpNum);
	const cs_op_type type = (cs_op_type)mapped->type;
	op->type = (riscv_op_type)type;
	op->access = MI->tied_op_idx_size ? map_get_op_access(MI, OpNum) :
					    (cs_ac_type)mapped->access;
#else
	const cs_op_type type = map_get_op_type(MI, OpNum);
	op->type = (riscv_op_type)type;
	op->access = (cs_ac_type)map_get_op_access(MI, OpNum);
#endif
	switch (type) {
	case CS_OP_REG:
		op->reg = MCInst_getOperand(MI, OpNum)->RegVal;
		break;
	case CS_OP_MEM:
		op->mem.base = 0;
		op->mem.disp = MCInst_getOperand(MI, OpNum)->ImmVal;
		break;
	case CS_OP_IMM: {
		uint64_t val = MCInst_getOperand(MI, OpNum)->ImmVal;
		if (opgroup != RISCV_OP_GROUP_CSRSystemRegister) {
			op->imm = val;
			if (opgroup == RISCV_OP_GROUP_BranchOperand) {
				op->imm += MI->address;
			}
		} else /* system register read-write */ {
			op->type = RISCV_OP_CSR;
			op->csr = val;
			// CSR instruction always read-writes the system operand
			op->access = CS_AC_READ_WRITE;
		}
		break;
	}
	case CS_OP_MEM_REG:
		op->type = (riscv_op_type)CS_OP_MEM;
		op->mem.base = MCInst_getOperand(MI, OpNum)->RegVal;
		break;
	case CS_OP_MEM_IMM:
		// fill in the disp in the last operand
		op = RISCV_get_detail_op_at(MI, OpNum - 1);
		op->type = (riscv_op_type)CS_OP_MEM;
		op->mem.disp = MCInst_getOperand(MI, OpNum)->ImmVal;
		RISCV_dec_op_count(
			MI); // don't increase the count, cancel the coming increment
		break;
	case CS_OP_INVALID:
		break;
	default: {
		CS_ASSERT(0 && "unhandled operand type");
	}
	}
	RISCV_inc_op_count(MI);
}

static inline void RISCV_add_adhoc_groups(MCInst *MI);

#if (defined(RISCV_MIXED_GROUP_PREFIX) || defined(CAPSTONE_RISCV_GROUP_PREFIX)) && \
	!defined(CAPSTONE_DIET)
/* Keep the rare third or later group off the common writer. */
#ifdef RISCV_MIXED_GROUP_PREFIX
__attribute__((noinline, nouwtable))
#endif
static void appendRemainingGroups(MCInst *MI, const uint8_t *groups)
{
	const uint8_t *end = memchr(groups, 0, MAX_NUM_GROUPS - 2);
	if (!end)
		end = groups + (MAX_NUM_GROUPS - 2);
	for (; groups != end; ++groups)
		add_group(MI, *groups);
}
#endif

void RISCV_add_groups(MCInst *MI)
{
	if (!detail_is_set(MI))
		return;

#if (defined(RISCV_MIXED_GROUP_PREFIX) || defined(CAPSTONE_RISCV_GROUP_PREFIX)) && \
	!defined(CAPSTONE_DIET)
	cs_detail *detail = get_detail(MI);
	const uint8_t *groups = insns[MI->Opcode].groups;
	detail->groups_count = 0;
	if (groups[0]) {
		detail->groups[0] = groups[0];
		detail->groups_count = 1;
		const uint8_t second = groups[1];
		if (second && second != groups[0]) {
			detail->groups[1] = second;
			detail->groups_count = 2;
		}
		if (second && __builtin_expect(groups[2] != 0, 0))
			appendRemainingGroups(MI, groups + 2);
	}
#else
	get_detail(MI)->groups_count = 0;

#ifndef CAPSTONE_DIET
	int i = 0;
	while (insns[MI->Opcode].groups[i] != 0) {
		add_group(MI, insns[MI->Opcode].groups[i]);
		i++;
	}
#endif
#endif

	RISCV_add_adhoc_groups(MI);
}

/* Classify decoded instructions here: the public byte array is populated
 * after the printer has already requested groups. SYSTEM also contains
 * unprivileged instructions, including ECALL, EBREAK, WRS and MOP. */
#ifdef RISCV_MIXED_GROUP_PREFIX
static __attribute__((noinline, nouwtable, section(".cs_riscv_group_tail_text"))) void RISCV_add_privileged_group(MCInst *MI)
{
#else
static inline void RISCV_add_privileged_group(MCInst *MI)
{
#endif
	switch (MI->Opcode) {
	case RISCV_DRET:
	case RISCV_MRET:
	case RISCV_SRET:
	case RISCV_WFI:
	case RISCV_SFENCE_VMA:
	case RISCV_SFENCE_W_INVAL:
	case RISCV_SFENCE_INVAL_IR:
	case RISCV_SINVAL_VMA:
	case RISCV_HFENCE_GVMA:
	case RISCV_HFENCE_VVMA:
	case RISCV_HINVAL_GVMA:
	case RISCV_HINVAL_VVMA:
	case RISCV_HLV_B:
	case RISCV_HLV_BU:
	case RISCV_HLV_H:
	case RISCV_HLV_HU:
	case RISCV_HLV_W:
	case RISCV_HLV_WU:
	case RISCV_HLV_D:
	case RISCV_HLVX_HU:
	case RISCV_HLVX_WU:
	case RISCV_HSV_B:
	case RISCV_HSV_H:
	case RISCV_HSV_W:
	case RISCV_HSV_D:
		break;
	case RISCV_CSRRW:
	case RISCV_CSRRS:
	case RISCV_CSRRC:
	case RISCV_CSRRWI:
	case RISCV_CSRRSI:
	case RISCV_CSRRCI:
		/* The validated CSR operand is at index 1. CSR address bits
		 * 9:8 encode its minimum privilege; user CSRs remain unprivileged.
		 * Runtime trap controls do not change this static classification. */
		if ((MCOperand_getImm(MCInst_getOperand(MI, 1)) & 0x300) == 0)
			return;
		break;
	default:
		return;
	}
	add_group(MI, RISCV_GRP_PRIVILEGE);
}

static inline void RISCV_add_interrupt_group(MCInst *MI)
{
	if (MI->Opcode == RISCV_ECALL || MI->Opcode == RISCV_EBREAK) {
		add_group(MI, RISCV_GRP_INT);
	}
}

static inline void RISCV_add_interrupt_ret_group(MCInst *MI)
{
	if (MI->Opcode == RISCV_MRET || MI->Opcode == RISCV_SRET) {
		add_group(MI, RISCV_GRP_IRET);
	}
}

// calls are implemented in RISCV as plain jumps that happen to set a link register containing the return address
// but this link register could be given as the null register x0, discarding the return address and making them jumps
static inline void RISCV_add_call_group(MCInst *MI)
{
	if (MI->Opcode == RISCV_JAL || MI->Opcode == RISCV_JALR) {
		cs_riscv_op *op = RISCV_get_detail_op_at(MI, 0);
		if ((op->type == (riscv_op_type)CS_OP_REG) &&
		    op->reg != RISCV_REG_X0 && (op->access & CS_AC_WRITE)) {
			add_group(MI, RISCV_GRP_CALL);
		}
		if (MI->Opcode == RISCV_JAL) {
			add_group(MI, RISCV_GRP_BRANCH_RELATIVE);
		}
	}
}

// returns are implemented in RISCV as a plain indirect jump that happen to reference the return address register ra == x1
static inline void RISCV_add_ret_group(MCInst *MI)
{
	if (MI->Opcode == RISCV_C_JR) {
		// indirect jumps whose source is ra
		cs_riscv_op *op = RISCV_get_detail_op_at(MI, 0);
		if ((op->type == (riscv_op_type)CS_OP_REG) &&
		    op->reg == RISCV_REG_X1) {
			add_group(MI, RISCV_GRP_RET);
		} else {
			add_group(MI, RISCV_GRP_JUMP);
		}
	}
	if (MI->Opcode == RISCV_JALR) {
		// indirect jumps whose source is ra
		cs_riscv_op *dstreg = RISCV_get_detail_op_at(MI, 0);
		cs_riscv_op *op = RISCV_get_detail_op_at(MI, 1);
		cs_riscv_op *op2 = RISCV_get_detail_op_at(MI, 2);
		if ((op->type == (riscv_op_type)CS_OP_REG) &&
		    op->reg == RISCV_REG_X1 &&
		    op2->type == (riscv_op_type)CS_OP_IMM && op2->imm == 0 &&
		    dstreg->type == (riscv_op_type)CS_OP_REG &&
		    dstreg->reg == RISCV_REG_X0) {
			add_group(MI, RISCV_GRP_RET);
		} else {
			if (!((dstreg->type == (riscv_op_type)CS_OP_REG) &&
			      dstreg->reg != RISCV_REG_X0 &&
			      (dstreg->access & CS_AC_WRITE))) {
				add_group(MI, RISCV_GRP_JUMP);
			}
		}
	}
}

static inline void RISCV_add_adhoc_groups(MCInst *MI)
{
	RISCV_add_privileged_group(MI);
	RISCV_add_interrupt_group(MI);
	RISCV_add_interrupt_ret_group(MI);
	RISCV_add_call_group(MI);
	RISCV_add_ret_group(MI);
}

// memset all stalled values in the detail struct to 0 before disassembling any next instruction
void RISCV_init_cs_detail(MCInst *MI)
{
	if (detail_is_set(MI))
		memset(get_detail(MI), 0,
		       offsetof(cs_detail, riscv) + sizeof(cs_riscv));
}

/* Keep the order of valid operands and zero every vacated record. */
void RISCV_compact_operands(MCInst *MI)
{
	if (!detail_is_set(MI))
		return;
	cs_riscv_op *ops = RISCV_get_detail(MI)->operands;
	unsigned int write_pos = 0;

#if defined(CAPSTONE_RISCV_ONLY) && !defined(CAPSTONE_DIET) && \
	defined(__linux__) && defined(__x86_64__) && \
	defined(__GNUC__) && !defined(__clang__) && \
	(__GNUC__ == 13 || __GNUC__ == 14)
	/* On these GCC builds the first-gap loop speeds up RV64GC detail
	 * across compressed and real-operand output modes. */
	while (write_pos < NUM_RISCV_OPS &&
	       ops[write_pos].type != RISCV_OP_INVALID)
		++write_pos;
	if (write_pos == NUM_RISCV_OPS)
		return;
	for (unsigned int read_pos = write_pos + 1; read_pos < NUM_RISCV_OPS;
	     ++read_pos) {
		if (ops[read_pos].type != RISCV_OP_INVALID)
			ops[write_pos++] = ops[read_pos];
	}
#else
	// Move valid elements to front
	for (unsigned int read_pos = 0; read_pos < NUM_RISCV_OPS; read_pos++) {
		if (ops[read_pos].type != (riscv_op_type)CS_OP_INVALID) {
			if (write_pos != read_pos) {
				ops[write_pos] = ops[read_pos];
			}
			write_pos++;
		}
	}
#endif
	// fill the rest, if any, with invalid
	memset((void *)(&ops[write_pos]), CS_OP_INVALID,
	       (NUM_RISCV_OPS - write_pos) * sizeof(cs_riscv_op));
}

#if defined(CAPSTONE_RISCV_SHORT_IMPLICIT_LISTS) && !defined(CAPSTONE_DIET)
/* Generated lists are contiguous and zero-padded. Current RISC-V rows
 * have up to two implicit reads/writes and four groups. Longer lists
 * retain the ordinary count. */
static uint8_t implicit_reg_count(const uint16_t *regs)
{
	if (regs[2])
		return (uint8_t)count_positive(regs);
	return (uint8_t)((regs[0] != 0) + (regs[1] != 0));
}

static uint8_t implicit_group_count(const uint8_t *groups)
{
	if (groups[4])
		return (uint8_t)count_positive8(groups);
	return (uint8_t)((groups[0] != 0) + (groups[1] != 0) +
			 (groups[2] != 0) + (groups[3] != 0));
}
#else
#define implicit_reg_count count_positive
#define implicit_group_count count_positive8
#endif

// given internal insn id, return public instruction info
void RISCV_get_insn_id(cs_struct *h, cs_insn *insn, unsigned int id)
{
	// Generated mappings contain every opcode, including pseudo instructions.
	// Retain the generic lookup's conversion to a 16-bit instruction ID.
	id = (uint16_t)id;
	if (id < ARR_SIZE(insns)) {
		const insn_map *insn_map = &insns[id];
		insn->id = insn_map->mapid;

		if (RECORD_HAS_DETAIL(h, insn)) {
#ifndef CAPSTONE_DIET
			memcpy(insn->detail->regs_read, insn_map->regs_use,
			       sizeof(insn_map->regs_use));
			insn->detail->regs_read_count =
				(uint8_t)implicit_reg_count(insn_map->regs_use);

			memcpy(insn->detail->regs_write, insn_map->regs_mod,
			       sizeof(insn_map->regs_mod));
			insn->detail->regs_write_count =
				(uint8_t)implicit_reg_count(insn_map->regs_mod);

			memcpy(insn->detail->groups, insn_map->groups,
			       sizeof(insn_map->groups));
			insn->detail->groups_count =
				(uint8_t)implicit_group_count(insn_map->groups);

			if (insn_map->branch || insn_map->indirect_branch) {
				// this insn also belongs to JUMP group. add JUMP group
				insn->detail
					->groups[insn->detail->groups_count] =
					RISCV_GRP_JUMP;
				insn->detail->groups_count++;
			}
#endif
		}
	}
}

static const char *const insn_name_maps[] = {
#include "RISCVGenCSMappingInsnName.inc"
};

// called from RISCV_LLVM_printInstruction() to avoid exporting
// insn_alias_mnem_map and its size via extern declarations
void RISCV_set_alias_id(MCInst *MI, SStream *O)
{
#ifndef CAPSTONE_DIET
	map_set_alias_id_trie_impl(MI, O, riscv_alias_trie,
				   ARR_SIZE(riscv_alias_trie));
#endif
}

const char *RISCV_insn_name(csh handle, unsigned int id)
{
#ifndef CAPSTONE_DIET
	if (id < RISCV_INS_ENDING)
		return insn_name_maps[id];

	if (id > RISCV_INS_ALIAS_BEGIN && id < RISCV_INS_ALIAS_END)
		return insn_alias_mnem_map[id - RISCV_INS_ALIAS_BEGIN - 1].name;
#endif
	return NULL;
}

#ifndef CAPSTONE_DIET
static const name_map group_name_maps[] = {
	// generic groups
	{ RISCV_GRP_INVALID, NULL },
	{ RISCV_GRP_JUMP, "jump" },
	{ RISCV_GRP_CALL, "call" },
	{ RISCV_GRP_RET, "ret" },
	{ RISCV_GRP_INT, "int" },
	{ RISCV_GRP_IRET, "iret" },
	{ RISCV_GRP_PRIVILEGE, "privileged" },
	{ RISCV_GRP_BRANCH_RELATIVE, "branch_relative" },

// architecture specific
#include "RISCVGenCSFeatureName.inc"

	{ RISCV_GRP_ENDING, NULL }
};
#endif

const char *RISCV_group_name(csh handle, unsigned int id)
{
#ifndef CAPSTONE_DIET
	// verify group id
	// if past the end
	if (id >= RISCV_GRP_ENDING ||
	    // or in the encoding gap between generic groups and arch-specific groups
	    (id > RISCV_GRP_BRANCH_RELATIVE && id < RISCV_FEATURE_HASSTDEXTI))
		return NULL;
	return id2name(group_name_maps, ARR_SIZE(group_name_maps), id);
#else
	return NULL;
#endif
}

// map instruction name to public instruction ID
riscv_insn RISCV_map_insn(const char *name)
{
	unsigned int i;
	for (i = 1; i < ARR_SIZE(insn_name_maps); i++) {
		if (!strcmp(name, insn_name_maps[i]))
			return i;
	}
#ifndef CAPSTONE_DIET
	for (i = 0; i < ARR_SIZE(insn_alias_mnem_map); i++) {
		if (!strcmp(name, insn_alias_mnem_map[i].name))
			return insn_alias_mnem_map[i].id;
	}
#endif
	return RISCV_INS_INVALID;
}

void RISCV_reg_access(const cs_insn *insn, cs_regs regs_read,
		      uint8_t *regs_read_count, cs_regs regs_write,
		      uint8_t *regs_write_count)
{
	const cs_riscv *riscv = &(insn->detail->riscv);
	uint8_t read_count = 0;
	uint8_t write_count = 0;

	for (int j = 0; j < riscv->op_count; j++) {
		const cs_riscv_op *op = &riscv->operands[j];

		if (op->type == RISCV_OP_REG) {
			if ((op->access & CS_AC_WRITE) &&
			    !arr_exist_inline(regs_write, write_count,
					      op->reg)) {
				regs_write[write_count++] = (uint16_t)op->reg;
			}
			if ((op->access & CS_AC_READ) &&
			    !arr_exist_inline(regs_read, read_count, op->reg)) {
				regs_read[read_count++] = (uint16_t)op->reg;
			}
		} else if (op->type == RISCV_OP_MEM) {
			if (op->mem.base != RISCV_REG_INVALID &&
			    !arr_exist_inline(regs_read, read_count,
					      op->mem.base)) {
				regs_read[read_count++] =
					(uint16_t)op->mem.base;
			}
		}
	}

	*regs_read_count = read_count;
	*regs_write_count = write_count;
}

void RISCV_init(MCRegisterInfo *MRI)
{
	MCRegisterInfo_InitMCRegisterInfo(MRI, RISCVRegDesc, RISCV_REG_ENDING,
					  0, 0, RISCVMCRegisterClasses,
					  ARR_SIZE(RISCVMCRegisterClasses), 0,
					  0, RISCVRegDiffLists, 0,
					  RISCVSubRegIdxLists,
					  ARR_SIZE(RISCVSubRegIdxLists), 0);
}

#endif
