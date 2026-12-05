//===-- llvm/MC/MCInst.h - MCInst class -------------------------*- C++ -*-===//
//
//                     The LLVM Compiler Infrastructure
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//
//
// This file contains the declaration of the MCInst and MCOperand classes, which
// is the basic representation used to represent low-level machine code
// instructions.
//
//===----------------------------------------------------------------------===//

/* Capstone Disassembly Engine */
/* By Nguyen Anh Quynh <aquynh@gmail.com>, 2013-2019 */

#ifndef CS_MCINST_H
#define CS_MCINST_H

#include <assert.h>
#include <stddef.h>
#include <string.h>
#include "include/capstone/capstone.h"
#include "cs_assert.h"
#include "MCAsmInfo.h"
#include "MCInstrDesc.h"
#include "MCRegisterInfo.h"

typedef struct MCInst MCInst;
typedef struct cs_struct cs_struct;
typedef struct MCOperand MCOperand;
typedef void MCExpr;

/// MCOperand - Instances of this class represent operands of the MCInst class.
/// This is a simple discriminated union.
struct MCOperand {
	enum {
		kInvalid = 0, ///< Uninitialized.
		kRegister, ///< Register operand.
		kImmediate, ///< Immediate operand.
		kFPImmediate, ///< Floating-point immediate operand.
		kDFPImmediate, ///< Double-Floating-point immediate operand.
		kExpr, ///< Relocatable immediate operand.
		kInst ///< Sub-instruction operand.
	} MachineOperandType;
	unsigned char Kind;

	union {
		uint64_t RegVal;
		int64_t ImmVal;
		double FPImmVal;
	};
};

/* MCInst.c emits the external definitions from these same bodies. */
#ifdef CS_MCINST_DEFINE_INLINE
#define CS_MCINST_INLINE
#else
#define CS_MCINST_INLINE static inline
#endif

bool MCOperand_isValid(const MCOperand *op);

CS_MCINST_INLINE bool MCOperand_isReg(const MCOperand *op)
{
#ifdef __cplusplus
	const int tag = MCOperand::kRegister;
#else
	const int tag = kRegister;
#endif
	return op->Kind == tag || op->MachineOperandType == tag;
}

CS_MCINST_INLINE bool MCOperand_isImm(const MCOperand *op)
{
#ifdef __cplusplus
	const int tag = MCOperand::kImmediate;
#else
	const int tag = kImmediate;
#endif
	return op->Kind == tag || op->MachineOperandType == tag;
}

bool MCOperand_isFPImm(const MCOperand *op);

bool MCOperand_isDFPImm(const MCOperand *op);

bool MCOperand_isExpr(const MCOperand *op);

bool MCOperand_isInst(const MCOperand *op);

/// getReg - Returns the register number.
static inline unsigned MCOperand_getReg(const MCOperand *op)
{
	return op->RegVal;
}

/// setReg - Set the register number.
static inline void MCOperand_setReg(MCOperand *op, unsigned Reg)
{
	op->RegVal = Reg;
}

static inline int64_t MCOperand_getImm(const MCOperand *op)
{
	return op->ImmVal;
}

static inline void MCOperand_setImm(MCOperand *op, int64_t Val)
{
	op->ImmVal = Val;
}

static inline int64_t MCOperand_getExpr(const MCOperand *op)
{
	return op->ImmVal;
}

static inline double MCOperand_getFPImm(const MCOperand *op)
{
	return op->FPImmVal;
}

static inline void MCOperand_setFPImm(MCOperand *op, double Val)
{
	op->FPImmVal = Val;
}

const MCInst *MCOperand_getInst(const MCOperand *op);

void MCOperand_setInst(MCOperand *op, const MCInst *Val);

// create Reg operand use the last-unused slot
MCOperand *MCOperand_CreateReg1(MCInst *inst, unsigned Reg);

// create Imm operand in the last-unused slot
MCOperand *MCOperand_CreateImm1(MCInst *inst, int64_t Val);

#define MAX_MC_OPS 48

/// MCInst - Instances of this class represent a single low-level machine
/// instruction.
struct MCInst {
	unsigned OpcodePub; // public opcode (<arch>_INS_yyy in header files <arch>.h)
	uint8_t size; // number of operands
	bool has_imm; // indicate this instruction has an X86_OP_IMM operand - used for ATT syntax
	uint8_t op1_size; // size of 1st operand - for X86 Intel syntax
	uint8_t tied_op_idx_size; // Upper bound of populated tied_op_idx slots
	unsigned Opcode; // private opcode
	MCOperand Operands[MAX_MC_OPS];
	cs_insn *flat_insn; // insn to be exposed to public
	uint64_t address; // address of this insn
	cs_struct *csh; // save the main csh
	uint8_t x86opsize; // opsize for [mem] operand

	// These flags could be used to pass some info from one target subcomponent
	// to another, for example, from disassembler to asm printer. The values of
	// the flags have any sense on target level only (e.g. prefixes on x86).
	unsigned flags;

	// (Optional) instruction prefix, which can be up to 4 bytes.
	// A prefix byte gets value 0 when irrelevant.
	// This is copied from cs_x86 struct
	uint8_t x86_prefix[4];
	uint8_t imm_size; // immediate size for X86_OP_IMM operand
	bool writeback; // writeback for ARM
	int8_t tied_op_idx
		[MAX_MC_OPS]; ///< Tied operand indices. Index = Src op; Value: Dest op
	// operand access index for list of registers sharing the same access right (for ARM)
	uint8_t ac_idx;
	uint8_t popcode_adjust; // Pseudo X86 instruction adjust
	char assembly[8]; // for special instruction, so that we don't need printer
	union {
		unsigned char evm_data[32]; // for EVM PUSH operand
		struct {
			uint8_t reg, zero, side, crosspath, parallel;
			bool valid;
		} tms320c64x_print;
	};
	union {
		cs_wasm_op wasm_data; // for WASM operand
		struct X86ATTAccess *x86_att_access;
	};
	MCRegisterInfo *MRI;
	uint8_t xAcquireRelease; // X86 xacquire/xrelease
	uint8_t x86Lock; // Set when the X86 LOCK prefix is present
	bool isAliasInstr; // Flag if this MCInst is an alias.
	bool fillDetailOps; // If set, detail->operands gets filled.
	struct hppa_ext hppa_ext; ///< for HPPA operand. Contains info about modifiers and their effect on the instruction
	MCAsmInfo MAI; ///< The equivalent to MCAsmInfo in LLVM. It holds flags relevant for the asm style to print.
};

// create Reg operand in the next slot
CS_MCINST_INLINE void MCOperand_CreateReg0(MCInst *mcInst, unsigned Reg)
{
	CS_ASSERT_RET(mcInst->size < MAX_MC_OPS);
	MCOperand *op = &(mcInst->Operands[mcInst->size]);
	mcInst->size++;

#ifdef __cplusplus
	op->MachineOperandType = MCOperand::kRegister;
#else
	op->MachineOperandType = kRegister;
#endif
	op->Kind = op->MachineOperandType;
	op->RegVal = Reg;
}

// create Imm operand in the next slot
CS_MCINST_INLINE void MCOperand_CreateImm0(MCInst *mcInst, int64_t Val)
{
	CS_ASSERT_RET(mcInst->size < MAX_MC_OPS);
	MCOperand *op = &(mcInst->Operands[mcInst->size]);
	mcInst->size++;

#ifdef __cplusplus
	op->MachineOperandType = MCOperand::kImmediate;
#else
	op->MachineOperandType = kImmediate;
#endif
	op->Kind = op->MachineOperandType;
	op->ImmVal = Val;
}

/* Callers that construct every operand before reading it may leave unused
 * slots untouched. MCInst_Init retains complete initialization. */
static inline void MCInst_InitStorage(MCInst *inst, cs_arch arch,
				      bool clear_operands)
{
	if (clear_operands) {
		memset(inst, 0, sizeof(*inst));
	} else {
		const size_t operands_end =
			offsetof(MCInst, Operands) + sizeof(inst->Operands);
		memset(inst, 0,
		       offsetof(MCInst, Operands) + sizeof(inst->Operands[0]));
		memset((char *)inst + operands_end, 0,
		       sizeof(*inst) - operands_end);
	}
	/* All zero-valued defaults are established by the clear above. */
	memset(inst->tied_op_idx, -1, sizeof(inst->tied_op_idx));

	// Set default assembly dialect.
	switch (arch) {
	default:
		break;
	case CS_ARCH_SYSTEMZ:
		inst->MAI.assemblerDialect = SYSTEMZASMDIALECT_AD_HLASM;
		break;
	}
}

/* Private x86 decode state constructs operands before reading them. It does
 * not use tied-operand indices or the EVM, WASM and HPPA payloads. Initialize
 * all common and x86 metadata; MCInst_InitStorage retains every default for
 * other callers. */
static inline void MCInst_InitX86(MCInst *inst)
{
	memset(inst, 0, offsetof(MCInst, Operands) + sizeof(inst->Operands[0]));
	memset((char *)inst + offsetof(MCInst, flat_insn), 0,
	       offsetof(MCInst, tied_op_idx) - offsetof(MCInst, flat_insn));

	memset((char *)inst + offsetof(MCInst, ac_idx), 0,
	       offsetof(MCInst, evm_data) - offsetof(MCInst, ac_idx));
	memset((char *)inst + offsetof(MCInst, MRI), 0,
	       offsetof(MCInst, hppa_ext) - offsetof(MCInst, MRI));
	memset((char *)inst + offsetof(MCInst, MAI), 0,
	       sizeof(*inst) - offsetof(MCInst, MAI));
}

void MCInst_Init(MCInst *inst, cs_arch arch);

CS_MCINST_INLINE void MCInst_clear(MCInst *inst)
{
	inst->size = 0;
}

// do not free operand after inserting
void MCInst_insert0(MCInst *inst, int index, MCOperand *Op);

CS_MCINST_INLINE void MCInst_setOpcode(MCInst *inst, unsigned Op)
{
	inst->Opcode = Op;
}

CS_MCINST_INLINE unsigned MCInst_getOpcode(const MCInst *inst)
{
	return inst->Opcode;
}

CS_MCINST_INLINE void MCInst_setOpcodePub(MCInst *inst, unsigned Op)
{
	inst->OpcodePub = Op;
}

CS_MCINST_INLINE unsigned MCInst_getOpcodePub(const MCInst *inst)
{
	return inst->OpcodePub;
}

#undef CS_MCINST_INLINE

static inline MCOperand *MCInst_getOperand(MCInst *inst, unsigned i)
{
	assert(i < MAX_MC_OPS);
	return &inst->Operands[i];
}

static inline unsigned MCInst_getNumOperands(const MCInst *inst)
{
	return inst->size;
}

static inline void MCInst_appendOperandCopy(MCInst *inst, const MCOperand *op)
{
	CS_ASSERT_RET(inst->size < MAX_MC_OPS);
	inst->Operands[inst->size] = *op;
	inst->size++;
}

// This addOperand2 function doesn't free Op
void MCInst_addOperand2(MCInst *inst, MCOperand *Op);

bool MCInst_isPredicable(const MCInstrDesc *MIDesc);

static inline void MCInst_recordTiedOperand(MCInst *MI, unsigned operand,
					     unsigned target)
{
	assert(operand < MAX_MC_OPS && "Maximum number of MC operands reached.");
	MI->tied_op_idx[operand] = target;
	if (operand >= MI->tied_op_idx_size)
		MI->tied_op_idx_size = operand + 1;
	if (MI->flat_insn->detail)
		MI->flat_insn->detail->writeback = true;
}

void MCInst_handleWriteback(MCInst *MI, const MCInstrDesc *InstDescTable,
			    unsigned tbl_size);

bool MCInst_opIsTied(const MCInst *MI, unsigned OpNum);

bool MCInst_opIsTying(const MCInst *MI, unsigned OpNum);

uint64_t MCInst_getOpVal(MCInst *MI, unsigned OpNum);

void MCInst_setIsAlias(MCInst *MI, bool Flag);

static inline bool MCInst_isAlias(const MCInst *MI)
{
	return MI->isAliasInstr;
}

void MCInst_updateWithTmpMI(MCInst *MI, MCInst *TmpMI);

void MCInst_setSoftFail(MCInst *MI);

#endif
