/* Capstone Disassembly Engine */
/* By Giovanni Dante Grazioli, deroad <wargio@libero.it>, 2024 */

#ifndef CS_MIPS_MAPPING_H
#define CS_MIPS_MAPPING_H

#include "../../include/capstone/capstone.h"
#include "../../utils.h"
#include "../../Mapping.h"

typedef enum {
#include "MipsGenCSOpGroup.inc"
} mips_op_group;

bool Mips_disasmClassicNoText(cs_struct *handle, const uint8_t *code,
			      size_t length, cs_insn *insn);
bool Mips_disasm16NoText(cs_struct *handle, const uint8_t *code, size_t length,
			 cs_insn *insn);

#if defined(CAPSTONE_MIPS_ONLY) && !defined(CAPSTONE_DIET)
#define CAPSTONE_MIPS_SCAN_BY_OPTION
#endif
#if defined(CAPSTONE_MIPS_SCAN_BY_OPTION) || defined(MIPS_MIXED_CLASSIC_SCAN)
void Mips_selectScanDecoder(cs_struct *handle);
#endif

void Mips_init_mri(MCRegisterInfo *MRI);

// return name of register in friendly string
const char *Mips_reg_name(csh handle, unsigned int reg);

void Mips_printer(MCInst *MI, SStream *O, void * /* MCRegisterInfo* */ info);

// given internal insn id, return public instruction ID
void Mips_get_insn_id(cs_struct *h, cs_insn *insn, unsigned int id);

const char *Mips_insn_name(csh handle, unsigned int id);

const char *Mips_group_name(csh handle, unsigned int id);

bool Mips_getInstruction(csh handle, const uint8_t *code, size_t code_len,
			 MCInst *instr, uint16_t *size, uint64_t address,
			 void *info);

void Mips_reg_access(const cs_insn *insn, cs_regs regs_read,
		     uint8_t *regs_read_count, cs_regs regs_write,
		     uint8_t *regs_write_count);

// cs_detail related functions
void Mips_init_cs_detail(MCInst *MI);

void Mips_set_mem_access(MCInst *MI, bool status);

unsigned Mips_getRegisterListCount(const MCInst *MI);

uint64_t Mips_getJumpTarget(const MCInst *MI, uint64_t Target);

uint64_t Mips_getBranchTarget(const MCInst *MI, uint64_t Address,
			      int64_t Displacement);

void Mips_add_cs_detail_0(MCInst *MI, mips_op_group op_group, size_t op_num);

static inline void set_mem_access(MCInst *MI, bool status)
{
	if (!detail_is_set(MI))
		return;
	Mips_set_mem_access(MI, status);
}

#endif // CS_MIPS_MAPPING_H
