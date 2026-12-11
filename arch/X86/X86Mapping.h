/* Capstone Disassembly Engine */
/* By Nguyen Anh Quynh <aquynh@gmail.com>, 2013-2019 */

#ifndef CS_X86_MAP_H
#define CS_X86_MAP_H

#include "capstone/capstone.h"
#include "../../cs_priv.h"

// map instruction to its characteristics
typedef struct insn_map_x86 {
	unsigned short id;
	unsigned short mapid;
	unsigned char is64bit;
#ifndef CAPSTONE_DIET
	uint16_t regs_use[12]; // list of implicit registers used by this instruction
	uint16_t regs_mod
		[20]; // list of implicit registers modified by this instruction
	unsigned char groups[8]; // list of group this instruction belong to
	bool branch; // branch instruction?
	bool indirect_branch; // indirect branch instruction?
#endif
} insn_map_x86;

extern const insn_map_x86 insns[];

// map sib_base to x86_reg
x86_reg x86_map_sib_base(int r);

// map sib_index to x86_reg
x86_reg x86_map_sib_index(int r);

// map seg_override to x86_reg
x86_reg x86_map_segment(int r);

// return name of register in friendly string
const char *X86_reg_name(csh handle, unsigned int reg);

// given internal insn id, return public instruction info
void X86_get_insn_id(cs_struct *h, cs_insn *insn, unsigned int id);

/* Cached holes are handled without changing the caller's instruction ID. */
static inline bool X86_get_insn_id_no_detail(const cs_struct *h, cs_insn *insn,
					     unsigned int id)
{
	uint16_t mapid;

	if (!h || id > h->x86_insn_lut_max || h->detail_opt || !h->x86_insn_lut)
		return false;

	mapid = (uint16_t)(h->x86_insn_lut[id] >> 16);
	if (mapid != UINT16_MAX)
		insn->id = mapid;
	return true;
}

// return insn name, given insn id
const char *X86_insn_name(csh handle, unsigned int id);

// return group name, given group id
const char *X86_group_name(csh handle, unsigned int id);

#ifdef CAPSTONE_X86_CACHED_EMBEDDED_OPERANDS
/* The per-handle Intel cache marks a pair without encoding either
 * register in the single-register field. */
enum { X86_INTEL_EMBEDDED_PAIR = 0x8000 };
#endif

// return register of given instruction id
// return 0 if not found
// this is to handle instructions embedding accumulate registers into AsmStrs[]
x86_reg X86_insn_reg_intel(unsigned int id, enum cs_ac_type *access);
x86_reg X86_insn_reg_intel_h(cs_struct *h, unsigned int id,
			     enum cs_ac_type *access);
x86_reg X86_insn_reg_att(unsigned int id, enum cs_ac_type *access);
x86_reg X86_insn_reg_att_h(cs_struct *h, unsigned int id,
			   enum cs_ac_type *access);
bool X86_insn_reg_intel2(unsigned int id, x86_reg *reg1,
			 enum cs_ac_type *access1, x86_reg *reg2,
			 enum cs_ac_type *access2);
bool X86_insn_reg_att2(unsigned int id, x86_reg *reg1, enum cs_ac_type *access1,
		       x86_reg *reg2, enum cs_ac_type *access2);

extern const uint64_t arch_masks[9];

// handle LOCK/REP/REPNE prefixes
// return True if we patch mnemonic, like in MULPD case
bool X86_lockrep(MCInst *MI, SStream *O);

// Print and normalize prefixes without a result value.
CAPSTONE_INTERNAL void X86_printPrefixes(MCInst *MI, SStream *O);

// map registers to sizes
extern const uint8_t regsize_map_32[];
extern const uint8_t regsize_map_64[];

void op_addReg(MCInst *MI, int reg);
void op_addImm(MCInst *MI, int v);

void op_addAvxBroadcast(MCInst *MI, x86_avx_bcast v);

void op_addXopCC(MCInst *MI, int v);
void op_addSseCC(MCInst *MI, int v);
void op_addAvxCC(MCInst *MI, int v);

void op_addAvxZeroOpmask(MCInst *MI);

void op_addAvxSae(MCInst *MI);

void op_addAvxRoundingMode(MCInst *MI, int v);

// given internal insn id, return operand access info
const uint8_t *X86_get_op_access(cs_struct *h, unsigned int id,
				 uint64_t *eflags);

void X86_reg_access(const cs_insn *insn, cs_regs regs_read,
		    uint8_t *regs_read_count, cs_regs regs_write,
		    uint8_t *regs_write_count);

// given the instruction id, return the size of its immediate operand (or 0)
uint8_t X86_immediate_size(unsigned int id, uint8_t *enc_size);

unsigned short X86_register_map(unsigned short id);

unsigned int find_insn(unsigned int id);

void X86_build_lookup_tables(cs_struct *h);

void X86_postprinter(csh handle, cs_insn *insn, SStream *mnem, MCInst *mci);

#if defined(CAPSTONE_X86_SHARED_POSTPRINTER) && defined(__ELF__) && defined(__GNUC__)
#define X86_SEPARATE_POSTPRINTER
CAPSTONE_INTERNAL void X86_postprinter_full(csh handle, cs_insn *insn,
					    SStream *mnem, MCInst *mci);
#endif

/* These opcodes can only need the printed broadcast decorator repaired.
 * VEX/EVEX, x87 environment and rotate forms take the full repair path. */
#define X86_ONLY_REPAIRS_BROADCAST(opcode) \
	(((opcode) & 0xe0) != 0xc0 && (opcode) != 0x62)

static inline bool x86_has_feature(cs_mode mode, int flag)
{
	return (mode & flag) == flag;
}

static inline int x86_get_bit_mode(cs_mode mode)
{
	return mode & (CS_MODE_64 | CS_MODE_32 | CS_MODE_16);
}

static inline uint8_t x86_x87_environment_size(cs_mode mode,
					       bool operand_override,
					       bool rex_w, bool registers)
{
	/* REX.W selects the 32-bit image, including when 66 is also present. */
	const bool short_environment =
		((x86_get_bit_mode(mode) == CS_MODE_16) != operand_override) &&
		!(x86_get_bit_mode(mode) == CS_MODE_64 && rex_w);
	return (short_environment ? 14 : 28) + (registers ? 80 : 0);
}

static inline uint64_t x86_get_address_mask(cs_mode mode)
{
	if (x86_has_feature(mode, CS_MODE_16))
		return UINT16_MAX;
	if (x86_has_feature(mode, CS_MODE_32))
		return UINT32_MAX;
	return UINT64_MAX;
}

#endif
