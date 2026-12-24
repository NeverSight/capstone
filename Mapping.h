/* Capstone Disassembly Engine */
/* By Nguyen Anh Quynh <aquynh@gmail.com>, 2013-2019 */
/*    Rot127 <unisono@quyllur.org>, 2022-2023 */

#ifndef CS_MAPPING_H
#define CS_MAPPING_H

#if defined(CAPSTONE_HAS_OSXKERNEL)
#include <libkern/libkern.h>
#else
#include "include/capstone/capstone.h"
#include <stddef.h>
#endif
#include "MCInst.h"
#include "cs_priv.h"
#include <assert.h>
#include <string.h>

// Create a cache to map LLVM instruction IDs to capstone instruction IDs, if
// the architecture needs this.
cs_err populate_insn_map_cache(cs_struct *handle);

// Lookup the insn_map instance for an LLVM instruction ID. This method assumes
// that this architecture uses the instruction mapping functionality available
// from populate_insn_map_cache().
// Returns NULL in case id is larger than the maximum mapped LLVM instruction
// ID.
const insn_map *lookup_insn_map(cs_struct *handle, unsigned short id);

// Search IDs sorted in nondecreasing order. Returns an index or (unsigned)-1
// when absent, including an empty map. Duplicate IDs use binary-search order.
unsigned int find_cs_id(unsigned MC_Opcode, const insn_map *imap,
			unsigned imap_size);

#define MAX_NO_DATA_TYPES 32

///< A LLVM<->CS Mapping entry of an MCOperand.
typedef struct {
	uint8_t /* cs_op_type */ type; ///< Operand type (e.g.: reg, imm, mem)
	uint8_t /* cs_ac_type */ access; ///< The access type (read, write)
	/// List of op types. Terminated by CS_DATA_TYPE_LAST
	uint8_t /* cs_data_type */ dtypes[MAX_NO_DATA_TYPES];
} mapping_op;

#define MAX_NO_INSN_MAP_OPS 16

///< MCOperands of an instruction.
typedef struct {
	mapping_op
		ops[MAX_NO_INSN_MAP_OPS]; ///< NULL terminated array of insn_op.
} map_insn_ops;

/// Only usable by `auto-sync` archs!
const cs_op_type mapping_get_op_type(MCInst *MI, unsigned OpNum,
				     const map_insn_ops *insn_ops_map,
				     size_t map_size);

/// Only usable by `auto-sync` archs!
const cs_ac_type mapping_get_op_access(MCInst *MI, unsigned OpNum,
				       const map_insn_ops *insn_ops_map,
				       size_t map_size);

/// Macro for easier access of operand types from the map.
/// Assumes the istruction operands map is called "insn_operands"
/// Only usable by `auto-sync` archs!
#if defined(CAPSTONE_INDEXED_OPERANDS) && !defined(CAPSTONE_DIET)
static inline const mapping_op *
mapping_indexed_operand(const MCInst *MI, unsigned OpNum,
			const map_insn_ops *rows, const uint16_t *indices,
			size_t opcode_count)
{
	assert(MI && MI->Opcode < opcode_count);
	assert(OpNum < MAX_NO_INSN_MAP_OPS);
	return &rows[indices[MI->Opcode]].ops[OpNum];
}

#define map_indexed_operand(MI, OpNum) \
	mapping_indexed_operand(MI, OpNum, insn_operands, insn_operand_rows, \
				ARR_SIZE(insn_operand_rows))
#define map_get_op_type(MI, OpNum) \
	((cs_op_type)map_indexed_operand(MI, OpNum)->type)
#elif !defined(CAPSTONE_DIET)
#define map_get_op_type(MI, OpNum) \
	mapping_get_op_type(MI, OpNum, (const map_insn_ops *)insn_operands, \
			    sizeof(insn_operands) / sizeof(insn_operands[0]))
#else
static inline cs_op_type
mapping_get_op_type_diet(MCInst *MI, unsigned OpNum,
			 const uint8_t types[][MAX_NO_INSN_MAP_OPS],
			 const uint16_t *indices, size_t map_size)
{
	assert(MI);
	assert(MI->Opcode < map_size);
	assert(OpNum < MAX_NO_INSN_MAP_OPS);
	return (cs_op_type)types[indices[MI->Opcode]][OpNum];
}

#define map_get_op_type(MI, OpNum) \
	mapping_get_op_type_diet(MI, OpNum, insn_operand_types, \
				 insn_operand_type_index, \
				 sizeof(insn_operand_type_index) / \
					 sizeof(insn_operand_type_index[0]))
#endif

/// Macro for easier access of operand access flags from the map.
/// Assumes the istruction operands map is called "insn_operands"
/// Only usable by `auto-sync` archs!
static inline cs_ac_type
mapping_operand_access(const MCInst *MI, unsigned OpNum, cs_ac_type access)
{
#ifdef CAPSTONE_SKIP_EMPTY_TIES
	/* Both ends of a tie are recorded through MCInst_recordTiedOperand.
	 * The upper bound is zero only when no source slot is populated. */
	if (!MI->tied_op_idx_size)
		return access;
#endif
	if (MCInst_opIsTied(MI, OpNum) || MCInst_opIsTying(MI, OpNum)) {
		const cs_ac_type other = access == CS_AC_READ ? CS_AC_WRITE :
								CS_AC_READ;
		return (cs_ac_type)(access | other);
	}
	return access;
}

#if defined(CAPSTONE_INDEXED_OPERANDS) && !defined(CAPSTONE_DIET)
static inline cs_ac_type mapping_indexed_access(const MCInst *MI,
						unsigned OpNum,
						const map_insn_ops *rows,
						const uint16_t *indices,
						size_t opcode_count)
{
	const mapping_op *operand =
		mapping_indexed_operand(MI, OpNum, rows, indices, opcode_count);
	return mapping_operand_access(MI, OpNum, (cs_ac_type)operand->access);
}

#define map_get_op_access(MI, OpNum) \
	mapping_indexed_access(MI, OpNum, insn_operands, insn_operand_rows, \
			       ARR_SIZE(insn_operand_rows))
#elif !defined(CAPSTONE_DIET)
#define map_get_op_access(MI, OpNum) \
	mapping_get_op_access(MI, OpNum, (const map_insn_ops *)insn_operands, \
			      sizeof(insn_operands) / \
				      sizeof(insn_operands[0]))
#else
#define map_get_op_access(MI, OpNum) CS_AC_INVALID
#endif

///< Map for ids to their string
typedef struct name_map {
	unsigned int id;
	const char *name;
} name_map;

// map a name to its ID
// return 0 if not found
int name2id(const name_map *map, int max, const char *name);

// map ID to a name
// return NULL if not found
const char *id2name(const name_map *map, int max, const unsigned int id);

void map_add_implicit_write(MCInst *MI, uint32_t Reg);
void map_add_implicit_read(MCInst *MI, uint32_t Reg);
void map_remove_implicit_write(MCInst *MI, uint32_t Reg);

void map_implicit_reads(MCInst *MI, const insn_map *imap);

void map_implicit_writes(MCInst *MI, const insn_map *imap);

void add_group(MCInst *MI, unsigned /* arch_group */ group);

void map_groups(MCInst *MI, const insn_map *imap);

void map_cs_id(MCInst *MI, const insn_map *imap, unsigned int imap_size);

const void *map_get_suppl_info(MCInst *MI, const insn_map *imap);

/// Returns the operand at detail->arch.operands[op_count + offset]
/// Or NULL if detail is not set or the offset would be out of bounds.
#define DEFINE_get_detail_op(arch, ARCH, ARCH_UPPER) \
	cs_##arch##_op *ARCH##_get_detail_op(MCInst *MI, int offset) \
	{ \
		if (!MI->flat_insn->detail) \
			return NULL; \
		int OpIdx = MI->flat_insn->detail->arch.op_count + offset; \
		if (OpIdx < 0 || OpIdx >= NUM_##ARCH_UPPER##_OPS) { \
			return NULL; \
		} \
		return &MI->flat_insn->detail->arch.operands[OpIdx]; \
	}

#define DECL_get_detail_op(arch, ARCH) \
	cs_##arch##_op *ARCH##_get_detail_op(MCInst *MI, int offset);

#ifdef CAPSTONE_ARM_INLINE_SLOT
static inline DEFINE_get_detail_op(arm, ARM, ARM);
#else
DECL_get_detail_op(arm, ARM);
#endif
#ifdef CAPSTONE_PPC_INLINE_SLOT
static inline DEFINE_get_detail_op(ppc, PPC, PPC);
#else
DECL_get_detail_op(ppc, PPC);
#endif
DECL_get_detail_op(tricore, TriCore);
#ifdef CAPSTONE_AARCH64_INLINE_SLOT
static inline DEFINE_get_detail_op(aarch64, AArch64, AARCH64);
#else
DECL_get_detail_op(aarch64, AArch64);
#endif
DECL_get_detail_op(alpha, Alpha);
DECL_get_detail_op(hppa, HPPA);
DECL_get_detail_op(loongarch, LoongArch);
DECL_get_detail_op(mips, Mips);
DECL_get_detail_op(riscv, RISCV);
DECL_get_detail_op(systemz, SystemZ);
DECL_get_detail_op(xtensa, Xtensa);
DECL_get_detail_op(bpf, BPF);
DECL_get_detail_op(arc, ARC);
DECL_get_detail_op(sparc, Sparc);

/// Returns the operand at detail->arch.operands[index]
/// Or NULL if detail is not set or the index would be out of bounds.
#define DEFINE_get_detail_op_at(arch, ARCH, ARCH_UPPER) \
	cs_##arch##_op *ARCH##_get_detail_op_at(MCInst *MI, int index) \
	{ \
		if (!MI->flat_insn->detail) \
			return NULL; \
		if (index < 0 || index >= NUM_##ARCH_UPPER##_OPS) { \
			return NULL; \
		} \
		return &MI->flat_insn->detail->arch.operands[index]; \
	}

#define DECL_get_detail_op_at(arch, ARCH) \
	cs_##arch##_op *ARCH##_get_detail_op_at(MCInst *MI, int offset);

DECL_get_detail_op_at(arm, ARM);
DECL_get_detail_op_at(ppc, PPC);
DECL_get_detail_op_at(tricore, TriCore);
DECL_get_detail_op_at(aarch64, AArch64);
DECL_get_detail_op_at(alpha, Alpha);
DECL_get_detail_op_at(hppa, HPPA);
DECL_get_detail_op_at(loongarch, LoongArch);
DECL_get_detail_op_at(mips, Mips);
#ifdef CAPSTONE_RISCV_INLINE_SLOT
static inline DEFINE_get_detail_op_at(riscv, RISCV, RISCV);
#else
DECL_get_detail_op_at(riscv, RISCV);
#endif
DECL_get_detail_op_at(systemz, SystemZ);
DECL_get_detail_op_at(xtensa, Xtensa);
DECL_get_detail_op_at(bpf, BPF);
DECL_get_detail_op_at(arc, ARC);
DECL_get_detail_op_at(sparc, Sparc);

/// Increments the detail->arch.op_count by one.
#define DEFINE_inc_detail_op_count(arch, ARCH) \
	static inline void ARCH##_inc_op_count(MCInst *MI) \
	{ \
		MI->flat_insn->detail->arch.op_count++; \
	}

/// Decrements the detail->arch.op_count by one.
#define DEFINE_dec_detail_op_count(arch, ARCH) \
	static inline void ARCH##_dec_op_count(MCInst *MI) \
	{ \
		MI->flat_insn->detail->arch.op_count--; \
	}

DEFINE_inc_detail_op_count(arm, ARM);
DEFINE_dec_detail_op_count(arm, ARM);
DEFINE_inc_detail_op_count(ppc, PPC);
DEFINE_dec_detail_op_count(ppc, PPC);
DEFINE_inc_detail_op_count(tricore, TriCore);
DEFINE_dec_detail_op_count(tricore, TriCore);
DEFINE_inc_detail_op_count(aarch64, AArch64);
DEFINE_dec_detail_op_count(aarch64, AArch64);
DEFINE_inc_detail_op_count(alpha, Alpha);
DEFINE_dec_detail_op_count(alpha, Alpha);
DEFINE_inc_detail_op_count(hppa, HPPA);
DEFINE_dec_detail_op_count(hppa, HPPA);
DEFINE_inc_detail_op_count(loongarch, LoongArch);
DEFINE_dec_detail_op_count(loongarch, LoongArch);
DEFINE_inc_detail_op_count(mips, Mips);
DEFINE_dec_detail_op_count(mips, Mips);
DEFINE_inc_detail_op_count(riscv, RISCV);
DEFINE_dec_detail_op_count(riscv, RISCV);
DEFINE_inc_detail_op_count(systemz, SystemZ);
DEFINE_dec_detail_op_count(systemz, SystemZ);
DEFINE_inc_detail_op_count(xtensa, Xtensa);
DEFINE_dec_detail_op_count(xtensa, Xtensa);
DEFINE_inc_detail_op_count(bpf, BPF);
DEFINE_dec_detail_op_count(bpf, BPF);
DEFINE_inc_detail_op_count(arc, ARC);
DEFINE_dec_detail_op_count(arc, ARC);
DEFINE_inc_detail_op_count(sparc, Sparc);
DEFINE_dec_detail_op_count(sparc, Sparc);

/// Returns true if a memory operand is currently edited.
static inline bool doing_mem(const MCInst *MI)
{
	return MI->csh->doing_mem;
}

/// Sets the doing_mem flag to @status.
static inline void set_doing_mem(const MCInst *MI, bool status)
{
	MI->csh->doing_mem = status;
}

/// Returns detail->arch
#define DEFINE_get_arch_detail(arch, ARCH) \
	static inline cs_##arch *ARCH##_get_detail(const MCInst *MI) \
	{ \
		assert(MI && MI->flat_insn && MI->flat_insn->detail); \
		return &MI->flat_insn->detail->arch; \
	}

DEFINE_get_arch_detail(arm, ARM);
DEFINE_get_arch_detail(ppc, PPC);
DEFINE_get_arch_detail(tricore, TriCore);
DEFINE_get_arch_detail(aarch64, AArch64);
DEFINE_get_arch_detail(alpha, Alpha);
DEFINE_get_arch_detail(hppa, HPPA);
DEFINE_get_arch_detail(loongarch, LoongArch);
DEFINE_get_arch_detail(mips, Mips);
DEFINE_get_arch_detail(riscv, RISCV);
DEFINE_get_arch_detail(arc, ARC);
DEFINE_get_arch_detail(systemz, SystemZ);
DEFINE_get_arch_detail(xtensa, Xtensa);
DEFINE_get_arch_detail(bpf, BPF);
DEFINE_get_arch_detail(sparc, Sparc);

#define DEFINE_check_safe_inc(Arch, ARCH) \
	static inline void Arch##_check_safe_inc(const MCInst *MI) \
	{ \
		assert(Arch##_get_detail(MI)->op_count + 1 < \
		       NUM_##ARCH##_OPS); \
	}

DEFINE_check_safe_inc(ARM, ARM);
DEFINE_check_safe_inc(PPC, PPC);
DEFINE_check_safe_inc(TriCore, TRICORE);
DEFINE_check_safe_inc(AArch64, AARCH64);
DEFINE_check_safe_inc(Alpha, ALPHA);
DEFINE_check_safe_inc(HPPA, HPPA);
DEFINE_check_safe_inc(LoongArch, LOONGARCH);
DEFINE_check_safe_inc(RISCV, RISCV);
DEFINE_check_safe_inc(SystemZ, SYSTEMZ);
DEFINE_check_safe_inc(Mips, MIPS);
DEFINE_check_safe_inc(BPF, BPF);
DEFINE_check_safe_inc(ARC, ARC);
DEFINE_check_safe_inc(Sparc, SPARC);

/* A cache can outlive the option setting that allocated it. The option
 * remains live even while a formatter callback is running. */
#define RECORD_HAS_DETAIL(handle, insn) \
	((insn)->detail != NULL && ((handle)->detail_opt & CS_OPT_ON))

static inline bool detail_is_set(const MCInst *MI)
{
	assert(MI && MI->flat_insn);
	return RECORD_HAS_DETAIL(MI->csh, MI->flat_insn);
}

static inline cs_detail *get_detail(const MCInst *MI)
{
	assert(MI && MI->flat_insn);
	return MI->flat_insn->detail;
}

/// Returns if the given instruction is an alias instruction.
#define RETURN_IF_INSN_IS_ALIAS(MI) \
	do { \
		if (MI->isAliasInstr) \
			return; \
	} while (0)

#if defined(CAPSTONE_ARM_INLINE_ALIAS_DETAILS) || \
	defined(CAPSTONE_PPC_INLINE_ALIAS_DETAILS)
/* Use the same decisions in both printers and operand mappers. */
#define CS_ALIAS_DETAIL_LINKAGE static inline
#include "MappingAliasDetails.inc"
#undef CS_ALIAS_DETAIL_LINKAGE
#else
bool map_use_alias_details(const MCInst *MI);
void map_set_fill_detail_ops(MCInst *MI, bool Val);
#endif

static inline bool map_fill_detail_ops(MCInst *MI)
{
	assert(MI);
	return MI->fillDetailOps;
}

#ifndef CAPSTONE_DIET
/* Copy only the active prefix, in pairs and at most one leading element. */
static inline void copyImplicitRegisters(uint16_t *dst, const uint16_t *src,
					 uint8_t count)
{
	while (count) {
		if (count == 1) {
			dst[0] = src[0];
			return;
		}
		count -= 2;
		memcpy(dst + count, src + count, 2 * sizeof(*src));
	}
}
#endif

void map_set_is_alias_insn(MCInst *MI, bool Val, uint64_t Alias);

void map_set_alias_id(MCInst *MI, const SStream *O,
		      const name_map *alias_mnem_id_map, int map_size);

typedef struct {
	uint16_t offset;
	uint16_t parent;
	unsigned int id;
} alias_trie_node;

#if defined(__clang__)
#define CAPSTONE_ISOLATED_ALIAS_LOOKUP
#endif

#ifdef CAPSTONE_HAS_AARCH64
CAPSTONE_INTERNAL void map_set_aarch64_alias_id(MCInst *MI, const SStream *O,
						const name_map *map,
						int map_size);
#endif
#if defined(CAPSTONE_HAS_MIPS) && !defined(CAPSTONE_DIET)
CAPSTONE_INTERNAL void map_set_mips_alias_id(MCInst *MI, const SStream *O,
					     const name_map *map, int map_size);
#endif

/* The mixed Linux AArch64 build already has a shared alias trie walker. */
#if defined(__linux__) && defined(__aarch64__) && \
	defined(CAPSTONE_ISOLATED_ALIAS_LOOKUP) && defined(CAPSTONE_HAS_POWERPC) && \
	!defined(CAPSTONE_USE_ALIAS_TRIE) && !defined(CAPSTONE_DIET) && \
	(defined(CAPSTONE_HAS_AARCH64) || defined(CAPSTONE_HAS_MIPS))
#define CAPSTONE_PPC_SHARED_ALIAS_TRIE
#endif

#if defined(CAPSTONE_USE_ALIAS_TRIE) || defined(CAPSTONE_PPC_SHARED_ALIAS_TRIE)
CAPSTONE_INTERNAL void map_set_alias_id_trie(MCInst *MI, const SStream *O,
					    const alias_trie_node *trie,
					    size_t trie_size);
#endif

#ifdef CAPSTONE_USE_ALIAS_TRIE
#define MAP_SET_ALIAS_ID(mi, stream, map, count, trie) \
	map_set_alias_id_trie((mi), (stream), (trie), ARR_SIZE(trie))
#else
#define MAP_SET_ALIAS_ID(mi, stream, map, count, trie) \
	map_set_alias_id((mi), (stream), (map), (count))
#endif

/// Mapping from Capstone enumeration identifiers and their values.
///
/// This map MUST BE sorted to allow binary searches.
/// Please always ensure the map is sorted after you added a value.
///
/// You can sort the map with Python.
/// Copy the map into a file and run:
///
/// ```python
/// with open("/tmp/file_with_map_entries") as f:
///     text = f.readlines()
///
/// text.sort()
/// print(''.join(text))
/// ```
typedef struct {
	const char *str; ///< The name of the enumeration identifier
	uint64_t val; ///< The value of the identifier
} cs_enum_id_map;

uint64_t enum_map_bin_search(const cs_enum_id_map *map, size_t map_len,
			     const char *id, bool *found);

#endif // CS_MAPPING_H
