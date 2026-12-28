/* Capstone Disassembly Engine */
/* By Nguyen Anh Quynh <aquynh@gmail.com>, 2013-2019 */

#ifndef CS_PRIV_H
#define CS_PRIV_H

/* Shared implementation helpers are not additions to the public ABI. */
#if defined(__GNUC__) && !defined(_WIN32)
#define CAPSTONE_INTERNAL __attribute__((visibility("hidden")))
#else
#define CAPSTONE_INTERNAL
#endif

/* Keep iterator state in registers across private decoder calls. Every
 * declaration and definition uses the same internal calling convention. */
/* Before LLVM 17, x86-64 preserve_most restores RAX over return values.
 * See LLVM D143425. AArch64 does not use the affected return lowering. */
#if defined(__clang__) && \
    (defined(__aarch64__) || (defined(__x86_64__) && __clang_major__ >= 17))
#if __has_attribute(preserve_most)
#define CS_PRESERVE_MOST __attribute__((preserve_most))
#endif
#endif
#ifndef CS_PRESERVE_MOST
#define CS_PRESERVE_MOST
#endif

#include "cs_assert.h"
#include <capstone/capstone.h>

#include "MCInst.h"
#include "SStream.h"

#if defined(CAPSTONE_MIXED_CONSTRUCTED_OPERANDS) && defined(__clang__)
CAPSTONE_INTERNAL void MCInst_InitConstructedOperands(MCInst *inst, cs_arch arch);
#endif
#ifdef CAPSTONE_MIXED_NATIVE_OPERANDS
/* Zero is a miss: ignore the length and use the ordinary decoder. */
CAPSTONE_INTERNAL unsigned ARM_scanID(const cs_struct *handle,
				      const uint8_t *code, size_t size,
				      uint16_t *length);
CAPSTONE_INTERNAL unsigned AArch64_scanID(const uint8_t *code);
CAPSTONE_INTERNAL unsigned PPC_scanID(const uint8_t *code);
CAPSTONE_INTERNAL unsigned RISCV_scanID(const cs_struct *handle,
					const uint8_t *code, size_t size,
					uint16_t *length);
/* A built-in decoder can construct operands on demand, even when
 * it needs the full decoder (ID zero). No callback may be skipped
 * for an unrecognized handle. IDs come from 16-bit mapping rows. */
#define CS_MIXED_FULL_INIT (~0u)
CAPSTONE_INTERNAL unsigned MCInst_MixedScan(const cs_struct *handle,
					    const uint8_t *code, size_t size,
					    uint16_t *length, bool scan);
#endif
#ifdef CAPSTONE_X86_SCAN_ADAPTER
#include "arch/X86/X86ScanAdapter.h"
#endif

typedef void (*Printer_t)(MCInst *MI, SStream *OS, void *info);

// function to be called after Printer_t
// this is the best time to gather insn's characteristics
typedef void (*PostPrinter_t)(csh handle, cs_insn *, SStream *mnem,
			      MCInst *mci);

typedef bool (*Disasm_t)(csh handle, const uint8_t *code, size_t code_len,
			 MCInst *instr, uint16_t *size, uint64_t address,
			 void *info);

typedef const char *(*GetName_t)(csh handle, unsigned int id);

typedef void (*GetID_t)(cs_struct *h, cs_insn *insn, unsigned int id);

// return registers accessed by instruction
typedef void (*GetRegisterAccess_t)(const cs_insn *insn, cs_regs regs_read,
				    uint8_t *regs_read_count,
				    cs_regs regs_write,
				    uint8_t *regs_write_count);

// for ARM only
typedef struct ARM_ITBlock {
	unsigned char ITStates[8];
	unsigned int size;
} ARM_ITBlock;

typedef struct ARM_VPTBlock {
	unsigned char VPTStates[8];
	unsigned int size;
} ARM_VPTBlock;

// Customize mnemonic for instructions with alternative name.
struct customized_mnem {
	// ID of instruction to be customized.
	unsigned int id;
	// Customized instruction mnemonic.
	char mnemonic[CS_MNEMONIC_SIZE];
};

struct insn_mnem {
	struct customized_mnem insn;
	struct insn_mnem *next; // linked list of customized mnemonics
};

// map instruction to its characteristics
typedef struct insn_map {
	unsigned short id; // The LLVM instruction id
	unsigned short mapid; // The Capstone instruction id
#ifndef CAPSTONE_DIET
	uint16_t regs_use[MAX_IMPL_R_REGS]; ///< list of implicit registers used by
	///< this instruction
	uint16_t regs_mod[MAX_IMPL_W_REGS]; ///< list of implicit registers modified
	///< by this instruction
	unsigned char groups
		[MAX_NUM_GROUPS]; ///< list of group this instruction belong to
	bool branch; // branch instruction?
	bool indirect_branch; // indirect branch instruction?
	union {
		ppc_suppl_info ppc;
		loongarch_suppl_info loongarch;
		aarch64_suppl_info aarch64;
		systemz_suppl_info systemz;
		arm_suppl_info arm;
		xtensa_suppl_info xtensa;
		sparc_suppl_info sparc;
	} suppl_info; // Supplementary information for each instruction.
#endif
} insn_map;

#if defined(CAPSTONE_SHARED_X86_READERS) && defined(CAPSTONE_USE_SYS_DYN_MEM) && \
	!defined(CAPSTONE_HAS_OSXKERNEL) && !defined(_KERNEL_MODE) && \
	!defined(_WIN32_WCE)
#define CS_X86_SHARED_ITERATOR
enum { CS_ITER_FULL, CS_ITER_SCAN, CS_ITER_INTEL32, CS_ITER_INTEL64 };
#endif

#if defined(X86_MIXED_PUBLIC_ITER_ROUTE) || defined(CS_X86_WORD_TEMPLATES)
typedef bool (*cs_public_iter_reader)(csh, const uint8_t **, size_t *,
				     uint64_t *, cs_insn *);
#endif
#ifdef X86_MIXED_PUBLIC_ITER_ROUTE
CAPSTONE_INTERNAL void cs_select_public_iter(cs_struct *handle);
#endif

#ifdef CS_X86_WORD_TEMPLATES
typedef cs_public_iter_reader x86_word_iter;
CAPSTONE_INTERNAL x86_word_iter X86_wordIterator(const cs_struct *handle);
CAPSTONE_INTERNAL bool
X86_disasmIterTextOrdinary(csh handle, const uint8_t **code, size_t *size,
			   uint64_t *address, cs_insn *insn);
CAPSTONE_INTERNAL bool X86_disasmIterOrdinary(csh handle, const uint8_t **code,
					      size_t *size, uint64_t *address,
					      cs_insn *insn);
#endif

struct cs_struct {
	cs_arch arch;
	cs_mode mode;
	Printer_t printer; // asm printer
	void *printer_info; // aux info for printer
	Disasm_t disasm; // disassembler
	void *getinsn_info; // auxiliary info for printer
	GetName_t reg_name;
	GetName_t insn_name;
	GetName_t group_name;
	GetID_t insn_id;
	PostPrinter_t post_printer;
	cs_err errnum;
	ARM_ITBlock ITBlock; // for Arm only
	ARM_VPTBlock VPTBlock; // for ARM only
	bool PrintBranchImmAsAddress;
	bool ShowVSRNumsAsVR;
	cs_opt_value detail_opt, imm_unsigned;
	int syntax; // asm syntax for simple printer such as ARM, Mips & PPC
	bool doing_mem; // handling memory operand in InstPrinter code
	bool doing_SME_Index; // handling a SME instruction that has index
	unsigned short *insn_cache; // index caching for mapping.c
	// x86 id -> public id (high 16) and insns[] index
	const uint32_t *x86_insn_lut;
	// x86 packed Intel/ATT implicit register entries
	const uint32_t *x86_insn_reg_lut;
	unsigned int x86_insn_lut_max;
	// A mapping of LLVM instruction IDs to capstone instruction IDs, with
	// some supplementary information, sorted in ascending order by LLVM
	// instruction ID.
	const struct insn_map *insn_map;
	// The number of elements in the array pointed to by .insn_map
	unsigned short insn_map_size;
	bool no_text; // CS_OPT_TEXT is off: instructions are not printed
	bool skipdata; // set this to True if we skip data when disassembling
	uint8_t skipdata_size; // how many bytes to skip
#ifdef CS_X86_SHARED_ITERATOR
	uint8_t iter_record;
#endif
	cs_opt_skipdata skipdata_setup; // user-defined skipdata setup
	const uint8_t *regsize_map; // map to register size (x86-only for now)
	GetRegisterAccess_t reg_access;
	struct insn_mnem
		*mnem_list; // linked list of customized instruction mnemonic
	uint32_t LITBASE; ///< The LITBASE register content. Bit 0 (LSB) indicatess if it is set. Bit[23:8] are the literal base address.
	const void *alias_opcode_table; // immutable alias table
	size_t alias_opcode_count; // cached sorted prefix length
#ifdef X86_MIXED_PUBLIC_ITER_ROUTE
	cs_public_iter_reader public_iter;
#endif
#ifdef CS_X86_WORD_TEMPLATES
	x86_word_iter word_iter;
#endif
#ifdef CAPSTONE_X86_SCAN_ADAPTER
	X86ScanAdapter x86_scan_adapter;
	void *x86_scan_adapter_data;
	cs_mode x86_scan_adapter_mode;
#endif
};

#define MAX_ARCH CS_ARCH_MAX

// Returns a bool (0 or 1) whether big endian is enabled for a mode
#define MODE_IS_BIG_ENDIAN(mode) (((mode) & CS_MODE_BIG_ENDIAN) != 0)

/// Returns true of the 16bit flag is set.
#define IS_16BIT(mode) ((mode & CS_MODE_16) != 0)
/// Returns true of the 32bit flag is set.
#define IS_32BIT(mode) ((mode & CS_MODE_32) != 0)
/// Returns true of the 64bit flag is set.
#define IS_64BIT(mode) ((mode & CS_MODE_64) != 0)

extern cs_malloc_t cs_mem_malloc;
extern cs_calloc_t cs_mem_calloc;
extern cs_realloc_t cs_mem_realloc;
extern cs_free_t cs_mem_free;
extern cs_vsnprintf_t cs_vsnprintf;
#ifdef _MSC_VER
extern cs_vsnprintf_t const cs_default_vsnprintf;
#if defined(_DLL) && defined(CAPSTONE_USE_SYS_DYN_MEM) && \
	!defined(CAPSTONE_HAS_OSXKERNEL) && !defined(_KERNEL_MODE) && \
	!defined(_WIN32_WCE)
extern const volatile cs_opt_mem cs_initial_memory_hooks;
#endif
#else
#define cs_default_vsnprintf vsnprintf
#endif

static inline bool cs_mem_is_setup()
{
	return cs_mem_malloc && cs_mem_calloc && cs_mem_realloc &&
	       cs_mem_free && cs_vsnprintf;
}

#endif
