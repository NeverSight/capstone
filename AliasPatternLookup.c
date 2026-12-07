/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#include "AliasPatternLookup.h"

#if !defined(CAPSTONE_DIET) && \
	(defined(CAPSTONE_HAS_AARCH64) || defined(CAPSTONE_HAS_ARM) || \
	 defined(CAPSTONE_HAS_MIPS) || defined(CAPSTONE_HAS_POWERPC) || \
	 defined(CAPSTONE_HAS_RISCV) || defined(CAPSTONE_HAS_SPARC) || \
	 defined(CAPSTONE_HAS_LOONGARCH))
#include "MathExtras.h"
#include "utils.h"

#if defined(__ELF__) && defined(__GNUC__)
#define ALIAS_PATTERN_CODE __attribute__((section(".cs_alias_pattern_lookup")))
#define ALIAS_PATTERN_DATA __attribute__((section(".cs_alias_pattern_rows")))
#else
#define ALIAS_PATTERN_CODE
#define ALIAS_PATTERN_DATA
#endif

#ifdef CAPSTONE_ALIAS_PRESERVE_CODE_EXTENT
/* The compact index shortens this section by 69 bytes in the mixed
 * Clang 18 x86-64 build. Keep the following backend entry addresses. */
__asm__(".pushsection .cs_alias_pattern_lookup,\"ax\",@progbits\n"
    ".subsection 1\n"
    ".fill 69, 1, 0x90\n"
    ".popsection");
#endif

#ifdef CAPSTONE_HAS_RISCV
extern bool RISCV_getFeatureBits(unsigned int mode, unsigned int feature);
#define CS_ALIAS_FEATURE_TEST(MI, value) RISCV_getFeatureBits((MI)->csh->mode, (value))
#include "MCInstAliasCondition.h"

#if defined(__ELF__) && defined(__GNUC__)
__attribute__((section(".cs_riscv_alias_match_text"), noinline))
#endif
static const char *matchRISCVAliasRow(MCInst *MI, const AliasMatchingData *M)
{
#define CS_ALIAS_SELECTED_ROW M->OpToPatterns[0]
#include "MCInstAliasMatch.inc"
#undef CS_ALIAS_SELECTED_ROW
}
#endif

typedef const char *(*AliasRowMatcher)(MCInst *, const AliasMatchingData *);

/* The matcher accepts a suffix of its sorted table and owns all operand,
 * feature and alias-printing decisions. */
static inline const char *matchAliasBlock(MCInst *MI, const AliasMatchingData *data,
					  unsigned offset, const uint32_t *masks,
					  const uint16_t *first_rows, size_t block_count,
					  AliasRowMatcher match)
{
	const unsigned index = offset / 32;
	if (index >= block_count)
		return NULL;
	const uint32_t bit = UINT32_C(1) << (offset % 32);
	const uint32_t mask = masks[index];
	if (!(mask & bit))
		return NULL;
	AliasMatchingData suffix = *data;
	suffix.OpToPatterns += first_rows[index] + CountPopulation_32(mask & (bit - 1));
	return match(MI, &suffix);
}

#ifdef CAPSTONE_HAS_AARCH64
#include "arch/AArch64/AArch64GenAliasPatternRows.inc"
ALIAS_PATTERN_CODE
const char *matchAArch64AliasPatterns(MCInst *MI, const AliasMatchingData *data)
{
	return matchAliasBlock(MI, data, MI->Opcode - AArch64_FIRST_ALIAS_OPCODE,
			       AArch64_alias_masks, AArch64_alias_first_rows,
			       ARR_SIZE(AArch64_alias_masks), matchAliasPatterns);
}
#endif

#ifdef CAPSTONE_HAS_MIPS
#include "arch/Mips/MipsGenAliasPatternRows.inc"
ALIAS_PATTERN_CODE
const char *matchMipsAliasPatterns(MCInst *MI, const AliasMatchingData *data)
{
	return matchAliasBlock(MI, data, MI->Opcode - Mips_FIRST_ALIAS_OPCODE,
			       Mips_alias_masks, Mips_alias_first_rows,
			       ARR_SIZE(Mips_alias_masks), Mips_matchAliasRow);
}
#endif

#ifdef CAPSTONE_HAS_ARM
#include "arch/ARM/ARMGenAliasPatternRows.inc"
ALIAS_PATTERN_CODE
const char *matchARMAliasPatterns(MCInst *MI, const AliasMatchingData *data)
{
	return matchAliasBlock(MI, data, MI->Opcode - ARM_FIRST_ALIAS_OPCODE,
			       ARM_alias_masks, ARM_alias_first_rows,
			       ARR_SIZE(ARM_alias_masks), matchAliasPatterns);
}
#endif

#ifdef CAPSTONE_HAS_POWERPC
#include "arch/PowerPC/PPCGenAliasPatternRows.inc"
ALIAS_PATTERN_CODE
const char *matchPPCAliasPatterns(MCInst *MI, const AliasMatchingData *data)
{
	return matchAliasBlock(MI, data, MI->Opcode - PPC_FIRST_ALIAS_OPCODE,
			       PPC_alias_masks, PPC_alias_first_rows,
			       ARR_SIZE(PPC_alias_masks), matchAliasPatterns);
}
#endif

#ifdef CAPSTONE_HAS_RISCV
#include "arch/RISCV/RISCVGenAliasPatternRows.inc"
ALIAS_PATTERN_CODE
const char *matchRISCVAliasPatterns(MCInst *MI, const AliasMatchingData *data)
{
	return matchAliasBlock(MI, data, MI->Opcode - RISCV_FIRST_ALIAS_OPCODE,
			       RISCV_alias_masks, RISCV_alias_first_rows,
			       ARR_SIZE(RISCV_alias_masks), matchRISCVAliasRow);
}
#endif

#ifdef CAPSTONE_HAS_SPARC
#include "arch/Sparc/SparcGenAliasPatternRows.inc"
ALIAS_PATTERN_CODE
const char *matchSparcAliasPatterns(MCInst *MI, const AliasMatchingData *data)
{
	return matchAliasBlock(MI, data, MI->Opcode - Sparc_FIRST_ALIAS_OPCODE,
			       Sparc_alias_masks, Sparc_alias_first_rows,
			       ARR_SIZE(Sparc_alias_masks), matchAliasPatterns);
}
#endif

#ifdef CAPSTONE_HAS_LOONGARCH
#include "arch/LoongArch/LoongArchGenAliasPatternRows.inc"
ALIAS_PATTERN_CODE
const char *matchLoongArchAliasPatterns(MCInst *MI, const AliasMatchingData *data)
{
	return matchAliasBlock(MI, data, MI->Opcode - LoongArch_FIRST_ALIAS_OPCODE,
			       LoongArch_alias_masks, LoongArch_alias_first_rows,
			       ARR_SIZE(LoongArch_alias_masks), matchAliasPatterns);
}
#endif

#endif
