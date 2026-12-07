/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#if defined(CAPSTONE_HAS_MIPS) && !defined(CAPSTONE_DIET)
#include "../../AliasPatternLookup.h"
#include "MipsDisassembler.h"

#define CS_ALIAS_FEATURE_TEST(MI, value) Mips_getFeatureBits((MI)->csh->mode, (value))
#include "../../MCInstAliasCondition.h"

#if defined(__ELF__) && defined(__GNUC__)
__attribute__((section(".cs_mips_alias_match_text"), noinline))
#endif
const char *Mips_matchAliasRow(MCInst *MI, const AliasMatchingData *M)
{
#define CS_ALIAS_SELECTED_ROW M->OpToPatterns[0]
#include "../../MCInstAliasMatch.inc"
#undef CS_ALIAS_SELECTED_ROW
}
#endif
