/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#ifdef CAPSTONE_HAS_X86
#include "X86Mapping.h"

#if defined(X86_SEPARATE_POSTPRINTER) || defined(X86_STATIC_POSTPRINTER)
#include <string.h>

#ifdef X86_STATIC_POSTPRINTER
CAPSTONE_INTERNAL void __real_X86_postprinter(csh handle, cs_insn *insn,
					     SStream *mnem, MCInst *mci);
#define X86_POSTPRINTER_ENTRY __wrap_X86_postprinter
#define X86_POSTPRINTER_FALLBACK __real_X86_postprinter
#define X86_POSTPRINTER_CODE ".cs_x86_operand_access_text"
#else
#define X86_POSTPRINTER_ENTRY X86_postprinter
#define X86_POSTPRINTER_FALLBACK X86_postprinter_full
#define X86_POSTPRINTER_CODE ".cs_x86_postprinter_text"
#endif

#ifdef X86_VEX_PLAIN_DETAIL
#include "../../utils.h"
#include "X86FeatureExtension.h"
#ifdef X86_STATIC_POSTPRINTER
#pragma clang section rodata = ".cs_x86_operand_access_rodata"
#else
#pragma clang section rodata = ".cs_x86_postprinter_data"
#endif
#include "X86GenVexPlainDetail.inc"
#pragma clang section rodata = ""

/* The generated set excludes every ID with a mask or a narrowing form.
 * Source-owned extensions and printer aliases retain the full repair path. */
static inline bool plainVexDetail(const cs_insn *insn, const MCInst *mci)
{
	const unsigned id = insn->id;
	return (insn->detail->x86.opcode[0] & 0xfe) == 0xc4 &&
	       mci->Opcode < X86_FEATURE_OPCODE_BASE && !mci->OpcodePub &&
	       id / 8 < ARR_SIZE(x86PlainVexDetail) &&
	       (x86PlainVexDetail[id / 8] & (1U << (id % 8))) &&
	       cs_vsnprintf == cs_default_vsnprintf && !mci->assembly[0];
}
#endif

/* Preserve custom broadcast spellings, which may appear on a scalar operand. */
#ifdef X86_STATIC_POSTPRINTER
CAPSTONE_INTERNAL
#endif
__attribute__((section(X86_POSTPRINTER_CODE)))
void X86_POSTPRINTER_ENTRY(csh handle, cs_insn *insn, SStream *mnem, MCInst *mci)
{
	if (insn && insn->id != X86_INS_VPCMP) {
		if (!insn->detail)
			return;
		bool broadcast_only =
			X86_ONLY_REPAIRS_BROADCAST(insn->detail->x86.opcode[0]);
#ifdef X86_VEX_PLAIN_DETAIL
		broadcast_only = broadcast_only || plainVexDetail(insn, mci);
#endif
		if (broadcast_only && !strchr(mnem->buffer, '{'))
			return;
	}
	X86_POSTPRINTER_FALLBACK(handle, insn, mnem, mci);
}
#endif
#endif
