/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#ifdef CAPSTONE_HAS_X86
#include "X86Mapping.h"

#ifdef X86_SEPARATE_POSTPRINTER
#include <string.h>

#ifdef X86_VEX_PLAIN_DETAIL
#include "../../utils.h"
#include "X86FeatureExtension.h"
#pragma clang section rodata = ".cs_x86_postprinter_data"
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
__attribute__((section(".cs_x86_postprinter_text")))
void X86_postprinter(csh handle, cs_insn *insn, SStream *mnem, MCInst *mci)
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
	X86_postprinter_full(handle, insn, mnem, mci);
}
#endif
#endif
