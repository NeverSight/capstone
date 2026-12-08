//===--- X86InstPrinterCommon.cpp - X86 assembly instruction printing -----===//
//
//                     The LLVM Compiler Infrastructure
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//
//
// This file includes common code for rendering MCInst instances as Intel-style
// and Intel-style assembly.
//
//===----------------------------------------------------------------------===//

/* Capstone Disassembly Engine */
/* By Nguyen Anh Quynh <aquynh@gmail.com>, 2013-2019 */

#ifdef _MSC_VER
// disable MSVC's warning on strncpy()
#pragma warning(disable : 4996)
// disable MSVC's warning on strncpy()
#pragma warning(disable : 28719)
#endif

#if !defined(CAPSTONE_HAS_OSXKERNEL)
#include <ctype.h>
#endif
#include <capstone/platform.h>

#if defined(CAPSTONE_HAS_OSXKERNEL)
#include <Availability.h>
#include <libkern/libkern.h>
#else
#include <stdio.h>
#include <stdlib.h>
#endif

#include <string.h>

#include "../../utils.h"
#include "../../MCInst.h"
#include "../../SStream.h"

#include "X86InstPrinterCommon.h"
#include "X86Mapping.h"

// Preserve the original single formatting call when a custom hook is installed.
void X86_printMemoryScale(SStream *O, uint64_t scale, bool att)
{
#if !defined(CAPSTONE_DIET) && defined(CAPSTONE_USE_SYS_DYN_MEM) && \
	!defined(CAPSTONE_HAS_OSXKERNEL) && !defined(_KERNEL_MODE) && \
	!defined(_WIN32_WCE)
	if (cs_vsnprintf == cs_default_vsnprintf && scale < 10) {
		if (att) {
			const char text[] = { ',', ' ', (char)('0' + scale),
					      '\0' };
			SStream_concat0_n(O, text, 3);
		} else {
			const char text[] = { '*', (char)('0' + scale), '\0' };
			SStream_concat0_n(O, text, 2);
		}
		return;
	}
#endif
	SStream_concat(O, att ? ", %" PRIu64 : "*%" PRIu64, scale);
}

#ifndef CAPSTONE_X86_REDUCE
void printSSEAVXCC(MCInst *MI, unsigned Op, SStream *O)
{
	uint8_t Imm =
		(uint8_t)(MCOperand_getImm(MCInst_getOperand(MI, Op)) & 0x1f);
	switch (Imm) {
	default:
		break;
#define X86_COMPARE_PREDICATE(index, condition, spelling) \
	case index: \
		SStream_concat0(O, spelling); \
		op_addAvxCC(MI, condition); \
		break;
#include "X86ComparePredicate.inc"
#undef X86_COMPARE_PREDICATE
	}

	// Legacy SSE aliases retain their family ID. Predicate-index arithmetic
	// collides with unrelated public IDs, including string comparisons.
	switch (MI->flat_insn->id) {
	case X86_INS_CMPPS:
	case X86_INS_CMPPD:
	case X86_INS_CMPSS:
	case X86_INS_CMPSD:
		op_addSseCC(MI, X86_SSE_CC_EQ + Imm);
		if (MI->flat_insn->detail)
			MI->flat_insn->detail->x86.avx_cc = X86_AVX_CC_INVALID;
		break;
	default:
		/* AVX condition aliases keep the ID selected by the mapper. */
		MI->popcode_adjust = 0;
		break;
	}
}

#ifdef X86_PREDICATE_ENTRY_SLOT
/* The preceding printer dropped one AArch64 instruction. Keep this entry
 * and the remaining text in place without raising the input section's
 * alignment. Calls enter after the four-byte slot. */
__attribute__((patchable_function_entry(1, 1)))
#endif
void printXOPCC(MCInst *MI, unsigned Op, SStream *O)
{
	int64_t Imm = MCOperand_getImm(MCInst_getOperand(MI, Op));

	switch (Imm) {
	default: // llvm_unreachable("Invalid xopcc argument!");
	case 0:
		SStream_concat0(O, "lt");
		op_addXopCC(MI, X86_XOP_CC_LT);
		break;
	case 1:
		SStream_concat0(O, "le");
		op_addXopCC(MI, X86_XOP_CC_LE);
		break;
	case 2:
		SStream_concat0(O, "gt");
		op_addXopCC(MI, X86_XOP_CC_GT);
		break;
	case 3:
		SStream_concat0(O, "ge");
		op_addXopCC(MI, X86_XOP_CC_GE);
		break;
	case 4:
		SStream_concat0(O, "eq");
		op_addXopCC(MI, X86_XOP_CC_EQ);
		break;
	case 5:
		SStream_concat0(O, "neq");
		op_addXopCC(MI, X86_XOP_CC_NEQ);
		break;
	case 6:
		SStream_concat0(O, "false");
		op_addXopCC(MI, X86_XOP_CC_FALSE);
		break;
	case 7:
		SStream_concat0(O, "true");
		op_addXopCC(MI, X86_XOP_CC_TRUE);
		break;
	}
}

void printRoundingControl(MCInst *MI, unsigned Op, SStream *O)
{
	int64_t Imm = MCOperand_getImm(MCInst_getOperand(MI, Op)) & 0x3;
	switch (Imm) {
	case 0:
		SStream_concat0(O, "{rn-sae}");
		op_addAvxSae(MI);
		op_addAvxRoundingMode(MI, X86_AVX_RM_RN);
		break;
	case 1:
		SStream_concat0(O, "{rd-sae}");
		op_addAvxSae(MI);
		op_addAvxRoundingMode(MI, X86_AVX_RM_RD);
		break;
	case 2:
		SStream_concat0(O, "{ru-sae}");
		op_addAvxSae(MI);
		op_addAvxRoundingMode(MI, X86_AVX_RM_RU);
		break;
	case 3:
		SStream_concat0(O, "{rz-sae}");
		op_addAvxSae(MI);
		op_addAvxRoundingMode(MI, X86_AVX_RM_RZ);
		break;
	default:
		break; // never reach
	}
}
#endif
