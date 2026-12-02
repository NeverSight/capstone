/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef CS_PPC_OPERAND_NUMBERS_H
#define CS_PPC_OPERAND_NUMBERS_H

#include "../../SStream.h"

#if defined(CAPSTONE_USE_DIRECT_INT32_OUTPUT) && !defined(CAPSTONE_DIET) && \
	defined(CAPSTONE_USE_SYS_DYN_MEM) && !defined(CAPSTONE_HAS_OSXKERNEL) && \
	!defined(_KERNEL_MODE) && !defined(_WIN32_WCE)
#include "../../cs_priv.h"

static inline bool PPC_canPrintInt32(const SStream *ss)
{
	/* Reserve the complete signed hex spelling, including its terminator. */
	return cs_vsnprintf == cs_default_vsnprintf &&
	       ss->index <= sizeof(ss->buffer) - sizeof("-0x80000000") &&
	       !(ss->markup_stream && ss->prefixed_by_markup);
}

/* Mixed libraries keep the numeric conversion out of each printer case. */
#ifdef CAPSTONE_PPC_OUTLINE_INT32
#define PPC_NUMBER_FN static __attribute__((noinline, section(".cs_ppc_operand_numbers")))
#else
#define PPC_NUMBER_FN static inline
#endif

PPC_NUMBER_FN void PPC_printUInt32(SStream *ss, uint32_t value)
{
	if (PPC_canPrintInt32(ss))
		printUInt64(ss, value);
	else
		printUInt32(ss, value);
}

PPC_NUMBER_FN void PPC_printInt32(SStream *ss, int32_t value)
{
	if (PPC_canPrintInt32(ss)) {
		if (ss->unsigned_num)
			printUInt64(ss, (uint32_t)value);
		else
			printInt64(ss, value);
	} else
		printInt32(ss, value);
}
#undef PPC_NUMBER_FN
#else
#define PPC_printUInt32 printUInt32
#define PPC_printInt32 printInt32
#endif

#endif
