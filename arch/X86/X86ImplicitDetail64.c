/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#include "../../Mapping.h"
#include "../../utils.h"
#include "X86Mapping.h"

#define GET_INSTRINFO_ENUM
#include "X86GenInstrInfo.inc"

#define DETAIL_DATA __attribute__((section(".cs_x86_implicit64_rodata")))
#include "X86GenImplicitDetail64.inc"
#undef DETAIL_DATA

CAPSTONE_INTERNAL void __real_X86_get_insn_id(cs_struct *handle,
					    cs_insn *insn, unsigned int id);

/* The generated rows cover only 64-bit mappings without dynamic repairs.
 * Leave the normal record mapper responsible for every other case. */
CAPSTONE_INTERNAL __attribute__((section(".cs_x86_implicit64_text"), nouwtable))
void __wrap_X86_get_insn_id(cs_struct *handle, cs_insn *insn, unsigned int id)
{
	if (handle->mode == CS_MODE_64 && id < ARR_SIZE(x86_implicit_detail64) &&
	    RECORD_HAS_DETAIL(handle, insn)) {
		const uint64_t row = x86_implicit_detail64[id];
		if (row) {
			cs_detail *detail = insn->detail;
			const unsigned read = (row >> 46) & 511;
			const unsigned write = row >> 55;
			/* Half the canonical group array is zero in these rows. */
			const uint64_t groups = (uint32_t)(row >> 11);
			insn->id = row & 2047;
			memset(detail->regs_read, 0,
			       sizeof(((insn_map_x86 *)0)->regs_use));
			memset(detail->regs_write, 0,
			       sizeof(((insn_map_x86 *)0)->regs_mod));
			detail->regs_read[0] = read;
			detail->regs_write[0] = write;
			detail->regs_read_count = read != 0;
			detail->regs_write_count = write != 0;
			memcpy(detail->groups, &groups, sizeof(groups));
			detail->groups_count = (row >> 43) & 7;
			return;
		}
	}
	__attribute__((musttail)) return __real_X86_get_insn_id(handle, insn, id);
}
