/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#include "../../utils.h"
#include "X86InstPrinterCommon.h"

struct X86OpcodeAccess {
	uint64_t flags;
	uint8_t access[CS_X86_MAXIMUM_OPERAND_SIZE];
};

#define X86_ACCESS_DATA __attribute__((section(".cs_x86_operand_access_rodata")))
#include "X86GenOpcodeAccess.inc"
#undef X86_ACCESS_DATA

CAPSTONE_INTERNAL const uint8_t *__real_X86_get_op_access(cs_struct *h,
							  unsigned int id,
							  uint64_t *eflags);

/* The static ELF link redirects the two printers' external calls here. */
CAPSTONE_INTERNAL __attribute__((section(".cs_x86_operand_access_text")))
const uint8_t *__wrap_X86_get_op_access(cs_struct *h, unsigned int id,
				       uint64_t *eflags)
{
	if (id >= ARR_SIZE(opcode_access_index))
		return __real_X86_get_op_access(h, id, eflags);
	unsigned index = opcode_access_index[id];
	if (!index)
		return NULL;
	const struct X86OpcodeAccess *row = &x86_access_rows[index];
	*eflags = row->flags;
	return row->access;
}
