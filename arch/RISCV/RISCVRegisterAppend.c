/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#include "../../SStream.h"
#include "../../utils.h"

CAPSTONE_INTERNAL __attribute__((section(".cs_riscv_register_append_text")))
void RISCV_appendRegister(SStream *stream, const char *name)
{
	if (name[0] && name[1] && !name[2])
		SStream_concat0_small(stream, name, 2);
	else
		SStream_concat0(stream, name);
}
