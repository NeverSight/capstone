/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#include "../../SStream.h"
#include "../../utils.h"

/* The printer supplies either the register markup prefix or an empty string. */
CAPSTONE_INTERNAL __attribute__((section(".cs_aarch64_register_append_text")))
void AArch64_appendRegisterName(SStream *OS, const char *prefix, const char *name)
{
	if (!prefix[0] && name && name[0] &&
	    cs_vsnprintf == cs_default_vsnprintf) {
		SStream_concat0(OS, name);
		return;
	}
	SStream_concat2(OS, prefix, name);
}
