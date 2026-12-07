/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#pragma clang section text = ".cs_x86_scalar64_miss_text" rodata = ".cs_x86_scalar64_miss_rodata"

#include "X86AMD64ScalarMiss.h"
#include "X86OutputOptions.h"
#include "X86SimpleOutput.h"
#include "X86GenSimpleOutput.inc"
#include "X86ExtendRegisterOutput.h"
#include "X86EscapedGpr64Output.h"

#define X86_MEMORY_IMMEDIATE writeMemoryImmediate64
#define X86_IMMEDIATE_WIDE 1
#include "X86MemoryOutputImpl.h"
#undef X86_IMMEDIATE_WIDE
#undef X86_MEMORY_IMMEDIATE

static const struct X86SimpleOutput test64_byte_memory = {
	.id = X86_INS_TEST,
	.mnemonic = "test",
	.flags = X86_EFLAGS_RESET_OF | X86_EFLAGS_RESET_CF |
		 X86_EFLAGS_MODIFY_SF | X86_EFLAGS_MODIFY_ZF |
		 X86_EFLAGS_MODIFY_PF | X86_EFLAGS_UNDEFINED_AF,
	.writes = { X86_REG_EFLAGS },
	.write_count = 1,
	.operand_count = 2,
	.address_size = 8,
	.modrm_offset = 1,
	.ops = { { 0, 1, CS_AC_READ }, { 0, 1, 0 } },
};

/* The established fixed and vector records already declined this instruction. */
CAPSTONE_INTERNAL CS_PRESERVE_MOST bool
X86_decodeIntel64ScalarMiss(cs_struct *handle, const uint8_t *code, size_t size,
			   cs_insn *insn, uint16_t *length, cs_record_request request)
{
	if (!request && size >= 3 && handle->mode == CS_MODE_64 &&
	    (!insn->detail || (handle->detail_opt & CS_OPT_ON))) {
		const unsigned lead = code[0];
		if (lead == 0x66 && (code[1] == 0x2e || code[1] == 0x66) &&
		    !X86_OUTPUT_UNSUPPORTED(handle, false) &&
		    X86_writeNopMemory64(code, size, insn, length, false))
			return true;
		if (lead == 0xf6 && code[1] < 0xc0 && !(code[1] & 0x38) &&
		    !X86_OUTPUT_UNSUPPORTED(handle, false) &&
		    writeMemoryImmediate64(code, size, insn, length,
					   &test64_byte_memory, x86_simple_registers))
			return true;
		if ((lead == 0x0f || (lead & 0xf0) == 0x40) &&
		    writeEscapedGpr64Miss(handle, code, size, insn, length))
			return true;
	}
	__attribute__((musttail)) return cs_decode_full_insn(
		handle, code, size, insn, length, request);
}
