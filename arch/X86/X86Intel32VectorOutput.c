/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#pragma clang section text = ".cs_x86_intel32_vector_text" rodata = ".cs_x86_intel32_vector_rodata"

#include "X86OutputOptions.h"
#include "X86SimpleOutput.h"
#include "X86GenSimpleOutput.inc"
#include "X86VectorRegisterWriter.h"
#include "X86UnsignedImmediate.h"
#include "X86Intel32SseOutput.h"
#include "X86GenVex32MemoryOutput.inc"
#define X86_VEX32_INDEXED_OUTPUT
#define X86_VEX32_MEMORY_WRITE writeVex32IndexedMemory
#include "X86Vex32MemoryOutput.h"
#undef X86_VEX32_MEMORY_WRITE
#undef X86_VEX32_INDEXED_OUTPUT

CAPSTONE_INTERNAL CS_PRESERVE_MOST bool
X86_decodeRegisterFallback32Direct(cs_struct *handle, const uint8_t *code,
				    size_t size, cs_insn *insn, uint16_t *length,
				    bool batch);

/* The fixed-width reader already tried the ordinary register, memory, and VEX
 * forms. Only table-owned legacy SSE records can complete this miss here. */
CAPSTONE_INTERNAL CS_PRESERVE_MOST
__attribute__((section(".cs_x86_intel32_vector_text")))
bool __wrap_X86_decodeRegisterFallback32(cs_struct *handle, const uint8_t *code,
					 size_t size, cs_insn *insn, uint16_t *length,
					 bool batch)
{
	const unsigned opcode = code[0];
	if (!batch && opcode == 0xc5 && size >= 4 && (code[1] & 0xc0) == 0xc0 &&
	    code[3] < 0xc0 && !X86_OUTPUT_UNSUPPORTED(handle, handle->mode != CS_MODE_32) &&
	    (!insn->detail || (handle->detail_opt & CS_OPT_ON)) &&
	    writeVex32IndexedMemory(code, size, insn, length))
		return true;
	if (!batch && (opcode == 0x0f || opcode == 0x66 || (opcode & ~1u) == 0xf2) &&
	    writeIntel32Vector(handle, code, size, insn, length))
		return true;

	__attribute__((musttail)) return X86_decodeRegisterFallback32Direct(
		handle, code, size, insn, length, batch);
}
