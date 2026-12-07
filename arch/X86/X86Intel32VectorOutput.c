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
static bool writeIntel32Vex2ShortMove(const uint8_t *code, size_t size, cs_insn *insn,
                                    uint16_t *length);
#define X86_VEX32_INDEXED_OUTPUT
#define X86_VEX32_MEMORY_WRITE writeVex32IndexedMemory
#include "X86Vex32MemoryOutput.h"
#undef X86_VEX32_MEMORY_WRITE
#undef X86_VEX32_INDEXED_OUTPUT
#define X86_INTEL32_LANE_OUTPUT
#include "X86ATT32Vex3Lanes.h"
#undef X86_INTEL32_LANE_OUTPUT

CAPSTONE_INTERNAL CS_PRESERVE_MOST bool
X86_decodeRegisterFallback32Direct(cs_struct *handle, const uint8_t *code,
				    size_t size, cs_insn *insn, uint16_t *length,
				    bool batch);

#define X86_INTEL32_SHORT_MOVE_DATA __attribute__((section(".cs_x86_intel32_short_move_rodata")))
#include "X86GenIntel32Vex2ShortMoves.inc"
#undef X86_INTEL32_SHORT_MOVE_DATA

/* The VEX2 header is complete and the caller selected a memory operand. */
static __attribute__((section(".cs_x86_intel32_short_move_text"), noinline)) bool
writeIntel32Vex2ShortMove(const uint8_t *code, size_t size, cs_insn *insn, uint16_t *length)
{
	unsigned plan;
	switch ((unsigned)code[1] << 8 | code[2]) {
	case 0xf96e:
		plan = 1;
		break;
	case 0xf97e:
		plan = 2;
		break;
	case 0xf9d6:
		plan = 3;
		break;
	case 0xfa7e:
		plan = 4;
		break;
	default:
		return false;
	}
	return writeLegacy32VectorRecord(code, size, insn, length, 4, plan,
					 intel32_vex2_short_moves, true);
}

enum IntelVectorMiss32 {
	X86_INTEL32_VECTOR_NONE,
	X86_INTEL32_VECTOR_LEGACY,
	X86_INTEL32_VECTOR_VEX2,
	X86_INTEL32_VECTOR_VEX3,
};

static const uint8_t intel32_vector_miss[256] = {
	[0x0f] = X86_INTEL32_VECTOR_LEGACY,
	[0x66] = X86_INTEL32_VECTOR_LEGACY,
	[0xf2] = X86_INTEL32_VECTOR_LEGACY,
	[0xf3] = X86_INTEL32_VECTOR_LEGACY,
	[0xc5] = X86_INTEL32_VECTOR_VEX2,
	[0xc4] = X86_INTEL32_VECTOR_VEX3,
};

/* The fixed-width reader already tried the ordinary register and memory forms. */
CAPSTONE_INTERNAL CS_PRESERVE_MOST
__attribute__((section(".cs_x86_intel32_vector_text")))
bool __wrap_X86_decodeRegisterFallback32(cs_struct *handle, const uint8_t *code,
					 size_t size, cs_insn *insn, uint16_t *length,
					 bool batch)
{
	const unsigned lead = code[0];
	const unsigned route = intel32_vector_miss[lead];
	if (batch || !route ||
	    X86_OUTPUT_UNSUPPORTED(handle, handle->mode != CS_MODE_32) ||
	    (insn->detail && !(handle->detail_opt & CS_OPT_ON)))
		goto fallback;

	switch (route) {
	case X86_INTEL32_VECTOR_LEGACY:
		if (writeIntel32Vector(code, size, insn, length, lead))
			return true;
		break;
	case X86_INTEL32_VECTOR_VEX2:
		if (size >= 4 && (code[1] & 0xc0) == 0xc0 && code[3] < 0xc0 &&
		    writeVex32IndexedMemory(code, size, insn, length))
			return true;
		break;
	case X86_INTEL32_VECTOR_VEX3:
		if (size >= 5 && code[4] < 0xc0 &&
		    writeIntel32Vex3Lane(handle, code, size, insn, length))
			return true;
		break;
	}

fallback: {
	__attribute__((musttail)) return X86_decodeRegisterFallback32Direct(
		handle, code, size, insn, length, batch);
}
}
