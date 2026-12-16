/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#pragma clang section text = ".cs_x86_intel32_vector_text" rodata = ".cs_x86_intel32_vector_rodata"

#include "X86OutputOptions.h"
#define GET_INSTRINFO_ENUM
#include "X86GenInstrInfo.inc"
#include "X86VzeroOutput.h"
#define X86_SSE32_PADDED_HEX
#define X86_AMD64_OUTLINE_PACKED_HEX
#include "X86SimpleOutput.h"
#undef X86_AMD64_OUTLINE_PACKED_HEX
#undef X86_SSE32_PADDED_HEX
#include "X86GenSimpleOutput.inc"
#include "X86VectorRegisterWriter.h"
#include "X86UnsignedImmediate.h"
#include "X86Intel32SseOutput.h"
#include "X86GenVex32MemoryOutput.inc"
static bool writeIntel32Vex2ShortMove(const uint8_t *code, size_t size, cs_insn *insn,
                                    uint16_t *length);
#define X86_VEX32_INDEXED_OUTPUT
#define X86_VEX32_DISPLACEMENT X86_writePaddedDisplacement
CAPSTONE_INTERNAL char *X86_writeVex32Absolute(char *out, uint32_t value);
#define X86_VEX32_ABSOLUTE X86_writeVex32Absolute
#define X86_VEX32_MEMORY_WRITE X86_writeVex32IndexedMemory
#include "X86Vex32MemoryOutput.h"
#undef X86_VEX32_MEMORY_WRITE
#undef X86_VEX32_ABSOLUTE
#undef X86_VEX32_INDEXED_OUTPUT
#undef X86_VEX32_DISPLACEMENT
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

#define X86_ATT32_LANE_DATA __attribute__((section(".cs_x86_intel32_vex_register_rodata")))
#include "X86GenIntel32Vex3AbsoluteRows.inc"
#undef X86_ATT32_LANE_DATA

/* The selector tried the existing memory writer. These rows are register only. */
static __attribute__((noinline, section(".cs_x86_intel32_vex_register_text"))) bool
writeIntel32VexRegisters(const uint8_t *code, size_t size, cs_insn *insn,
			 uint16_t *length)
{
	if (size < 5 || code[4] < 0xc0 || (code[2] & 0x83) != 1)
		return false;
	const unsigned map = code[1], flags = code[2], opcode = code[3];
	const bool insert = map == 0xe3;
	const unsigned wide = (flags >> 2) & 1;
	const unsigned extent = 5 + insert;
	const struct X86ATT32LaneRow *row;
	if (insert) {
		if (size < extent || opcode != 0x38 || (flags & 0x44) != 0x44)
			return false;
		row = &att32_lane_rows[1][wide][0];
	} else {
		if (map != 0xe2 || (flags & 0x78) != 0x78)
			return false;
		const unsigned absolute = opcode - 0x1c;
		row = absolute < 3 ? &intel32_absolute_rows[absolute][wide] :
				    &att32_lane_rows[att32_lane_plan[opcode]][wide][0];
		if (!row->id)
			return false;
	}

	const unsigned modrm = code[4], dst = (modrm >> 3) & 7, rm = modrm & 7;
	const unsigned source_wide = row->size[insert] == 32;
	const unsigned vvvv = (~flags >> 3) & 7;
	*length = insn->size = (uint16_t)extent;
	insn->id = row->id;
	memcpy(insn->bytes, code, extent);
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	memcpy(insn->mnemonic, row->mnemonic, sizeof(row->mnemonic));
	memset(insn->op_str, 0, sizeof(insn->op_str));
	char *out = writeVectorRegister(insn->op_str, wide, dst);
	memcpy(out, ", ", 2);
	out += 2;
	if (insert) {
		out = writeVectorRegister(out, wide, vvvv);
		memcpy(out, ", ", 2);
		out += 2;
	}
	out = writeVectorRegister(out, source_wide, rm);
	if (insert) {
		memcpy(out, ", ", 2);
		writeUnsignedImmediate(out + 2, code[5]);
	}

	if (insn->detail) {
		cs_detail *d = insn->detail;
		memset(d, 0, offsetof(cs_detail, x86) + sizeof(cs_x86));
		d->groups_count = row->group_count;
		memcpy(d->groups, row->groups, sizeof(row->groups));
		cs_x86 *x86 = &d->x86;
		memcpy(x86->opcode, code, 3);
		x86->addr_size = 4;
		x86->modrm = (uint8_t)modrm;
		x86->encoding.modrm_offset = 4;
		x86->op_count = insert ? 4 : 2;
		for (unsigned i = 0; i < x86->op_count; ++i) {
			const unsigned meta = x86->op_count - 1 - i;
			x86->operands[i].size = row->size[meta];
			x86->operands[i].access = (cs_ac_type)row->access[meta];
		}
		const unsigned bank = wide ? X86_REG_YMM0 : X86_REG_XMM0;
		const unsigned source_bank = source_wide ? X86_REG_YMM0 : X86_REG_XMM0;
		x86->operands[0].type = X86_OP_REG;
		x86->operands[0].reg = (x86_reg)(bank + dst);
		x86->operands[1 + insert].type = X86_OP_REG;
		x86->operands[1 + insert].reg = (x86_reg)(source_bank + rm);
		if (insert) {
			x86->operands[1].type = X86_OP_REG;
			x86->operands[1].reg = (x86_reg)(bank + vvvv);
			x86->operands[3].type = X86_OP_IMM;
			x86->operands[3].imm = code[5];
			x86->encoding.imm_offset = 5;
			x86->encoding.imm_size = 1;
		}
	}
	return true;
}

static CS_PRESERVE_MOST
__attribute__((noinline, section(".cs_x86_intel32_vex_register_text")))
bool decodeIntel32VexRecordMiss(cs_struct *handle, const uint8_t *code, size_t size,
				   cs_insn *insn, uint16_t *length, bool batch)
{
	const unsigned lead = code[0];
	if (!batch && !X86_OUTPUT_UNSUPPORTED(handle, handle->mode != CS_MODE_32) &&
	    (!insn->detail || (handle->detail_opt & CS_OPT_ON))) {
		if (lead == 0xc4 && writeIntel32VexRegisters(code, size, insn, length))
			return true;
		if (lead == 0xc5 && code[2] == 0x77 && (code[1] & 0xfb) == 0xf8) {
			X86_writeVzeroRecord(handle, code, insn, length, false);
			return true;
		}
	}
	__attribute__((musttail)) return X86_decodeRegisterFallback32Direct(
		handle, code, size, insn, length, batch);
}

#include "X86I386MovdRegister.h"

static CS_PRESERVE_MOST
__attribute__((noinline, minsize, section(".cs_x86_i386_movd_text"))) bool
decodeIntel32MovdMiss(cs_struct *handle, const uint8_t *code, size_t size,
		      cs_insn *insn, uint16_t *length, bool batch)
{
	if (size >= 4 && (code[2] & 0xef) == 0x6e && code[3] >= 0xc0) {
		uint16_t prefix;
		memcpy(&prefix, code, sizeof(prefix));
		if ((prefix == 0x0f66 || prefix == 0xf9c5) &&
		    !batch && !X86_OUTPUT_UNSUPPORTED(handle, handle->mode != CS_MODE_32) &&
		    (!insn->detail || (handle->detail_opt & CS_OPT_ON)))
			return writeI386MovdRegister(code, insn, length, false, prefix == 0xf9c5);
	}
	__attribute__((musttail)) return X86_decodeRegisterFallback32Direct(
		handle, code, size, insn, length, batch);
}

/* The old VEX and legacy writers keep their original entry and size. */
static CS_PRESERVE_MOST
__attribute__((noinline, minsize, section(".cs_x86_i386_vmovd_text"))) bool
decodeIntel32VmovdOrVexRecord(cs_struct *handle, const uint8_t *code,
			     size_t size, cs_insn *insn, uint16_t *length, bool batch)
{
	if (isI386VexMovdRegister(code, size)) {
		__attribute__((musttail)) return decodeIntel32MovdMiss(
			handle, code, size, insn, length, batch);
	}
	__attribute__((musttail)) return decodeIntel32VexRecordMiss(
		handle, code, size, insn, length, batch);
}

/* A non-VEX miss does not enter the vector writer's stack frame. */
static CS_PRESERVE_MOST
__attribute__((noinline, section(".cs_x86_intel32_vex_register_text")))
bool decodeIntel32AdditionalOutput(cs_struct *handle, const uint8_t *code, size_t size,
				    cs_insn *insn, uint16_t *length, bool batch)
{
	if (size >= 3 && (code[0] & 0xfe) == 0xc4) {
		__attribute__((musttail)) return decodeIntel32VmovdOrVexRecord(
			handle, code, size, insn, length, batch);
	}
	__attribute__((musttail)) return decodeIntel32MovdMiss(
		handle, code, size, insn, length, batch);
}

#ifdef X86_MIXED_PUBLIC_ITER_ROUTE
CAPSTONE_INTERNAL bool X86_writeAccumulator32(const uint8_t *code, size_t size,
					       cs_insn *insn, uint16_t *length);
#endif

enum IntelVectorMiss32 {
	X86_INTEL32_VECTOR_NONE,
	X86_INTEL32_VECTOR_LEGACY,
	X86_INTEL32_VECTOR_VEX2,
	X86_INTEL32_VECTOR_VEX3,
	/* Distinguish scalar rows without a second vector dispatch table. */
	X86_INTEL32_ACCUMULATOR = 0x80,
};

static const uint8_t intel32_vector_miss[256] = {
	[0x0f] = X86_INTEL32_VECTOR_LEGACY,
	[0x66] = X86_INTEL32_VECTOR_LEGACY,
	[0xf2] = X86_INTEL32_VECTOR_LEGACY,
	[0xf3] = X86_INTEL32_VECTOR_LEGACY,
	[0xc5] = X86_INTEL32_VECTOR_VEX2,
	[0xc4] = X86_INTEL32_VECTOR_VEX3,
#ifdef X86_MIXED_PUBLIC_ITER_ROUTE
	[0xa0] = X86_INTEL32_ACCUMULATOR,
	[0xa1] = X86_INTEL32_ACCUMULATOR,
	[0xa2] = X86_INTEL32_ACCUMULATOR,
	[0xa3] = X86_INTEL32_ACCUMULATOR,
	[0xa8] = X86_INTEL32_ACCUMULATOR,
	[0xa9] = X86_INTEL32_ACCUMULATOR,
	[0xb0] = X86_INTEL32_ACCUMULATOR,
	[0xb1] = X86_INTEL32_ACCUMULATOR,
	[0xb2] = X86_INTEL32_ACCUMULATOR,
	[0xb3] = X86_INTEL32_ACCUMULATOR,
	[0xb4] = X86_INTEL32_ACCUMULATOR,
	[0xb5] = X86_INTEL32_ACCUMULATOR,
	[0xb6] = X86_INTEL32_ACCUMULATOR,
	[0xb7] = X86_INTEL32_ACCUMULATOR,
#endif
};

/* The fixed-width reader already tried the ordinary register and memory forms. */
CAPSTONE_INTERNAL CS_PRESERVE_MOST
__attribute__((section(".cs_x86_intel32_dispatch_text")))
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
		    X86_writeVex32IndexedMemory(code, size, insn, length))
			return true;
		break;
	case X86_INTEL32_VECTOR_VEX3:
		if (size >= 5 && code[4] < 0xc0 &&
		    writeIntel32Vex3Lane(handle, code, size, insn, length))
			return true;
		break;
#ifdef X86_MIXED_PUBLIC_ITER_ROUTE
	case X86_INTEL32_ACCUMULATOR:
		if (X86_writeAccumulator32(code, size, insn, length))
			return true;
		break;
#endif
	}

fallback: {
	__attribute__((musttail)) return decodeIntel32AdditionalOutput(
		handle, code, size, insn, length, batch);
}
}

#ifdef X86_MIXED_PUBLIC_ITER_ROUTE
/* The fixed i386 reader has checked the live Intel options and
 * both bytes of any 0F plan. The vector writer checks the ModR/M
 * and any following bytes. Keep NOP and 66-prefixed register
 * pairs on the shared path. */
__attribute__((section(".cs_x86_i386_sse_leaf_text")))
CAPSTONE_INTERNAL bool
X86_writeLegacyVectorOutput32(const uint8_t *code, size_t size, cs_insn *insn,
			      uint16_t *length,
			      const struct X86SimpleRegister *regs, bool wide)
{
	if (!wide && size >= 4) {
		uint16_t prefix;
		memcpy(&prefix, code, sizeof(prefix));
		if (prefix == 0x0f66) {
			if (code[2] != 0x1f &&
			    (code[3] < 0xc0 || (unsigned)code[2] - 0x70 < 4))
				return writeIntel32Vector(code, size, insn,
							  length, 0x66);
			return X86_writeVectorOutput(code, size, insn, length,
						     regs, false);
		}
	}
	if (!wide && code[0] == 0x0f && code[1] != 0x1f)
		return writeIntel32Vector(code, size, insn, length, 0x0f);
	return X86_writeVectorOutput(code, size, insn, length, regs, wide);
}
#endif
