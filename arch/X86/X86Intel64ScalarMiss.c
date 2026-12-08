/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#pragma clang section text = ".cs_x86_scalar64_miss_text" rodata = ".cs_x86_scalar64_miss_rodata"

#include "X86AMD64ScalarMiss.h"
#include "X86OutputOptions.h"
#include "X86SimpleOutput.h"
#include "X86GenSimpleOutput.inc"
#include "X86ExtendRegisterOutput.h"
#include "X86EscapedGpr64Output.h"
#include "X86RegisterImmediateOutput.h"

#define X86_MEMORY_IMMEDIATE writeMemoryImmediate64
#define X86_IMMEDIATE_WIDE 1
#define X86_AMD64_BYTE_MEMORY_IMMEDIATE
#include "X86MemoryOutputImpl.h"
#undef X86_AMD64_BYTE_MEMORY_IMMEDIATE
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

#define CMP64_FLAGS (X86_EFLAGS_MODIFY_AF | X86_EFLAGS_MODIFY_CF | \
		     X86_EFLAGS_MODIFY_OF | X86_EFLAGS_MODIFY_PF | \
		     X86_EFLAGS_MODIFY_SF | X86_EFLAGS_MODIFY_ZF)
#define CMP64_ROW(width) { \
	.id = X86_INS_CMP, .mnemonic = "cmp", .flags = CMP64_FLAGS, \
	.writes = { X86_REG_EFLAGS }, .write_count = 1, .operand_count = 2, \
	.address_size = 8, .ops = { { 0, width, CS_AC_READ }, { 0, width, 0 } }, \
}
static const struct X86SimpleOutput compare64_immediate[] = {
	CMP64_ROW(1), CMP64_ROW(4), CMP64_ROW(8),
};
#undef CMP64_ROW
#undef CMP64_FLAGS

static bool writeCompareImmediate64(const uint8_t *code, size_t size,
				    cs_insn *insn, uint16_t *length,
				    uint8_t rex, uint8_t opcode, uint8_t modrm)
{
	const unsigned width = opcode == 0x80 ? 0 : 1 + ((rex >> 3) & 1);
	const struct X86SimpleOutput *row = &compare64_immediate[width];
	if (modrm < 0xc0)
		return writeMemoryImmediate64(code, size, insn, length, row,
					      x86_simple_registers);
	const unsigned lead = rex != 0;
	const unsigned reg_number = ((rex & 1) << 3) | (modrm & 7);
	const struct X86SimpleRegister *reg = &x86_simple_registers[lead][reg_number];
	writeUnsignedRegisterImmediate(insn, row, reg, code, rex, modrm,
				       2 + lead, 1, length);
	return true;
}

static CS_PRESERVE_MOST __attribute__((noinline)) bool
decodeIntel64RegisterMiss(cs_struct *handle, const uint8_t *code, size_t size,
			 cs_insn *insn, uint16_t *length, cs_record_request request);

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
		const bool has_rex = (lead & 0xf0) == 0x40;
		if (size >= 3u + has_rex) {
			const uint8_t opcode = code[has_rex], modrm = code[1 + has_rex];
			if ((opcode == 0x80 || (opcode == 0x83 && modrm < 0xc0)) &&
			    (modrm & 0x38) == 0x38 && !X86_OUTPUT_UNSUPPORTED(handle, false) &&
			    writeCompareImmediate64(code, size, insn, length,
						    has_rex ? code[0] : 0, opcode, modrm))
				return true;
		}
	}
	__attribute__((musttail)) return decodeIntel64RegisterMiss(
		handle, code, size, insn, length, request);
}

#pragma clang section text = ".cs_x86_scalar64_register_miss_text" rodata = ".cs_x86_scalar64_register_miss_rodata"

#define X86_MIXED_EVEX_REGISTER_WIDTHS
#include "X86VectorRegisterOutput.h"
#undef X86_MIXED_EVEX_REGISTER_WIDTHS

static inline __attribute__((always_inline)) void
writeDirectRegisterDetail64(cs_detail *detail, const struct X86SimpleOutput *row,
			    uint8_t opcode, uint8_t rex, uint8_t modrm,
			    uint16_t first, uint16_t second)
{
	enum { extent = offsetof(cs_detail, x86) + sizeof(cs_x86), chunk = 64 };
	char *bytes = (char *)detail;
	/* Keep the bounded clears inline through code generation. */
#pragma clang loop unroll(full)
	for (unsigned i = 0; i < extent / chunk; ++i) {
		__builtin_memset_inline(bytes + i * chunk, 0, chunk);
		__asm__ volatile("" : : : "memory");
	}
	__builtin_memset_inline(bytes + extent / chunk * chunk, 0, extent % chunk);
	X86_fillSimpleDetail(detail, row, opcode, rex, modrm, first, second);
}

#define INC_DEC_FLAGS (X86_EFLAGS_MODIFY_AF | X86_EFLAGS_MODIFY_OF | \
		       X86_EFLAGS_MODIFY_PF | X86_EFLAGS_MODIFY_SF | X86_EFLAGS_MODIFY_ZF)
#define INC_DEC_ROW(instruction, name) { \
	.id = instruction, .mnemonic = name, .flags = INC_DEC_FLAGS, \
	.writes = { X86_REG_EFLAGS }, .write_count = 1, .operand_count = 1, \
	.address_size = 8, .modrm_offset = 1, \
	.ops = { { 0, 4, CS_AC_READ | CS_AC_WRITE } }, \
}
static const struct X86SimpleOutput inc_dec_register[] = {
	INC_DEC_ROW(X86_INS_INC, "inc"), INC_DEC_ROW(X86_INS_DEC, "dec"),
};
#undef INC_DEC_ROW
#undef INC_DEC_FLAGS

/* The caller admitted FF /0 or /1 with a register-direct ModR/M. */
static inline __attribute__((always_inline)) bool writeIncDecRegister64(const uint8_t *code, cs_insn *insn,
				  uint16_t *length, bool has_rex, uint8_t modrm)
{
	const uint8_t rex = has_rex ? code[0] : 0;
	const unsigned wide = (rex & 8) != 0;
	const struct X86SimpleRegister *reg =
		&x86_simple_registers[2 + wide][((rex & 1) << 3) | (modrm & 7)];
	const struct X86SimpleOutput *row = &inc_dec_register[(modrm >> 3) & 1];
	*length = insn->size = (uint16_t)(2 + has_rex);
	insn->id = row->id;
	memcpy(insn->bytes, code, 2);
	if (has_rex)
		insn->bytes[2] = modrm;
	__builtin_memset_inline(insn->mnemonic, 0, sizeof(insn->mnemonic));
	memcpy(insn->mnemonic, row->mnemonic, sizeof(row->mnemonic));
	__builtin_memset_inline(insn->op_str, 0, sizeof(insn->op_str));
	memcpy(insn->op_str, reg->name, sizeof(reg->name));
	if (insn->detail) {
		writeDirectRegisterDetail64(insn->detail, row, 0xff, rex, modrm, reg->reg, 0);
		insn->detail->x86.encoding.modrm_offset = (uint8_t)(1 + has_rex);
		insn->detail->x86.operands[0].size = (uint8_t)(4 << wide);
	}
	return true;
}

#define MOVE_GPR_XMM_ROW(instruction, spelling, out, in) { \
	.id = instruction, .mnemonic = spelling, .groups = { X86_GRP_SSE2 }, \
	.group_count = 1, .operand_count = 2, .address_size = 8, \
	.ops = { { 0, out, CS_AC_WRITE }, { 0, in, CS_AC_READ } }, \
}
static const struct X86SimpleOutput move_gpr_xmm[2][2] = {
	{ MOVE_GPR_XMM_ROW(X86_INS_MOVD, "movd", 16, 4),
	  MOVE_GPR_XMM_ROW(X86_INS_MOVD, "movd", 4, 16) },
	{ MOVE_GPR_XMM_ROW(X86_INS_MOVQ, "movq", 16, 8),
	  MOVE_GPR_XMM_ROW(X86_INS_MOVQ, "movq", 8, 16) },
};
#undef MOVE_GPR_XMM_ROW

/* The caller admitted 66 [REX] 0F 6E or 7E with register addressing. */
static inline __attribute__((always_inline)) bool writeXmmGprRegister64(const uint8_t *code, cs_insn *insn,
				  uint16_t *length, uint8_t rex, uint8_t opcode,
				  uint8_t modrm, unsigned size)
{
	const bool store = opcode == 0x7e;
	const unsigned wide = (rex & 8) != 0;
	const unsigned xmm = ((modrm >> 3) & 7) | ((rex & 4) << 1);
	const struct X86SimpleRegister *gpr =
		&x86_simple_registers[2 + wide][((rex & 1) << 3) | (modrm & 7)];
	const struct X86SimpleOutput *row = &move_gpr_xmm[wide][store];
	*length = insn->size = (uint16_t)size;
	insn->id = row->id;
	memcpy(insn->bytes, code, 4);
	if (rex)
		insn->bytes[4] = modrm;
	__builtin_memset_inline(insn->mnemonic, 0, sizeof(insn->mnemonic));
	memcpy(insn->mnemonic, row->mnemonic, sizeof(row->mnemonic));
	__builtin_memset_inline(insn->op_str, 0, sizeof(insn->op_str));
	char *out = insn->op_str;
	if (store) {
		memcpy(out, gpr->name, sizeof(gpr->name));
		out += gpr->length;
	} else {
		out = writeVectorRegister(out, 0, xmm);
	}
	memcpy(out, ", ", 2);
	if (store)
		writeVectorRegister(out + 2, 0, xmm);
	else
		memcpy(out + 2, gpr->name, sizeof(gpr->name));
	if (insn->detail) {
		const uint16_t vector = (uint16_t)(X86_REG_XMM0 + xmm);
		writeDirectRegisterDetail64(insn->detail, row, 0x0f, rex, modrm,
				      store ? gpr->reg : vector,
				      store ? vector : gpr->reg);
		cs_x86 *x86 = &insn->detail->x86;
		x86->prefix[2] = 0x66;
		x86->opcode[1] = opcode;
		x86->encoding.modrm_offset = (uint8_t)(size - 1);
	}
	return true;
}

/* Read the plain register EVEX forms that have different operand widths.
 * The register writer uses each admitted operand width for text and detail. */
static inline __attribute__((always_inline)) bool
writeMixedEvexRegisters(cs_struct *handle, const uint8_t *code, size_t size,
		       cs_insn *insn, uint16_t *length)
{
	if (size < 6 || code[5] < 0xc0 || (code[3] & 0x97))
		return false;
	const unsigned ll = code[3] >> 5;
	if (!ll || ll == 3)
		return false;
	const unsigned key = ((code[1] & 15) << 8) | code[4], flags = code[2];
	const bool narrow = key == 0x235 && flags == 0x7e && (code[3] & 8);
	const bool insert = (key == 0x338 || (key == 0x33a && ll == 2)) &&
			    size >= 7 && (flags & 0x87) == 0x85;
	if ((!narrow && !insert) || X86_OUTPUT_UNSUPPORTED(handle, false))
		return false;

	const unsigned rxb = (~(unsigned)code[1] >> 5) & 7;
	const unsigned reg = ((code[5] >> 3) & 7) | ((rxb & 4) << 1) |
			     (~(unsigned)code[1] & 16);
	const unsigned rm = (code[5] & 7) | ((rxb & 3) << 3);
	if (narrow) {
		const unsigned regs[] = { rm, reg };
		static const struct VectorOutputRow row = {
			X86_INS_VPMOVQD, "vpmovqd", 0, { 0 }, { CS_AC_WRITE, CS_AC_READ }, 0
		};
		return writeVectorRegisterWidths(code, insn, length, &row,
						 4, ll, 0x40 | rxb, ll - 1, regs, 2, ll);
	}
	const unsigned src = ((~flags >> 3) & 15) | ((~code[3] & 8) << 1);
	const unsigned regs[] = { reg, src, rm };
	const unsigned larger = key == 0x33a;
	static const struct VectorOutputRow insertions[] = {
		{ X86_INS_VINSERTI64X2, "vinserti64x2", 0, { 0 },
		  { CS_AC_WRITE, CS_AC_READ, CS_AC_READ, CS_AC_READ }, 1 },
		{ X86_INS_VINSERTI64X4, "vinserti64x4", 0, { 0 },
		  { CS_AC_WRITE, CS_AC_READ, CS_AC_READ, CS_AC_READ }, 1 },
	};
	return writeVectorRegisterWidths(code, insn, length, &insertions[larger],
					 4, ll, 0x48 | rxb, ll, regs, 3, larger);
}

static CS_PRESERVE_MOST __attribute__((noinline)) bool
decodeIntel64RegisterMiss(cs_struct *handle, const uint8_t *code, size_t size,
			 cs_insn *insn, uint16_t *length, cs_record_request request)
{
	if (!request && size >= 2 && handle->mode == CS_MODE_64 &&
	    (!insn->detail || (handle->detail_opt & CS_OPT_ON))) {
		const unsigned lead = code[0];
		if (lead == 0x62 && writeMixedEvexRegisters(handle, code, size, insn, length))
			return true;
		const bool has_rex = (lead & 0xf0) == 0x40;
		if (size >= 2u + has_rex && code[has_rex] == 0xff) {
			const uint8_t modrm = code[1 + has_rex];
			if ((modrm & 0xf0) == 0xc0 &&
			    !X86_OUTPUT_UNSUPPORTED(handle, false))
				return writeIncDecRegister64(code, insn, length,
							     has_rex, modrm);
		}
		if (lead == 0x66 && size >= 4) {
			const uint8_t rex = (code[1] & 0xf0) == 0x40 ? code[1] : 0;
			const unsigned end = 4 + (rex != 0);
			if (size >= end && code[end - 3] == 0x0f &&
			    (code[end - 2] & 0xef) == 0x6e && code[end - 1] >= 0xc0 &&
			    !X86_OUTPUT_UNSUPPORTED(handle, false))
				return writeXmmGprRegister64(code, insn, length, rex,
						code[end - 2], code[end - 1], end);
		}
	}
	__attribute__((musttail)) return cs_decode_full_insn(
		handle, code, size, insn, length, request);
}
