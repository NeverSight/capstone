/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#pragma clang section text = ".cs_x86_scalar64_miss_text" rodata = ".cs_x86_scalar64_miss_rodata"

#include "X86AMD64ScalarMiss.h"
#include "X86OutputOptions.h"
#include "X86SimpleOutput.h"
#include "X86GenSimpleOutput.inc"

CAPSTONE_INTERNAL char *X86_writeCommonDisplacement(char *out, int32_t disp);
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

/* The caller admitted FE or FF /0 or /1 with a register-direct ModR/M. */
static inline __attribute__((always_inline)) bool writeIncDecRegister64(const uint8_t *code, cs_insn *insn,
				  uint16_t *length, bool has_rex, uint8_t modrm)
{
	const uint8_t rex = has_rex ? code[0] : 0;
	const uint8_t opcode = code[has_rex];
	const bool byte = opcode == 0xfe;
	const unsigned wide = (rex & 8) != 0;
	const unsigned bank = byte ? has_rex : 2 + wide;
	const struct X86SimpleRegister *reg =
		&x86_simple_registers[bank][((rex & 1) << 3) | (modrm & 7)];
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
		writeDirectRegisterDetail64(insn->detail, row, opcode, rex, modrm, reg->reg, 0);
		insn->detail->x86.encoding.modrm_offset = (uint8_t)(1 + has_rex);
		insn->detail->x86.operands[0].size = (uint8_t)(byte ? 1 : 4 << wide);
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

CAPSTONE_INTERNAL bool X86_writeVSIBOutput64(
	cs_struct *handle, const uint8_t *code, size_t size, cs_insn *insn,
	uint16_t *length, const struct X86SimpleRegister *regs);

static bool writeLatePackedOutput(cs_struct *handle, const uint8_t *code, size_t size,
				     cs_insn *insn, uint16_t *length);

#ifdef X86_MIXED_PUBLIC_ITER_ROUTE
#include "X86IntelPrefetch.h"

/* Two-operand 0F AF reads the old destination and changes flags;
 * the source (register or memory) has the same width as the destination. */
#define IMUL_ROW(width) \
	{ \
		.id = X86_INS_IMUL, \
		.mnemonic = "imul", \
		.flags = X86_EFLAGS_MODIFY_CF | X86_EFLAGS_MODIFY_OF | \
			 X86_EFLAGS_MODIFY_SF | X86_EFLAGS_UNDEFINED_ZF | \
			 X86_EFLAGS_UNDEFINED_PF | X86_EFLAGS_UNDEFINED_AF, \
		.writes = { X86_REG_EFLAGS }, \
		.write_count = 1, \
		.operand_count = 2, \
		.address_size = 8, \
		.modrm_offset = 2, \
		.ops = { { 0, width, CS_AC_READ | CS_AC_WRITE }, \
			 { 0, width, CS_AC_READ } }, \
	}
static const struct X86SimpleOutput imul64_rows[]
	__attribute__((section(".cs_x86_amd64_transfer_rows"))) = {
		IMUL_ROW(4),
		IMUL_ROW(8),
	};
#undef IMUL_ROW

/* The implicit CL and memory forms are left to the regular decoder.
 * An imm8 count is printed as encoded, not masked to the operand width. */
#define DOUBLE_SHIFT_ROW(op, name, width) \
	{ \
		.id = X86_INS_##op, \
		.mnemonic = name, \
		.flags = X86_EFLAGS_MODIFY_CF | X86_EFLAGS_MODIFY_SF | \
			 X86_EFLAGS_MODIFY_ZF | X86_EFLAGS_MODIFY_PF | \
			 X86_EFLAGS_UNDEFINED_AF | X86_EFLAGS_UNDEFINED_OF, \
		.writes = { X86_REG_EFLAGS }, \
		.write_count = 1, \
		.operand_count = 2, \
		.address_size = 8, \
		.modrm_offset = 2, \
		.imm_size = 1, \
		.ops = { { 0, width, CS_AC_READ | CS_AC_WRITE }, \
			 { 0, width, CS_AC_READ } }, \
	}
static const struct X86SimpleOutput double_shift64[][2]
	__attribute__((section(".cs_x86_amd64_vex_rows"))) = {
		{ DOUBLE_SHIFT_ROW(SHLD, "shld", 4),
		  DOUBLE_SHIFT_ROW(SHLD, "shld", 8) },
		{ DOUBLE_SHIFT_ROW(SHRD, "shrd", 4),
		  DOUBLE_SHIFT_ROW(SHRD, "shrd", 8) },
	};
#undef DOUBLE_SHIFT_ROW

static __attribute__((noinline, nouwtable,
		      section(".cs_x86_amd64_vex_text"))) bool
writeDoubleShift64(cs_struct *handle, const uint8_t *code, size_t size,
		   cs_insn *insn, uint16_t *length)
{
	const uint8_t rex = code[0] == 0x0f ? 0 : code[0];
	const unsigned end = 4 + (rex != 0);
	const uint8_t mr = code[end - 2];
	if (size < end || mr < 0xc0 || X86_OUTPUT_UNSUPPORTED(handle, false))
		return false;
	const uint8_t opcode = code[end - 3], count = code[end - 1];
	const unsigned wide = (rex >> 3) & 1;
	const struct X86SimpleOutput *row =
		&double_shift64[(opcode >> 3) & 1][wide];
	const struct X86SimpleRegister *regs = x86_simple_registers[2 + wide];
	const struct X86SimpleRegister *dst = &regs[(mr & 7) | ((rex & 1) << 3)];
	const struct X86SimpleRegister *src =
		&regs[((mr >> 3) & 7) | ((rex & 4) << 1)];
	writeExtendRegisters(code, end, insn, length, row, dst, src, rex, opcode,
			     mr, true);
	appendVectorImmediate(insn->op_str + dst->length + 2 + src->length, count);
	if (insn->detail) {
		cs_x86 *x = &insn->detail->x86;
		x->encoding.imm_offset = (uint8_t)(end - 1);
		x->op_count = 3;
		x->operands[2].type = X86_OP_IMM;
		x->operands[2].size = 1;
		x->operands[2].imm = count;
	}
	return true;
}

/* REX.W LEA with mod=00, SIB.base=101: the dword is a signed
 * displacement, not RIP-relative. A missing index has different public
 * spelling (including RIZ) and still needs the ordinary printer. */
static __attribute__((noinline, nouwtable,
		      section(".cs_x86_amd64_index_text"))) bool
writeIndexedLea64(cs_struct *handle, const uint8_t *code, size_t size,
		  cs_insn *insn, uint16_t *length)
{
	if (size < 8 || (code[0] & 0xf8) != 0x48 || (code[2] & 0xc7) != 4 ||
	    (code[3] & 7) != 5 || X86_OUTPUT_UNSUPPORTED(handle, false))
		return false;
	const uint8_t rex = code[0], mr = code[2], sib = code[3];
	const unsigned i = ((rex & 2) << 2) | ((sib >> 3) & 7);
	if (i == 4)
		return false;
	const struct X86SimpleRegister *regs = x86_simple_registers[3];
	const struct X86SimpleRegister
		*dst = &regs[((rex & 4) << 1) | ((mr >> 3) & 7)],
		*index = &regs[i];
	const unsigned scale = 1u << (sib >> 6);
	const int32_t disp = X86_readDisp32(code + 4);
	*length = insn->size = 8;
	insn->id = X86_INS_LEA;
	memcpy(insn->bytes, code, 8);
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	memcpy(insn->mnemonic, "lea", sizeof("lea"));
	memset(insn->op_str, 0, sizeof(insn->op_str));
	char *out = insn->op_str;
	memcpy(out, dst->name, sizeof(dst->name));
	out += dst->length;
	memcpy(out, ", [", sizeof(", ["));
	out += 3;
	memcpy(out, index->name, sizeof(index->name));
	out += index->length;
	if (scale != 1) {
		*out++ = '*';
		*out++ = (char)('0' + scale);
	}
	*X86_writeCommonDisplacement(out, disp) = ']';
	if (insn->detail) {
		memset(insn->detail, 0,
		       offsetof(cs_detail, x86) + sizeof(cs_x86));
		cs_x86 *x = &insn->detail->x86;
		x->opcode[0] = 0x8d;
		x->rex = rex;
		x->addr_size = 8;
		x->modrm = mr;
		x->encoding.modrm_offset = 2;
		x->op_count = 2;
		x->operands[0].type = X86_OP_REG;
		x->operands[0].reg = (x86_reg)dst->reg;
		x->operands[0].size = x->operands[1].size = 8;
		x->operands[0].access = CS_AC_WRITE;
		x->operands[1].access = CS_AC_READ;
		x->sib = sib;
		x->encoding.disp_offset = 4;
		x->encoding.disp_size = 4;
		cs_x86_op *op = &x->operands[1];
		op->type = X86_OP_MEM;
		x->sib_scale = op->mem.scale = scale;
		x->sib_index = op->mem.index = (x86_reg)index->reg;
		x->disp = op->mem.disp = disp;
	}
	return true;
}

static __attribute__((noinline, nouwtable, section(".cs_x86_amd64_integer_text"))) bool
writeSecondaryMiss64(cs_struct *handle, const uint8_t *code, size_t size,
		     cs_insn *insn, uint16_t *length)
{
	const bool has_rex = (code[0] & 0xf0) == 0x40;
	if (code[has_rex] == 0x8d) {
		__attribute__((musttail)) return writeIndexedLea64(
			handle, code, size, insn, length);
	}
	const unsigned opcode = code[1 + has_rex];
	if ((opcode & 0xf7) == 0xa4) {
		__attribute__((musttail)) return writeDoubleShift64(
			handle, code, size, insn, length);
	}
	if (opcode == 0x50 || opcode == 0xc2) {
		if (opcode == 0xc2 && size < 4u + has_rex)
			return false;
		__attribute__((musttail)) return writeLatePackedOutput(
			handle, code, size, insn, length);
	}
	if (X86_OUTPUT_UNSUPPORTED(handle, false))
		return false;
	const uint8_t rex = has_rex ? code[0] : 0;
	const uint8_t mr = code[2 + has_rex];
	const struct X86SimpleOutput *row;
	if (opcode == 0xaf) {
		const unsigned wide = (rex >> 3) & 1;
		row = &imul64_rows[wide];
		if (mr >= 0xc0) {
			const struct X86SimpleRegister *regs =
				x86_simple_registers[2 + wide];
			writeExtendRegisters(
				code, 3 + has_rex, insn, length, row,
				&regs[((mr >> 3) & 7) | ((rex & 4) << 1)],
				&regs[(mr & 7) | ((rex & 1) << 3)], rex, opcode,
				mr, true);
			return true;
		}
	} else {
		if (mr >= 0xc0)
			return false;
		if ((opcode & 0xfa) == 0x12)
			return X86_writeScalarTransfer64(code, size, 0, insn,
							 length);
		if (opcode != 0x18 || (mr & 0x20))
			return false;
		row = &prefetch64_rows[(mr >> 3) & 3];
	}
	return writeEscapedMemory(code, size, insn, length, row,
				  x86_simple_registers);
}
#endif

static bool writeEvexCompareRegisters(cs_struct *handle, const uint8_t *code,
				       cs_insn *insn, uint16_t *length);

static bool writeVexCompare(cs_struct *handle, const uint8_t *code, size_t size,
			    unsigned prefix, cs_insn *insn, uint16_t *length,
			    const struct X86SimpleRegister *address_regs);

static CS_PRESERVE_MOST __attribute__((noinline)) bool
decodeIntel64RegisterMiss(cs_struct *handle, const uint8_t *code, size_t size,
			 cs_insn *insn, uint16_t *length, cs_record_request request)
{
	if (!request && size >= 2 && handle->mode == CS_MODE_64 &&
	    (!insn->detail || (handle->detail_opt & CS_OPT_ON))) {
		const unsigned lead = code[0];
		if (lead == 0x62) {
			if (size >= 7 && (code[1] & 15) == 3 &&
			    code[4] == 0x38 && code[5] < 0xc0 &&
			    writeLatePackedOutput(handle, code, size, insn, length))
				return true;
			if (size >= 7 && (code[1] & 15) == 2 &&
			    ((code[4] & 0xfc) == 0x90 || (code[4] & 0xfc) == 0xa0) &&
			    code[5] < 0xc0 && (code[5] & 7) == 4 &&
			    X86_writeVSIBOutput64(handle, code, size, insn, length,
						   x86_simple_registers[3]))
				return true;
			if (size >= 7 && code[4] == 0xc2 && code[5] >= 0xc0 &&
			    writeEvexCompareRegisters(handle, code, insn, length))
				return true;
			if (writeMixedEvexRegisters(handle, code, size, insn, length))
				return true;
			if (size >= 6 && code[5] >= 0xc0) {
				const unsigned map = code[1] & 15, op = code[4];
				const bool test = map == 2 && (op & 0xfe) == 0x26;
				const bool logical = map == 1 && (code[3] & 7) &&
					(op & 0xcb) == 0xcb &&
					((op & 0x30) == 0x10 || (op & 0x30) == 0x20);
				if ((test || logical) &&
				    writeLatePackedOutput(handle, code, size, insn, length))
					return true;
			}
		}
		const bool has_rex = (lead & 0xf0) == 0x40;
#ifdef X86_MIXED_PUBLIC_ITER_ROUTE
		if (size >= 3u + has_rex &&
		    (code[has_rex] == 0x0f || code[has_rex] == 0x8d) &&
		    writeSecondaryMiss64(handle, code, size, insn, length))
			return true;
#else
		if (size >= 3u + has_rex && code[has_rex] == 0x0f) {
			const unsigned opcode = code[1 + has_rex];
			if ((opcode == 0x50 || (opcode == 0xc2 && size >= 4u + has_rex)) &&
			    writeLatePackedOutput(handle, code, size, insn, length))
				return true;
		}
#endif
		if (size >= 2u + has_rex && (code[has_rex] & 0xfe) == 0xfe) {
			const uint8_t modrm = code[1 + has_rex];
			if ((modrm & 0xf0) == 0xc0 &&
			    !X86_OUTPUT_UNSUPPORTED(handle, false))
				return writeIncDecRegister64(code, insn, length,
							     has_rex, modrm);
		}
		if ((lead & 0xfe) == 0xc4) {
			const unsigned prefix = lead == 0xc5 ? 2 : 3;
			if (size >= prefix + 2 && (prefix == 2 || (code[1] & 31) == 1)) {
				const unsigned opcode = code[prefix];
				if (opcode == 0xc2 &&
				    writeVexCompare(handle, code, size, prefix, insn, length,
						    x86_simple_registers[3]))
					return true;
				if ((opcode == 0x5a || opcode == 0xc6 || opcode == 0x14 ||
			     (opcode & 0xfe) == 0x52 || opcode == 0x5b ||
			     opcode == 0xe6) &&
				    code[prefix + 1] >= 0xc0 &&
				    writeLatePackedOutput(handle, code, size, insn, length))
					return true;
			}
		}
		if (lead == 0x66 && size >= 4) {
			const uint8_t rex = (code[1] & 0xf0) == 0x40 ? code[1] : 0;
			const unsigned end = 4 + (rex != 0);
			if (size >= end && code[end - 3] == 0x0f) {
				const unsigned op = code[end - 2];
				if ((op == 0x50 || (op == 0xc2 && size > end)) &&
				    writeLatePackedOutput(handle, code, size, insn, length))
					return true;
				if ((op & 0xef) == 0x6e && code[end - 1] >= 0xc0 &&
				    !X86_OUTPUT_UNSUPPORTED(handle, false))
					return writeXmmGprRegister64(code, insn, length, rex,
								    op, code[end - 1], end);
			}
		}
	}
	__attribute__((musttail)) return cs_decode_full_insn(
		handle, code, size, insn, length, request);
}

#pragma clang section text = ".cs_x86_amd64_compare_text" rodata = ".cs_x86_amd64_compare_rodata"
#include "X86VectorMemoryOutput.h"

struct VexComparePredicate {
	struct VectorOutputRow output;
	x86_avx_cc condition;
};

#define X86_VEX_COMPARE_ROW(index, condition, spelling, suffix) \
	[index] = { { X86_INS_VCMP, "vcmp" spelling suffix, 1, \
		      { X86_GRP_AVX }, { CS_AC_WRITE, CS_AC_READ, CS_AC_READ }, 0 }, \
		    condition },

static const struct VexComparePredicate vex_compare[2][32]
	__attribute__((section(".cs_x86_amd64_compare_rodata"))) = {
	{
#define X86_COMPARE_PREDICATE(index, condition, spelling) \
	X86_VEX_COMPARE_ROW(index, condition, spelling, "ps")
#include "X86ComparePredicate.inc"
#undef X86_COMPARE_PREDICATE
	},
	{
#define X86_COMPARE_PREDICATE(index, condition, spelling) \
	X86_VEX_COMPARE_ROW(index, condition, spelling, "pd")
#include "X86ComparePredicate.inc"
#undef X86_COMPARE_PREDICATE
	},
};
#undef X86_VEX_COMPARE_ROW

/* The miss dispatcher checked map 0F and the complete ModR/M header. */
static __attribute__((noinline)) bool
writeVexCompare(cs_struct *handle, const uint8_t *code, size_t size,
		unsigned prefix, cs_insn *insn, uint16_t *length,
		const struct X86SimpleRegister *address_regs)
{
	const unsigned flags = code[prefix - 1], mr = code[prefix + 1];
	if ((flags & 2) || X86_OUTPUT_UNSUPPORTED(handle, false))
		return false;

	const bool short_prefix = prefix == 2;
	const unsigned ll = (flags >> 2) & 1;
	const unsigned rxb = (~(unsigned)code[1] >> 5) & (short_prefix ? 4 : 7);
	const uint8_t rex = (uint8_t)(0x40 | (short_prefix ? 0 : (flags >> 4) & 8) | rxb);
	const unsigned regs[] = {
		((mr >> 3) & 7) | ((rxb & 4) << 1),
		(~flags >> 3) & 15,
		(mr & 7) | ((rxb & 1) << 3),
	};
	const unsigned header = prefix + 2, mod = mr >> 6, rm = mr & 7;
	const bool memory = mod != 3, rip = mod == 0 && rm == 5;
	if (memory && rm == 4)
		return false;
	const unsigned disp_size = mod == 2 || rip ? 4 : memory ? mod : 0;
	const unsigned immediate = header + disp_size;
	/* A larger predicate takes the full printer's explicit imm8 form. */
	if (size <= immediate || code[immediate] >= 32)
		return false;
	const struct VexComparePredicate *record =
		&vex_compare[flags & 1][code[immediate]];
	if (memory) {
		static const struct X86SimpleRegister rip_reg = { X86_REG_RIP, 3, "rip" };
		const struct X86SimpleRegister *base = rip ? &rip_reg : &address_regs[regs[2]];
		const int32_t disp = disp_size == 4 ? X86_readDisp32(code + header) :
				     disp_size == 1 ? (int8_t)code[header] : 0;
		writeVectorMemory(code, insn, length, &record->output, prefix, ll,
				  rex, regs[0], regs[1], base, disp_size, disp);
	} else {
		writeVectorRegisterWidths(code, insn, length, &record->output, prefix,
					  ll, rex, ll, regs, 3, ll);
	}
	*length = insn->size = (uint16_t)(immediate + 1);
	insn->bytes[immediate] = code[immediate];
	if (insn->detail) {
		cs_x86 *x86 = &insn->detail->x86;
		x86->avx_cc = record->condition;
		x86->encoding.imm_offset = (uint8_t)immediate;
		x86->encoding.imm_size = 1;
	}
	return true;
}

/* The caller checked the EVEX opcode, a register ModR/M and seven bytes. */
static __attribute__((noinline)) bool
writeEvexCompareRegisters(cs_struct *handle, const uint8_t *code, cs_insn *insn,
			  uint16_t *length)
{
	const unsigned flags = code[2], evex = code[3];
	const bool sae = (evex & 0x10) != 0;
	const unsigned width = flags & 0x87, predicate = code[6];
	if ((code[1] & 0x9f) != 0x91 || (width != 0x04 && width != 0x85) ||
	    (evex & 0x87) || (!sae && (evex & 0x60) != 0x40) ||
	    predicate >= 32 || X86_OUTPUT_UNSUPPORTED(handle, false))
		return false;

	/* EVEX.b on a register form selects the 512-bit SAE opcode. */
	const unsigned w = flags >> 7, rxb = (~(unsigned)code[1] >> 5) & 7;
	const unsigned dst = (code[5] >> 3) & 7;
	const unsigned src = ((~flags >> 3) & 15) | ((~evex & 8) << 1);
	const unsigned rm = (code[5] & 7) | ((rxb & 3) << 3);
	const struct VexComparePredicate *record = &vex_compare[w][predicate];

	insn->id = record->output.id;
	*length = insn->size = 7;
	memcpy(insn->bytes, code, 4);
	memcpy(insn->bytes + 3, code + 3, 4);
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	memcpy(insn->mnemonic, record->output.mnemonic,
	       sizeof(record->output.mnemonic));

	memset(insn->op_str, 0, sizeof(insn->op_str));
	char *out = insn->op_str;
	out[0] = 'k';
	out[1] = (char)('0' + dst);
	memcpy(out + 2, ", ", 2);
	out = writeVectorRegister(out + 4, 2, src);
	memcpy(out, ", ", 2);
	out = writeVectorRegister(out + 2, 2, rm);
	if (sae)
		memcpy(out, ", {sae}", sizeof(", {sae}"));

	if (insn->detail) {
		cs_detail *detail = insn->detail;
		memset(detail, 0, offsetof(cs_detail, x86) + sizeof(cs_x86));
		detail->groups[0] = X86_GRP_AVX512;
		detail->groups_count = 1;
		cs_x86 *x86 = &detail->x86;
		memcpy(x86->opcode, code, 4);
		x86->rex = (uint8_t)(0x40 | (w << 3) | rxb);
		x86->addr_size = 8;
		x86->modrm = code[5];
		x86->encoding.modrm_offset = 5;
		x86->encoding.imm_offset = 6;
		x86->encoding.imm_size = 1;
		x86->avx_cc = record->condition;
		x86->avx_sae = sae;
		x86->op_count = 3;
		x86->operands[0].type = X86_OP_REG;
		x86->operands[0].reg = (x86_reg)(X86_REG_K0 + dst);
		x86->operands[0].size = (uint8_t)(2 - w);
		x86->operands[0].access = CS_AC_WRITE;
		x86->operands[1].type = X86_OP_REG;
		x86->operands[1].reg = (x86_reg)(X86_REG_ZMM0 + src);
		x86->operands[1].size = 64;
		x86->operands[1].access = CS_AC_READ;
		x86->operands[2].type = X86_OP_REG;
		x86->operands[2].reg = (x86_reg)(X86_REG_ZMM0 + rm);
		x86->operands[2].size = 64;
		x86->operands[2].access = CS_AC_READ;
	}
	return true;
}


/* MOVMSK writes a 32-bit GPR even when a REX.W prefix is present. */
static inline __attribute__((always_inline)) bool
writeMoveMask64(cs_struct *handle, const uint8_t *code,
		cs_insn *insn, uint16_t *length, unsigned pd,
		unsigned end, uint8_t rex)
{
	/* The dispatcher checked the full plain or 66-prefixed encoding. */
	const uint8_t modrm = code[end - 1];
	if (modrm < 0xc0 || X86_OUTPUT_UNSUPPORTED(handle, false))
		return false;

#define MOVMSK_ROW(insn_id, spelling, group) { \
	.id = insn_id, .mnemonic = spelling, .groups = { group }, .group_count = 1, \
	.operand_count = 2, .address_size = 8, \
	.ops = { { 0, 4, CS_AC_WRITE }, { 0, 16, CS_AC_READ } }, \
}
	static const struct X86SimpleOutput rows[]
		__attribute__((section(".cs_x86_amd64_simd_miss_rodata"))) = {
		MOVMSK_ROW(X86_INS_MOVMSKPS, "movmskps", X86_GRP_SSE1),
		MOVMSK_ROW(X86_INS_MOVMSKPD, "movmskpd", X86_GRP_SSE2),
	};
#undef MOVMSK_ROW
	const struct X86SimpleOutput *row = &rows[pd];
	const unsigned number = (modrm & 7) | ((rex & 1) << 3);
	const struct X86SimpleRegister *dst =
		&x86_simple_registers[2][((modrm >> 3) & 7) | ((rex & 4) << 1)];

	*length = insn->size = (uint16_t)end;
	insn->id = row->id;
	memcpy(insn->bytes, code, 3);
	if (end > 3)
		memcpy(insn->bytes + end - 3, code + end - 3, 3);
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	memcpy(insn->mnemonic, row->mnemonic, sizeof(row->mnemonic));
	memset(insn->op_str, 0, sizeof(insn->op_str));
	memcpy(insn->op_str, dst->name, sizeof(dst->name));
	char *out = insn->op_str + dst->length;
	memcpy(out, ", ", 2);
	writeVectorRegister(out + 2, 0, number);
	if (insn->detail) {
		memset(insn->detail, 0, offsetof(cs_detail, x86) + sizeof(cs_x86));
		X86_fillSimpleDetail(insn->detail, row, 0x0f, rex, modrm,
				     dst->reg, (uint16_t)(X86_REG_XMM0 + number));
		cs_x86 *x = &insn->detail->x86;
		x->prefix[2] = pd ? 0x66 : 0;
		x->opcode[1] = 0x50;
		x->encoding.modrm_offset = (uint8_t)(end - 1);
	}
	return true;
}

enum VexPackedWidth {
	VEX_PACKED_SAME,
	VEX_PACKED_SOURCE_XMM,
	VEX_PACKED_DEST_XMM,
};

struct VexPackedRecord {
	struct VectorOutputRow output;
	uint8_t operands;
	uint8_t width;
};

/* The caller checked map 0F, the register ModR/M and the opcode family.
 * pp chooses the operation. W is ignored for these VEX register forms. */
static inline __attribute__((always_inline)) bool
writeVexPackedRegisters(cs_struct *handle, const uint8_t *code, size_t size,
		       unsigned prefix, cs_insn *insn, uint16_t *length)
{
#define PACKED(opcode, name, count, width, imm) { \
	{ X86_INS_##opcode, name, 1, { X86_GRP_AVX }, \
	  { CS_AC_WRITE, CS_AC_READ, (count) == 3 ? CS_AC_READ : 0 }, imm }, \
	count, VEX_PACKED_##width, \
}
	static const struct VexPackedRecord plans[][4]
		__attribute__((section(".cs_x86_amd64_simd_miss_rodata"))) = {
		{
			PACKED(VUNPCKLPS, "vunpcklps", 3, SAME, 0),
			PACKED(VUNPCKLPD, "vunpcklpd", 3, SAME, 0),
		},
		{ PACKED(VRSQRTPS, "vrsqrtps", 2, SAME, 0) },
		{ PACKED(VRCPPS, "vrcpps", 2, SAME, 0) },
		{
			PACKED(VCVTPS2PD, "vcvtps2pd", 2, SOURCE_XMM, 0),
			PACKED(VCVTPD2PS, "vcvtpd2ps", 2, DEST_XMM, 0),
		},
		{
			PACKED(VCVTDQ2PS, "vcvtdq2ps", 2, SAME, 0),
			PACKED(VCVTPS2DQ, "vcvtps2dq", 2, SAME, 0),
			PACKED(VCVTTPS2DQ, "vcvttps2dq", 2, SAME, 0),
		},
		{
			PACKED(VSHUFPS, "vshufps", 3, SAME, 1),
			PACKED(VSHUFPD, "vshufpd", 3, SAME, 1),
		},
		{
			{ 0 },
			PACKED(VCVTTPD2DQ, "vcvttpd2dq", 2, DEST_XMM, 0),
			PACKED(VCVTDQ2PD, "vcvtdq2pd", 2, SOURCE_XMM, 0),
			PACKED(VCVTPD2DQ, "vcvtpd2dq", 2, DEST_XMM, 0),
		},
	};
#undef PACKED
	static const uint8_t opcodes[256]
		__attribute__((section(".cs_x86_amd64_simd_miss_rodata"))) = {
		[0x14] = 0, [0x52] = 1, [0x53] = 2, [0x5a] = 3,
		[0x5b] = 4, [0xc6] = 5, [0xe6] = 6,
	};
	const unsigned flags = code[prefix - 1];
	const struct VexPackedRecord *row = &plans[opcodes[code[prefix]]][flags & 3];
	const unsigned src = (~flags >> 3) & 15;
	const bool three = row->operands == 3;
	if (!row->operands || (!three && src) ||
	    (row->output.immediate && size < prefix + 3) ||
	    X86_OUTPUT_UNSUPPORTED(handle, false))
		return false;
	const unsigned ll = (flags >> 2) & 1;
	const unsigned rxb = (~(unsigned)code[1] >> 5) & (prefix == 2 ? 4 : 7);
	const unsigned rex = 0x40 | rxb | (prefix == 2 ? 0 : (flags >> 4) & 8);
	const unsigned mr = code[prefix + 1];
	const unsigned dst = ((mr >> 3) & 7) | ((rxb & 4) << 1);
	const unsigned rm = (mr & 7) | ((rxb & 1) << 3);
	const unsigned regs[] = { dst, three ? src : rm, rm };
	return writeVectorRegisterWidths(code, insn, length, &row->output,
					  prefix, ll, rex,
					  row->width == VEX_PACKED_DEST_XMM ? 0 : ll,
					  regs, row->operands,
					  row->width == VEX_PACKED_SOURCE_XMM ? 0 : ll);
}

#pragma clang section text = ".cs_x86_amd64_legacy_compare_text"
#define X86_VECTOR_MEMORY_INSERT
#include "X86VectorMemoryOutput.h"
#undef X86_VECTOR_MEMORY_INSERT
#pragma clang section text = ".cs_x86_amd64_compare_text"

/* The dispatcher checked a bare EVEX 0F3A insert and its memory ModR/M.
 * Use the lane-width tuple even when the destination is wider. */
static const struct VectorOutputRow insertions[]
	__attribute__((section(".cs_x86_amd64_simd_miss_rodata"))) = {
	{ X86_INS_VINSERTI64X2, "vinserti64x2", 0, { 0 },
	  { CS_AC_WRITE, CS_AC_READ, CS_AC_READ, CS_AC_READ }, 1 },
	{ X86_INS_VINSERTI64X4, "vinserti64x4", 0, { 0 },
	  { CS_AC_WRITE, CS_AC_READ, CS_AC_READ, CS_AC_READ }, 1 },
};

static inline __attribute__((always_inline)) bool
writeEvexInsertMemory(cs_struct *handle, const uint8_t *code, size_t size,
		      cs_insn *insn, uint16_t *length)
{
	const unsigned mod = code[5] >> 6, rm = code[5] & 7;
	const unsigned ll = code[3] >> 5, flags = code[2];
	if ((flags & 0x87) != 0x85 || (code[3] & 0x97) || ll < 1 || ll > 2 ||
	    rm == 4 || (!mod && rm == 5) ||
	    X86_OUTPUT_UNSUPPORTED(handle, false))
		return false;
	const unsigned disp_size = mod == 2 ? 4 : mod;
	if (size < 7 + disp_size)
		return false;
	const unsigned rxb = (~(unsigned)code[1] >> 5) & 7;
	const unsigned dst = ((code[5] >> 3) & 7) | ((rxb & 4) << 1) |
			     (~(unsigned)code[1] & 16);
	const unsigned src = ((~flags >> 3) & 15) | ((~(unsigned)code[3] & 8) << 1);
	const unsigned tuple = 16;
	const int32_t disp = disp_size == 1 ? (int8_t)code[6] * (int)tuple :
			    disp_size == 4 ? X86_readDisp32(code + 6) : 0;
	const struct X86SimpleRegister *base = &x86_simple_registers[3][rm | ((rxb & 1) << 3)];
	return writeVectorInsertMemory(code, insn, length, &insertions[0],
				       4, ll, 0x48 | rxb, dst, src, base,
				       disp_size, disp, tuple);
}

/* The caller checked the full EVEX prefix, opcode family and register ModR/M. */
static inline __attribute__((always_inline)) bool
writeEvexMaskRegisters(cs_struct *handle, const uint8_t *code, cs_insn *insn,
		       uint16_t *length)
{
	const unsigned flags = code[2], p2 = code[3], op = code[4];
	const unsigned ll = (p2 >> 5) & 3, w = flags >> 7, pp = flags & 3;
	const unsigned mask = p2 & 7;
	const bool test = (code[1] & 15) == 2, zero = (p2 & 0x80) != 0;
	if (ll == 3 || !(flags & 4) || (p2 & 0x10) ||
	    (test ? (pp != 1 && pp != 2) || zero || (code[1] & 0x90) != 0x90
		  : pp != 1 || !mask) ||
	    X86_OUTPUT_UNSUPPORTED(handle, false))
		return false;

	struct EvexMaskRecord {
		uint16_t id;
		char name[10];
	};
#define MASK_ROW(id, spelling) { X86_INS_##id, spelling }
	static const struct EvexMaskRecord logical[][2]
		__attribute__((section(".cs_x86_amd64_simd_miss_rodata"))) = {
		{ MASK_ROW(VPANDD, "vpandd"), MASK_ROW(VPANDQ, "vpandq") },
		{ MASK_ROW(VPANDND, "vpandnd"), MASK_ROW(VPANDNQ, "vpandnq") },
		{ MASK_ROW(VPORD, "vpord"), MASK_ROW(VPORQ, "vporq") },
		{ MASK_ROW(VPXORD, "vpxord"), MASK_ROW(VPXORQ, "vpxorq") },
	};
	static const struct EvexMaskRecord tests[][2]
		__attribute__((section(".cs_x86_amd64_simd_miss_rodata"))) = {
		{ MASK_ROW(VPTESTMB, "vptestmb"), MASK_ROW(VPTESTMW, "vptestmw") },
		{ MASK_ROW(VPTESTMD, "vptestmd"), MASK_ROW(VPTESTMQ, "vptestmq") },
		{ MASK_ROW(VPTESTNMB, "vptestnmb"), MASK_ROW(VPTESTNMW, "vptestnmw") },
		{ MASK_ROW(VPTESTNMD, "vptestnmd"), MASK_ROW(VPTESTNMQ, "vptestnmq") },
	};
#undef MASK_ROW
	const struct EvexMaskRecord *row = test ?
		&tests[2 * (pp == 2) + (op & 1)][w] :
		&logical[((op >> 4) & 2) | ((op >> 2) & 1)][w];
	const unsigned rxb = (~(unsigned)code[1] >> 5) & 7, mr = code[5];
	const unsigned lo_dst = (mr >> 3) & 7;
	const unsigned dst = lo_dst | ((rxb & 4) << 1) | (~(unsigned)code[1] & 16);
	const unsigned src = ((~flags >> 3) & 15) | ((~p2 & 8) << 1);
	const unsigned rm = (mr & 7) | ((rxb & 3) << 3);

	insn->id = row->id;
	*length = insn->size = 6;
	memcpy(insn->bytes, code, 4);
	memcpy(insn->bytes + 4, code + 4, 2);
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	memcpy(insn->mnemonic, row->name, sizeof(row->name));
	memset(insn->op_str, 0, sizeof(insn->op_str));
	char *out = insn->op_str;
	if (test) {
		out[0] = 'k';
		out[1] = (char)('0' + lo_dst);
		out += 2;
	} else {
		out = writeVectorRegister(out, ll, dst);
	}
	if (mask) {
		const uint32_t prefix = UINT32_C(0x306b7b20) + (mask << 24);
		memcpy(out, &prefix, sizeof(prefix));
		out[4] = '}';
		out += 5;
		if (zero) {
			memcpy(out, " {z}", 4);
			out += 4;
		}
	}
	memcpy(out, ", ", 2);
	out = writeVectorRegister(out + 2, ll, src);
	memcpy(out, ", ", 2);
	writeVectorRegister(out + 2, ll, rm);

	if (insn->detail) {
		cs_detail *d = insn->detail;
		memset(d, 0, offsetof(cs_detail, x86) + sizeof(cs_x86));
		if (!test) {
			d->groups[0] = X86_GRP_AVX512;
			d->groups[1] = ll != 2 ? X86_GRP_VLX : 0;
			d->groups_count = 1 + (ll != 2);
		} else if (!mask && (op & 1) && ll == 2) {
			d->groups[0] = pp == 1 ? X86_GRP_AVX512 : X86_GRP_CDI;
			d->groups_count = 1;
		}
		cs_x86 *x = &d->x86;
		memcpy(x->opcode, code, 4);
		x->addr_size = 8;
		x->rex = (uint8_t)(0x40 | (w << 3) | rxb);
		x->modrm = (uint8_t)mr;
		x->encoding.modrm_offset = 5;
		x->op_count = 3 + (mask != 0);
		static const x86_reg banks[] = { X86_REG_XMM0, X86_REG_YMM0, X86_REG_ZMM0 };
		const x86_reg bank = banks[ll];
		const unsigned vector_size = 16u << ll;
		const unsigned elements = vector_size >> (w + 2 * (op & 1));
		const unsigned mask_size = test ? (elements + 7) / 8 : 1 + (!w && ll == 2);
		cs_x86_op *operand = x->operands;
		operand->type = X86_OP_REG;
		operand->reg = test ? (x86_reg)(X86_REG_K0 + lo_dst) : (x86_reg)(bank + dst);
		operand->size = (uint8_t)(test ? mask_size : vector_size);
		operand->access = !test && !zero ? CS_AC_READ_WRITE : CS_AC_WRITE;
		++operand;
		if (mask) {
			operand->type = X86_OP_REG;
			operand->reg = (x86_reg)(X86_REG_K0 + mask);
			operand->size = (uint8_t)mask_size;
			operand->access = CS_AC_READ;
			operand->avx_zero_opmask = zero;
			++operand;
		}
		operand[0].type = operand[1].type = X86_OP_REG;
		operand[0].reg = (x86_reg)(bank + src);
		operand[1].reg = (x86_reg)(bank + rm);
		operand[0].size = operand[1].size = (uint8_t)vector_size;
		operand[0].access = operand[1].access = CS_AC_READ;
	}
	return true;
}

/* The miss dispatcher checked the packed opcode and shortest extent.
 * Legacy packed comparisons accept eight aliases and keep a two-operand
 * read/modify/write destination. Encodings with additional prefixes use
 * the canonical decoder, as do explicit immediate and memory-SIB forms. */
static __attribute__((noinline, section(".cs_x86_amd64_legacy_compare_text"))) bool
writeLatePackedOutput(cs_struct *handle, const uint8_t *code, size_t size,
		     cs_insn *insn, uint16_t *length)
{
	if (code[0] == 0x62) {
		if (code[5] < 0xc0)
			return writeEvexInsertMemory(handle, code, size, insn, length);
		return writeEvexMaskRegisters(handle, code, insn, length);
	}
	if ((code[0] & 0xfe) == 0xc4)
		return writeVexPackedRegisters(handle, code, size, code[0] == 0xc5 ? 2 : 3,
					      insn, length);

	const bool packed_double = code[0] == 0x66;
	const unsigned lead = packed_double;
	const uint8_t rex = (code[lead] & 0xf0) == 0x40 ? code[lead] : 0;
	const unsigned opcode = lead + (rex != 0);
	const unsigned header = opcode + 3;
	const uint8_t modrm = code[header - 1];
	if (code[opcode + 1] == 0x50)
		return writeMoveMask64(handle, code, insn, length, packed_double, header, rex);
	const unsigned mod = modrm >> 6, rm = modrm & 7;
	const bool memory = mod != 3, rip = !mod && rm == 5;
	if (memory && rm == 4)
		return false;
	const unsigned disp_size = mod == 2 || rip ? 4 : memory ? mod : 0;
	const unsigned imm = header + disp_size;
	if (size <= imm || code[imm] >= 8 || X86_OUTPUT_UNSUPPORTED(handle, false))
		return false;

	const unsigned predicate = code[imm];
	const struct VectorOutputRow *row = &vex_compare[packed_double][predicate].output;
	const unsigned dst = ((modrm >> 3) & 7) | ((rex & 4) << 1);
	const unsigned src = rm | ((rex & 1) << 3);
	const int32_t disp = disp_size == 4 ? X86_readDisp32(code + header) :
			     disp_size == 1 ? (int8_t)code[header] : 0;
	const struct X86SimpleRegister *base = &x86_simple_registers[3][src];

	insn->id = packed_double ? X86_INS_CMPPD : X86_INS_CMPPS;
	*length = insn->size = (uint16_t)(imm + 1);
	memcpy(insn->bytes, code, insn->size);
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	/* The two spellings have a shared predicate table and differ by a
	 * leading 'v'. Every admitted mnemonic fits in the fixed field. */
	memcpy(insn->mnemonic, row->mnemonic + 1, sizeof(row->mnemonic) - 1);
	memset(insn->op_str, 0, sizeof(insn->op_str));
	char *out = writeVectorRegister(insn->op_str, 0, dst);
	if (!memory) {
		memcpy(out, ", ", 2);
		writeVectorRegister(out + 2, 0, src);
	} else {
		memcpy(out, ", xmmword ptr [", 15);
		out += 15;
		const char *name = rip ? "rip" : base->name;
		const unsigned name_size = rip ? 3 : base->length;
		memcpy(out, name, name_size);
		out = X86_writeCommonDisplacement(out + name_size, disp);
		*out = ']';
	}

	if (insn->detail) {
		cs_detail *detail = insn->detail;
		memset(detail, 0, offsetof(cs_detail, x86) + sizeof(cs_x86));
		detail->groups[0] = packed_double ? X86_GRP_SSE2 : X86_GRP_SSE1;
		detail->groups_count = 1;
		cs_x86 *x86 = &detail->x86;
		x86->prefix[2] = packed_double ? 0x66 : 0;
		x86->opcode[0] = 0x0f;
		x86->opcode[1] = 0xc2;
		x86->rex = rex;
		x86->addr_size = 8;
		x86->modrm = modrm;
		x86->encoding.modrm_offset = (uint8_t)(header - 1);
		x86->encoding.imm_offset = (uint8_t)imm;
		x86->encoding.imm_size = 1;
		x86->sse_cc = (x86_sse_cc)(X86_SSE_CC_EQ + predicate);
		x86->op_count = 2;
		cs_x86_op *out = &x86->operands[0];
		out->type = X86_OP_REG;
		out->reg = (x86_reg)(X86_REG_XMM0 + dst);
		out->size = 16;
		out->access = CS_AC_READ_WRITE;
		cs_x86_op *in = &x86->operands[1];
		in->size = 16;
		in->access = CS_AC_READ;
		if (memory) {
			in->type = X86_OP_MEM;
			in->mem.base = rip ? X86_REG_RIP : (x86_reg)base->reg;
			in->mem.scale = 1;
			in->mem.disp = x86->disp = disp;
			if (disp_size) {
				x86->encoding.disp_size = (uint8_t)disp_size;
				x86->encoding.disp_offset = (uint8_t)header;
			}
		} else {
			in->type = X86_OP_REG;
			in->reg = (x86_reg)(X86_REG_XMM0 + src);
		}
	}
	return true;
}

#ifndef X86_MIXED_PUBLIC_ITER_ROUTE
__asm__(".pushsection .cs_x86_scalar64_register_reserve,\"ax\",@progbits\n"
	".p2align 4\n"
	".fill 4476, 1, 0x90\n"
	".popsection");
#endif

__asm__(".pushsection .cs_x86_amd64_legacy_compare_text,\"ax\",@progbits\n"
	".subsection 1\n"
	".fill 331, 1, 0x90\n"
	".popsection");

#ifdef X86_MIXED_PUBLIC_ITER_ROUTE
#define X86_LEGACY_PACKED_MEMORY
#define X86_LEGACY_INDEXED_MEMORY
#define X86_SCALAR_TRANSFER64
#include "X86PackedMemoryOutput.h"
#undef X86_SCALAR_TRANSFER64
#undef X86_LEGACY_INDEXED_MEMORY
#undef X86_LEGACY_PACKED_MEMORY

#include "X86EvexTransfer.h"

/* The vector register and its memory tuple can have different widths.
 * Only EVEX scales a signed byte displacement by the memory width. */
#define TRANSFER(id_, name_, group_, width_, element_, store_) \
	{ X86_INS_##id_, name_, group_, width_, element_, store_ }
/* The mixed reader links these immutable descriptors after the
 * existing AT&T rows rather than keeping an unused reservation. */
#define SHARED_ROWS __attribute__((section(".cs_x86_amd64_transfer_rows")))
#define TRANSFER_ROWS __attribute__((section(".cs_x86_amd64_vex_rows")))
static const struct X86TransferOutput half_moves[]
	__attribute__((section(".cs_x86_amd64_scalar_rows"))) = {
		TRANSFER(MOVLPS, "movlps", X86_GRP_SSE1, 16, 8, false),
		TRANSFER(MOVLPS, "movlps", X86_GRP_SSE1, 16, 8, true),
		TRANSFER(MOVHPS, "movhps", X86_GRP_SSE1, 16, 8, false),
		TRANSFER(MOVHPS, "movhps", X86_GRP_SSE1, 16, 8, true),
	};
static const struct X86TransferOutput scalar_moves[] TRANSFER_ROWS = {
	TRANSFER(VMOVSS, "vmovss", X86_GRP_AVX, 16, 4, false),
	TRANSFER(VMOVSD, "vmovsd", X86_GRP_AVX, 16, 8, false),
	TRANSFER(VMOVSS, "vmovss", X86_GRP_AVX, 16, 4, true),
	TRANSFER(VMOVSD, "vmovsd", X86_GRP_AVX, 16, 8, true),
};
#define DUP_PAIR(id, name, tuple) \
	TRANSFER(id, name, X86_GRP_AVX, 16, tuple, false), \
		TRANSFER(id, name, X86_GRP_AVX, 32, 32, false)
static const struct X86TransferOutput vex_duplicates[] SHARED_ROWS = {
	DUP_PAIR(VMOVDDUP, "vmovddup", 8),
	DUP_PAIR(VMOVSLDUP, "vmovsldup", 16),
	DUP_PAIR(VMOVSHDUP, "vmovshdup", 16),
};
#undef DUP_PAIR
static const struct X86TransferOutput scalar_broadcasts[] TRANSFER_ROWS = {
	TRANSFER(VBROADCASTSS, "vbroadcastss", X86_GRP_AVX, 16, 4, false),
	TRANSFER(VBROADCASTSS, "vbroadcastss", X86_GRP_AVX, 32, 4, false),
	TRANSFER(VBROADCASTSD, "vbroadcastsd", X86_GRP_AVX, 32, 8, false),
	TRANSFER(VBROADCASTF128, "vbroadcastf128", X86_GRP_AVX, 32, 16, false),
};
#define MOVE_PAIR(op, spelling, size) \
	TRANSFER(op, spelling, X86_GRP_AVX, size, size, false), \
		TRANSFER(op, spelling, X86_GRP_AVX, size, size, true)
static const struct X86TransferOutput packed_moves[] SHARED_ROWS = {
	MOVE_PAIR(VMOVUPS, "vmovups", 16),
	MOVE_PAIR(VMOVUPD, "vmovupd", 16),
	MOVE_PAIR(VMOVUPS, "vmovups", 32),
	MOVE_PAIR(VMOVUPD, "vmovupd", 32),
};
#undef MOVE_PAIR
#define MASK_PAIR(op, spelling, size) \
	TRANSFER(op, spelling, X86_GRP_AVX512, size, size, false), \
		TRANSFER(op, spelling, X86_GRP_AVX512, size, size, true)
static const struct X86TransferOutput masked_moves[] SHARED_ROWS = {
	MASK_PAIR(VMOVUPS, "vmovups", 16), MASK_PAIR(VMOVUPD, "vmovupd", 16),
	MASK_PAIR(VMOVUPS, "vmovups", 32), MASK_PAIR(VMOVUPD, "vmovupd", 32),
	MASK_PAIR(VMOVUPS, "vmovups", 64), MASK_PAIR(VMOVUPD, "vmovupd", 64),
};
#undef MASK_PAIR
/* Only the single-precision scalar broadcast admits XMM. The other
 * three families each have consecutive YMM and ZMM records. */
static const struct X86TransferOutput evex_broadcasts[] TRANSFER_ROWS = {
	TRANSFER(VBROADCASTSS, "vbroadcastss", X86_GRP_VLX, 16, 4, false),
	TRANSFER(VBROADCASTSS, "vbroadcastss", X86_GRP_VLX, 32, 4, false),
	TRANSFER(VBROADCASTSS, "vbroadcastss", X86_GRP_AVX512, 64, 4, false),
	TRANSFER(VBROADCASTSD, "vbroadcastsd", X86_GRP_VLX, 32, 8, false),
	TRANSFER(VBROADCASTSD, "vbroadcastsd", X86_GRP_AVX512, 64, 8, false),
	TRANSFER(VBROADCASTF32X4, "vbroadcastf32x4", 0, 32, 16, false),
	TRANSFER(VBROADCASTF32X4, "vbroadcastf32x4", 0, 64, 16, false),
	TRANSFER(VBROADCASTF64X2, "vbroadcastf64x2", 0, 32, 16, false),
	TRANSFER(VBROADCASTF64X2, "vbroadcastf64x2", 0, 64, 16, false),
};
#define DUP_LOAD(id, name, narrow) \
	{ TRANSFER(id, name, 0, 16, narrow, false), \
	  TRANSFER(id, name, 0, 32, 32, false), \
	  TRANSFER(id, name, X86_GRP_AVX512, 64, 64, false) }
static const struct X86TransferOutput evex_duplicates[][3] SHARED_ROWS = {
	DUP_LOAD(VMOVDDUP, "vmovddup", 8),
	DUP_LOAD(VMOVSLDUP, "vmovsldup", 16),
	DUP_LOAD(VMOVSHDUP, "vmovshdup", 16),
};
#undef DUP_LOAD
/* Unmasked EVEX.512 arithmetic has one explicit source in vvvv/V'.
 * Scalar broadcast changes the memory tuple, not the vector width. */
#define ARITH_PAIR(op, name) \
	TRANSFER(op##PS, name "ps", 0, 64, 64, false), \
		TRANSFER(op##PD, name "pd", 0, 64, 64, false)
static const struct X86TransferOutput fused_memory[] SHARED_ROWS = {
	ARITH_PAIR(VFMADDSUB213, "vfmaddsub213"),
	ARITH_PAIR(VFMSUBADD213, "vfmsubadd213"),
	ARITH_PAIR(VFMADD213, "vfmadd213"),
	ARITH_PAIR(VFMADD231, "vfmadd231"),
};
#undef ARITH_PAIR
/* The L bit supplies both widths for permutes. An insertion or
 * extraction instead uses a 16-byte memory tuple and requires L=1. */
static const struct X86TransferOutput vex_lanes[] TRANSFER_ROWS = {
	TRANSFER(VPERMILPS, "vpermilps", X86_GRP_AVX, 0, 0, false),
	TRANSFER(VPERMILPD, "vpermilpd", X86_GRP_AVX, 0, 0, false),
	TRANSFER(VINSERTF128, "vinsertf128", X86_GRP_AVX, 32, 16, false),
	TRANSFER(VEXTRACTF128, "vextractf128", X86_GRP_AVX, 32, 16, true),
};
#undef SHARED_ROWS
#undef TRANSFER_ROWS
#undef TRANSFER

/* The caller checked the extent through a memory ModR/M, as well as
 * live Intel output options. Restrict this path to the canonical forms. */
CAPSTONE_INTERNAL
__attribute__((noinline, nouwtable, section(".cs_x86_amd64_transfer_text"))) bool
X86_writeScalarTransfer64(const uint8_t *code, size_t size, unsigned prefix,
			  cs_insn *insn, uint16_t *length)
{
	/* No vector prefix denotes a checked 0F 12/13/16/17 memory form.
	 * Include the escape and optional REX in the ModR/M offset. */
	const bool legacy = prefix == 0;
	if (legacy)
		prefix = 1 + (code[0] != 0x0f);
	const unsigned op = code[prefix];
	const unsigned rxb = (~(unsigned)code[1] >> 5) & (prefix == 2 ? 4 : 7);
	const struct X86TransferOutput *entry;
	unsigned ll, rex = 0x40 | rxb;
	if (legacy) {
		rex = prefix == 2 ? code[0] : 0;
		entry = &half_moves[((op & 4) >> 1) | (op & 1)];
	} else if (prefix == 4 && op >= 0xa6) {
		/* Admitted by X86_writeAdmittedVector64: map 0F38, unmasked ZMM,
		 * opcode A6/A7/A8/B8, complete memory ModR/M. */
		const unsigned kind = op == 0xb8 ? 3 : op - 0xa6;
		rex |= (code[2] >> 7) << 3;
		entry = &fused_memory[2 * kind + (code[2] >> 7)];
	} else if (prefix == 4) {
		const bool masked = (code[3] & 7) != 0;
		const unsigned id = masked ? X86_maskedMoveID(code) :
					     X86_evexTransferID(code);
		if (!id)
			return false;
		ll = (code[3] >> 5) & 3;
		rex |= (code[2] >> 7) << 3;
		if (masked) {
			entry = &masked_moves[4 * ll + 2 * (code[2] >> 7) +
					      (op & 1)];
		} else if ((code[1] & 15) == 2) {
			const unsigned kind = op - 0x18u +
					      (id == X86_INS_VBROADCASTF64X2);
			entry = &evex_broadcasts[2 * kind + ll];
		} else {
			const unsigned kind = id == X86_INS_VMOVDDUP ? 0 :
					      id == X86_INS_VMOVSLDUP ? 1 : 2;
			entry = &evex_duplicates[kind][ll];
		}
	} else {
		const unsigned flags = code[prefix - 1] &
				       (prefix == 2 ? 0x7f : 0xff);
		const unsigned map = prefix == 2 ? 1 : code[1] & 31;
		ll = (flags >> 2) & 1;
		if (map == 2) {
			const unsigned kind = op - 0x18u;
			if (kind > 2 || (flags & 0xfb) != 0x79 || (kind && !ll))
				return false;
			entry = &scalar_broadcasts[kind + ll];
		} else if (map == 1 && (op & 0xfe) == 0x10 &&
			   (flags & 0xfa) == 0x78) {
			entry = &packed_moves[4 * ll + 2 * (flags & 1) +
					      (op & 1)];
		} else if (map == 1 && (op & 0xfb) == 0x12) {
			/* Only F3 has a high duplicate; F2 0F 16 is not a duplicate. */
			const unsigned key = flags & 0xfb;
			if (key != 0x7a && !(key == 0x7b && op == 0x12))
				return false;
			const unsigned kind = key == 0x7b ? 0 :
					      op == 0x12  ? 1 :
							    2;
			entry = &vex_duplicates[2 * kind + ll];
		} else {
			if (map != 1 || (flags & 0xfe) != 0x7a ||
			    (op & 0xfe) != 0x10)
				return false;
			entry = &scalar_moves[2 * (op & 1) + (flags & 1)];
		}
	}
	return writePackedMemory(code, insn, length, entry, (uint8_t)rex, false,
				 prefix + 2, size, !legacy);
}

/* The caller checked map 0F3A or 0F38, three VEX bytes and a
 * complete memory ModR/M. Only INSERT and FMA consume vvvv. */
CAPSTONE_INTERNAL __attribute__((noinline, nouwtable,
				 section(".cs_x86_amd64_vex_text"))) bool
X86_writeVexLaneMemory64(const uint8_t *code, size_t size, cs_insn *insn,
			 uint16_t *length)
{
	const unsigned op = code[3], flags = code[2], map = code[1] & 31;
	const unsigned rex = 0x40 | ((~(unsigned)code[1] >> 5) & 7) |
			     ((flags >> 7) << 3);
	const struct X86TransferOutput *row;
	if (map == 2) {
		if ((flags & 3) != 1 || (op & 0xfe) != 0xa6)
			return false;
		row = &fused_memory[2 * (op & 1) + (flags >> 7)];
	} else if ((op & 0xfe) == 4 && (flags & 0xfb) == 0x79) {
		row = &vex_lanes[op & 1];
	} else if ((op == 0x18 && (flags & 0x87) == 5) ||
		   (op == 0x19 && flags == 0x7d)) {
		row = &vex_lanes[2 + (op & 1)];
	} else {
		return false;
	}
	return writePackedMemory(code, insn, length, row, (uint8_t)rex, true, 5,
				 size, true);
}
#endif
