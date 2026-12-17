/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#ifdef CAPSTONE_HAS_X86
#include "../../cs_priv.h"
#if !defined(CAPSTONE_DIET) && !defined(CAPSTONE_X86_REDUCE)
#if defined(__ELF__) && defined(__clang__)
#pragma clang section text = ".cs_x86_att_evex_text" rodata = \
	".cs_x86_att_evex_rodata"
#endif
#include "X86OutputOptions.h"
#include "X86SimpleOutput.h"
#include "X86VectorRegisterWriter.h"
#include "X86VectorImmediate.h"
#include "X86UnsignedImmediate.h"
#include "X86GenSimpleOutput.inc"
#include "X86ATT64OutputPlan.h"

#include "X86GenATT64Output.inc"

#define X86_EVEX_MEMORY_DATA
#define X86_EVEX_ATT_MEMORY
#define X86_EVEX_MEMORY_LOCAL_ROWS
#include "X86EvexMemoryRecord.h"
#undef X86_EVEX_MEMORY_LOCAL_ROWS
#undef X86_EVEX_ATT_MEMORY
#undef X86_EVEX_MEMORY_DATA

#if defined(__ELF__) && defined(__clang__)
#define X86_EVEX_MEMORY_DATA __attribute__((section(".cs_x86_att_evex_broadcast_rodata")))
#else
#define X86_EVEX_MEMORY_DATA
#endif
#define X86_EVEX_ATT_MEMORY
#define X86_EVEX_ATT_BROADCAST_MEMORY
#include "X86EvexMemoryRecord.h"
#undef X86_EVEX_ATT_BROADCAST_MEMORY
#undef X86_EVEX_ATT_MEMORY
#undef X86_EVEX_MEMORY_DATA


static inline __attribute__((always_inline)) bool
writeATTVectorRecord(const uint8_t *code, cs_insn *insn,
				      uint16_t *length,
				      const struct VectorOutputRow *row,
				      unsigned prefix, unsigned width, unsigned rex,
				      const unsigned *regs, unsigned count,
				      unsigned rounding, bool pair_imm8)
{
	const unsigned end = prefix + 2;
	const unsigned imm = pair_imm8 ? 1 : row->immediate;
	const unsigned extent = end + imm;
	insn->id = row->id;
	*length = insn->size = (uint16_t)extent;
	memcpy(insn->bytes, code, extent);
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	memcpy(insn->mnemonic, row->mnemonic, sizeof(row->mnemonic));
	memset(insn->op_str, 0, sizeof(insn->op_str));

	char *out = insn->op_str;
	if (rounding < 4) {
		static const char modifiers[][10] = {
			"{rn-sae}, ", "{rd-sae}, ", "{ru-sae}, ", "{rz-sae}, "
		};
		memcpy(out, modifiers[rounding], sizeof(modifiers[0]));
		out += sizeof(modifiers[0]);
	}
	if (imm) {
		*out++ = '$';
		out = pair_imm8 ? writeVectorImmediateByte(out, code[end]) :
				  writeUnsignedImmediate(out, code[end]);
		memcpy(out, ", ", 2);
		out += 2;
	}
	for (unsigned i = count; i > 0; --i) {
		*out++ = '%';
		out = writeVectorRegister(out, width, regs[i - 1]);
		if (i > 1) {
			memcpy(out, ", ", 2);
			out += 2;
		}
	}
	if (insn->detail) {
		cs_detail *d = insn->detail;
		memset(d, 0, offsetof(cs_detail, x86) + sizeof(cs_x86));
		d->groups_count = row->group_count;
		memcpy(d->groups, row->groups, sizeof(row->groups));
		cs_x86 *x86 = &d->x86;
		memcpy(x86->opcode, code, prefix);
		x86->addr_size = 8;
		x86->rex = (uint8_t)rex;
		x86->modrm = code[prefix + 1];
		x86->encoding.modrm_offset = (uint8_t)(prefix + 1);
		if (rounding < 4) {
			static const x86_avx_rm modes[] = {
				X86_AVX_RM_RN, X86_AVX_RM_RD, X86_AVX_RM_RU, X86_AVX_RM_RZ
			};
			x86->avx_sae = true;
			x86->avx_rm = modes[rounding];
		}
		x86->op_count = (uint8_t)(count + imm);
		if (imm) {
			x86->encoding.imm_offset = (uint8_t)end;
			x86->encoding.imm_size = 1;
			x86->operands[0].type = X86_OP_IMM;
			x86->operands[0].imm = code[end];
			x86->operands[0].size = 1;
			x86->operands[0].access = (cs_ac_type)row->access[count];
		}
		static const x86_reg bases[] = { X86_REG_XMM0, X86_REG_YMM0, X86_REG_ZMM0 };
		for (unsigned i = 0; i < count; ++i) {
			const unsigned src = count - 1 - i;
			cs_x86_op *operand = &x86->operands[i + imm];
			operand->type = X86_OP_REG;
			operand->reg = (x86_reg)(bases[width] + regs[src]);
			operand->size = (uint8_t)(16u << width);
			operand->access = (cs_ac_type)row->access[src];
		}
	}
	return true;
}

static inline __attribute__((always_inline)) bool
writeATTVectorRegisters(const uint8_t *code, cs_insn *insn,
				      uint16_t *length,
				      const struct VectorOutputRow *row,
				      unsigned prefix, unsigned width, unsigned rex,
				      const unsigned *regs, unsigned count,
				      unsigned rounding)
{
	return writeATTVectorRecord(code, insn, length, row, prefix, width, rex,
				    regs, count, rounding, false);
}

/* Both VPERMIL and packed shifts have two registers and a mandatory
 * unsigned byte. The extent and detail operand order are fixed. */
static inline __attribute__((always_inline)) bool
writeATTVectorPairImm8(const uint8_t *code, cs_insn *insn, uint16_t *length,
		       const struct VectorOutputRow *row, unsigned prefix,
		       unsigned width, unsigned rex, const unsigned *regs)
{
	return writeATTVectorRecord(code, insn, length, row, prefix, width, rex,
				    regs, 2, 4, true);
}

#if defined(__ELF__) && defined(__clang__)
#define X86_ATT_SIMD_MEMORY __attribute__((noinline, section(".cs_x86_att_simd_text")))
#pragma clang section rodata = ".cs_x86_att_simd_rodata"
#else
#define X86_ATT_SIMD_MEMORY
#endif
#include "X86RoundedRegisterPlan.h"
#include "X86ATTVexTransfer.h"
#if defined(__ELF__) && defined(__clang__)
#pragma clang section rodata = ".cs_x86_att_evex_rodata"
#endif

#include "X86ATT64Options.h"

/* The caller checked EVEX.b, six bytes and register addressing. */
X86_ATT_SIMD_MEMORY
static bool writeATTRoundedRegisters(cs_struct *handle, const uint8_t *code,
				     cs_insn *insn, uint16_t *length)
{
	const unsigned row = X86_roundedRegisterRow(code);
	if (!row || X86_ATT64_UNSUPPORTED(handle, insn))
		return false;
	const unsigned flags = code[2], rxb = (~(unsigned)code[1] >> 5) & 7;
	const unsigned regs[] = {
		((code[5] >> 3) & 7) | ((rxb & 4) << 1) | (~(unsigned)code[1] & 16),
		((~flags >> 3) & 15) | ((~(unsigned)code[3] & 8) << 1),
		(code[5] & 7) | ((rxb & 3) << 3),
	};
	return writeATTVectorRegisters(code, insn, length,
					&evex_rounded_rows[row], 4, 2,
					0x40 | ((flags >> 4) & 8) | rxb,
					regs, 3, code[3] >> 5);
}

#define X86_PLAIN_EVEX_ATT
#define X86_PLAIN_EVEX_UNSUPPORTED X86_ATT64_UNSUPPORTED
#include "X86PlainEvexRegisterImpl.h"
#undef X86_PLAIN_EVEX_UNSUPPORTED
#undef X86_PLAIN_EVEX_ATT
#undef X86_ATT_SIMD_MEMORY

static bool writeATTMoveMemory64(cs_struct *handle, const uint8_t *code,
				 size_t size, cs_insn *insn, uint16_t *length,
				 uint8_t rex, unsigned cls, uint8_t opcode,
				 uint8_t modrm)
{
	const unsigned mod = modrm >> 6, rm = modrm & 7;
	const bool rip = mod == 0 && rm == 5, has_sib = rm == 4;
	const unsigned off = (rex != 0) + 2 + has_sib;
	const unsigned disp_size = mod == 2 || rip ? 4 : mod;
	const unsigned end = off + disp_size;
	if (size < end || X86_ATT64_UNSUPPORTED(handle, insn))
		return false;

	const unsigned sib = has_sib ? code[off - 1] : 0;
	const unsigned base_rm = has_sib ? sib & 7 : rm;
	const unsigned index_num = ((rex & 2) << 2) | ((sib >> 3) & 7);
	const bool index = has_sib && index_num != 4;
	const unsigned scale_bits = sib >> 6;
	/* Leave the no-base and pseudo-index encodings to the full decoder. */
	if (has_sib && ((!mod && base_rm == 5) || (!index && sib != 0x24)))
		return false;

	const int32_t disp = disp_size == 4 ? X86_readDisp32(code + off) :
			     disp_size == 1 ? (int8_t)code[off] :
					      0;
	const unsigned reg_num = ((rex & 4) << 1) | ((modrm >> 3) & 7);
	const struct X86SimpleRegister *regs =
		x86_simple_registers[(rex & 8) ? 3 : 2];
	const struct X86SimpleRegister *addr = x86_simple_registers[3];
	const struct X86SimpleRegister *base =
		&addr[((rex & 1) << 3) | base_rm];
	const struct X86SimpleRegister *reg = &regs[reg_num];
	const bool store = opcode == 0x89;
	const struct X86SimpleOutput *row =
		&att64_memory_rows[cls][(opcode - 0x89) >> 1];

	insn->id = row->id;
	*length = insn->size = (uint16_t)end;
	memcpy(insn->bytes, code, end);
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	memcpy(insn->mnemonic, row->mnemonic, sizeof(row->mnemonic));
	memset(insn->op_str, 0, sizeof(insn->op_str));
	char *out = insn->op_str;
	if (store) {
		out = writeATTRegister(out, reg);
		memcpy(out, ", ", 2);
		out += 2;
	}
	out = writeATTMemoryAddress(out, base, index ? &addr[index_num] : NULL,
				    scale_bits, rip, disp);
	if (!store) {
		memcpy(out, ", ", 2);
		writeATTRegister(out + 2, reg);
	}
	if (insn->detail) {
		X86_writeSimpleDetail(insn->detail, row, opcode, rex, modrm,
				      store ? reg->reg : 0,
				      store ? 0 : reg->reg);
		cs_x86 *x86 = &insn->detail->x86;
		cs_x86_op *memory = &x86->operands[store];
		memory->type = X86_OP_MEM;
		memory->mem.base = rip ? X86_REG_RIP : (x86_reg)base->reg;
		memory->mem.index = index ? (x86_reg)addr[index_num].reg :
					    X86_REG_INVALID;
		memory->mem.scale = 1u << scale_bits;
		memory->mem.disp = x86->disp = disp;
		if (disp_size) {
			x86->encoding.disp_offset = (uint8_t)off;
			x86->encoding.disp_size = (uint8_t)disp_size;
		}
		if (has_sib) {
			x86->sib = (uint8_t)sib;
			x86->sib_base = memory->mem.base;
			x86->sib_scale = (int8_t)memory->mem.scale;
			x86->sib_index = memory->mem.index;
		}
	}
	return true;
}

static bool writeATTScalar64(cs_struct *handle, const uint8_t *code,
			     size_t size, cs_insn *insn, uint16_t *length,
			     unsigned plan)
{
	unsigned opcode = code[0];
	const struct X86SimpleOutput *row;
	const bool escaped = plan == X86_ATT64_NEAR;
	if (escaped) {
		if (size < 6 || (code[1] & 0xf0) != 0x80)
			return false;
		opcode = code[1];
		row = &att64_near_branches[opcode & 15];
		plan = X86_ATT64_RELATIVE;
	} else {
		row = &att64_scalar_rows[plan & X86_ATT64_ROW];
	}
	const unsigned extent =
		row->imm_size ? row->imm_offset + row->imm_size : 1;
	if (size < extent || X86_ATT64_UNSUPPORTED(handle, insn))
		return false;

	insn->id = row->id;
	*length = insn->size = (uint16_t)extent;
	memcpy(insn->bytes, code, extent);
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	memcpy(insn->mnemonic, row->mnemonic, sizeof(row->mnemonic));
	memset(insn->op_str, 0, sizeof(insn->op_str));

	uint64_t immediate = 0;
	if (row->imm_size) {
		const uint8_t *bytes = code + row->imm_offset;
		const int64_t value =
			row->imm_size == 4 ?
				X86_readDisp32(bytes) :
			row->imm_size == 1 ?
				(int8_t)bytes[0] :
				(uint16_t)(bytes[0] | (unsigned)bytes[1] << 8);
		char *out = insn->op_str;
		if (plan & X86_ATT64_RELATIVE) {
			immediate = X86_relativeBranchTarget(
				handle->mode, insn->address, (uint16_t)extent,
				value, row->imm_size);
			writeUnsignedImmediate(out, immediate);
		} else {
			immediate = (uint64_t)value;
			*out++ = '$';
			if (value < 0)
				*out++ = '-';
			writeUnsignedImmediate(
				out, (uint64_t)(value < 0 ? -value : value));
		}
	} else {
		memcpy(insn->op_str, row->operands, sizeof(row->operands));
	}

	if (insn->detail) {
		X86_writeSimpleDetail(insn->detail, row, (uint8_t)opcode, 0, 0,
				      row->ops[0].reg, 0);
		cs_x86 *x86 = &insn->detail->x86;
		if (escaped) {
			x86->opcode[0] = 0x0f;
			x86->opcode[1] = (uint8_t)opcode;
		}
		if (row->imm_size) {
			x86->operands[0].type = X86_OP_IMM;
			x86->operands[0].imm = (int64_t)immediate;
		}
	}
	return true;
}

static bool tryATTPair64(cs_struct *handle, const uint8_t *code, size_t size,
			 cs_insn *insn, uint16_t *length, unsigned plan)
{
	const unsigned lead = plan == X86_ATT64_REX;
	if (size < lead + 2)
		return false;
	const uint8_t rex = lead ? code[0] : 0;
	const unsigned opcode = code[lead];
	const unsigned cls = lead + ((rex >> 3) & 1);
	if (lead)
		plan = att64_plans[cls][opcode];
	const uint8_t modrm = code[lead + 1];
	if (modrm < 0xc0) {
		if (plan & X86_ATT64_MEMORY)
			return writeATTMoveMemory64(handle, code, size, insn,
						    length, rex, cls,
						    (uint8_t)opcode, modrm);
		return false;
	}
	if (!(plan & X86_ATT64_PAIR) || X86_ATT64_UNSUPPORTED(handle, insn))
		return false;

	const struct X86SimpleOutput *row =
		&att64_pair_rows[plan & X86_ATT64_ROW];
	const unsigned width = (opcode & 1) ? ((rex & 8) ? 3 : 2) : lead;
	const unsigned reg = ((rex & 4) << 1) | ((modrm >> 3) & 7);
	const unsigned rm = ((rex & 1) << 3) | (modrm & 7);
	const bool reg_first = (plan & X86_ATT64_REG_FIRST) != 0;
	const struct X86SimpleRegister *names = x86_simple_registers[width];
	const struct X86SimpleRegister *first = &names[reg_first ? reg : rm];
	const struct X86SimpleRegister *second = &names[reg_first ? rm : reg];

	insn->id = row->id;
	*length = insn->size = (uint16_t)(lead + 2);
	insn->bytes[0] = code[0];
	insn->bytes[1] = code[1];
	if (lead)
		insn->bytes[2] = modrm;
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	memcpy(insn->mnemonic, row->mnemonic, sizeof(row->mnemonic));
	memset(insn->op_str, 0, sizeof(insn->op_str));
	char *out = writeATTRegister(insn->op_str, first);
	memcpy(out, ", ", 2);
	writeATTRegister(out + 2, second);
	if (insn->detail)
		X86_writeSimpleDetail(insn->detail, row, (uint8_t)opcode, rex,
				      modrm, first->reg, second->reg);
	return true;
}

static bool tryATT64Output(cs_struct *handle, const uint8_t *code, size_t size,
			   cs_insn *insn, uint16_t *length)
{
	const unsigned plan = att64_plans[0][code[0]];
	if (!plan)
		return false;
	if (plan & (X86_ATT64_PAIR | X86_ATT64_MEMORY | X86_ATT64_REX))
		return tryATTPair64(handle, code, size, insn, length, plan);
	if (plan & (X86_ATT64_SCALAR | X86_ATT64_NEAR))
		return writeATTScalar64(handle, code, size, insn, length, plan);
	if (plan == X86_ATT64_VEX)
		return !X86_ATT64_UNSUPPORTED(handle, insn) &&
		       writeATTVexOutput(code, size, insn, length);
	if (size < 6)
		return false;
	if (code[5] >= 0xc0)
		return tryATTEvexRegister(handle, code, size, insn, length);
	if (X86_ATT64_UNSUPPORTED(handle, insn))
		return false;
	return writeATTEvexMemory(code, size, insn, length,
				  x86_simple_registers[3]);
}

static CS_PRESERVE_MOST bool writeATT64OutputMiss(cs_struct *handle,
						const uint8_t *code, size_t size,
						cs_insn *insn, uint16_t *length,
						bool batch);

#define CS_DECODE_OUTPUT_MISS writeATT64OutputMiss
#define CS_DECODE_TRY_OUTPUT tryATT64Output
#include "../../cs_disasm_internal.h"
#include "X86AMD64ScalarMiss.h"

CAPSTONE_INTERNAL bool X86_disasmIterATT64(csh handle, const uint8_t **code,
					   size_t *size, uint64_t *address, cs_insn *insn)
{
	return cs_disasm_iter_core(handle, code, size, address, insn);
}
#if defined(__ELF__) && defined(__clang__)
#pragma clang section rodata = ".cs_x86_att_group1_rodata"
#endif
#include "X86GenATT64Group1.inc"

#if defined(__ELF__) && defined(__clang__)
__attribute__((noinline, section(".cs_x86_att_group1_text")))
#endif
static CS_PRESERVE_MOST bool writeATT64Group1Miss(cs_struct *handle,
						const uint8_t *code, size_t size,
						cs_insn *insn, uint16_t *length,
						bool batch)
{
	const unsigned lead = (code[0] & 0xf0) == 0x40;
	const unsigned extent = 3 + lead;
	if (size < extent || code[lead] != 0x83 || code[lead + 1] < 0xc0 ||
	    X86_ATT64_UNSUPPORTED(handle, insn)) {
#if defined(__clang__) && !defined(CAPSTONE_X86_PUBLIC_FIXED_RECORD)
		__attribute__((musttail))
#endif
		return cs_decode_full_insn(handle, code, size, insn, length, batch);
	}
	const unsigned rex = lead ? code[0] : 0;
	const unsigned modrm = code[lead + 1];
	const unsigned field = (modrm >> 3) & 7, rm = (modrm & 7) | ((rex & 1) << 3);
	const bool wide = rex & 8;
	const bool logical = field == 1 || field == 4 || field == 6;
	const struct X86SimpleOutput *row = &att64_group1_rows[lead + wide][field];
	const struct X86SimpleRegister *reg = &x86_simple_registers[2 + wide][rm];
	const int64_t value = (int8_t)code[extent - 1];
	const bool negative = value < 0 && !logical;
	const int64_t immediate = logical && !wide ? (uint32_t)value : value;

	insn->id = row->id;
	*length = insn->size = (uint16_t)extent;
	memcpy(insn->bytes, code, extent);
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	memcpy(insn->mnemonic, row->mnemonic, sizeof(row->mnemonic));
	memset(insn->op_str, 0, sizeof(insn->op_str));
	char *out = insn->op_str;
	*out++ = '$';
	if (negative)
		*out++ = '-';
	out = writeUnsignedImmediate(out, negative ? (uint64_t)-immediate : (uint64_t)immediate);
	memcpy(out, ", ", 2);
	writeATTRegister(out + 2, reg);
	if (insn->detail) {
		X86_writeSimpleDetail(insn->detail, row, 0x83, rex, modrm, 0, reg->reg);
		insn->detail->x86.operands[0].type = X86_OP_IMM;
		insn->detail->x86.operands[0].imm = immediate;
	}
	return true;
}

#if defined(__ELF__) && defined(__clang__)
#pragma clang section rodata = ".cs_x86_att_miss_rodata"
#endif

#include "X86GenATTVexPermute.inc"

#if defined(__ELF__) && defined(__clang__)
__attribute__((noinline, section(".cs_x86_att_miss_text")))
#endif
static bool writeATT64VexPermute(cs_struct *handle, const uint8_t *code,
				 cs_insn *insn, uint16_t *length)
{
	/* The caller checked the opcode and the six-byte extent. */
	const unsigned flags = code[2], modrm = code[4];
	if ((code[1] & 31) != 3 || (flags & 0xfb) != 0x79 || modrm < 0xc0 ||
	    X86_ATT64_UNSUPPORTED(handle, insn))
		return false;
	const unsigned width = (flags >> 2) & 1;
	const unsigned rxb = (~(unsigned)code[1] >> 5) & 7;
	const unsigned regs[] = {
		((modrm >> 3) & 7) | ((rxb & 4) << 1),
		(modrm & 7) | ((rxb & 1) << 3),
	};
	return writeATTVectorPairImm8(code, insn, length,
				       &att_vex_permute_rows[code[3] & 1],
				       3, width, 0x40 | rxb, regs);
}

enum X86ATT64MissKind {
	X86_ATT64_FULL_DECODE,
	X86_ATT64_IMMEDIATE_GROUP,
	X86_ATT64_REX_MISS,
	X86_ATT64_LEGACY_ESCAPE,
	X86_ATT64_LEGACY_PREFIX,
	X86_ATT64_EVEX_MISS,
	X86_ATT64_TEST_OR_INDIRECT,
	X86_ATT64_VZERO,
};

static const uint8_t att64_miss_kinds[256]
#if defined(__ELF__) && defined(__clang__)
	__attribute__((section(".cs_x86_scalar64_miss_rodata")))
#endif
	= {
	[0x0f] = X86_ATT64_LEGACY_ESCAPE,
	[0x40] = X86_ATT64_REX_MISS, [0x41] = X86_ATT64_REX_MISS,
	[0x42] = X86_ATT64_REX_MISS, [0x43] = X86_ATT64_REX_MISS,
	[0x44] = X86_ATT64_REX_MISS, [0x45] = X86_ATT64_REX_MISS,
	[0x46] = X86_ATT64_REX_MISS, [0x47] = X86_ATT64_REX_MISS,
	[0x48] = X86_ATT64_REX_MISS, [0x49] = X86_ATT64_REX_MISS,
	[0x4a] = X86_ATT64_REX_MISS, [0x4b] = X86_ATT64_REX_MISS,
	[0x4c] = X86_ATT64_REX_MISS, [0x4d] = X86_ATT64_REX_MISS,
	[0x4e] = X86_ATT64_REX_MISS, [0x4f] = X86_ATT64_REX_MISS,
	[0x62] = X86_ATT64_EVEX_MISS,
	[0x66] = X86_ATT64_LEGACY_PREFIX,
	[0x83] = X86_ATT64_IMMEDIATE_GROUP,
	[0xc5] = X86_ATT64_VZERO,
	[0xf2] = X86_ATT64_LEGACY_PREFIX,
	[0xf3] = X86_ATT64_LEGACY_PREFIX,
	[0xf6] = X86_ATT64_TEST_OR_INDIRECT,
	[0xff] = X86_ATT64_TEST_OR_INDIRECT,
};

#if defined(__ELF__) && defined(__clang__)
#pragma clang section rodata = ".cs_x86_att_legacy_vector_rodata"
#endif
#include "X86ATTLegacyVector64.h"

#include "X86EvexAdmission.h"

/* This reader is built only alongside both mixed Intel writers. */
extern CAPSTONE_INTERNAL const uint8_t X86_vex_shift_plans[3][8][4];
extern CAPSTONE_INTERNAL const uint8_t X86_evex_shift_plans[3][8][6];
extern CAPSTONE_INTERNAL const struct VectorOutputRow X86_vex_shift_rows[];
extern CAPSTONE_INTERNAL const struct VectorOutputRow X86_evex_shift_rows[];

/* The caller checked the VEX/EVEX prefix length, opcode and imm8 extent.
 * For 0F 71..73, ModR/M.reg selects the operation; vvvv is the destination,
 * not a third operand. Use the Intel generator's group and width plans. */
#if defined(__ELF__) && defined(__clang__)
__attribute__((noinline, nouwtable, section(".cs_x86_att64_shift_text")))
#endif
static bool writeATT64Shift(cs_struct *handle, const uint8_t *code,
			    unsigned prefix, cs_insn *insn, uint16_t *length)
{
	if (code[prefix + 1] < 0xc0)
		return false;
	const unsigned op = code[prefix] - 0x71;
	const unsigned modrm = code[prefix + 1], group = (modrm >> 3) & 7;
	const unsigned rxb = (~(unsigned)code[1] >> 5) & (prefix == 2 ? 4 : 7);
	const struct VectorOutputRow *row;
	unsigned regs[2], width, w;
	if (prefix == 4) {
		if ((code[1] & 0x9f) != 0x91 ||
		    X86_EVEX_REGISTER_PREFIX_REJECTS(code, prefix + 3))
			return false;
		width = code[3] >> 5;
		w = code[2] >> 7;
		const unsigned index = X86_evex_shift_plans[op][group][3 * w + width];
		if (!index)
			return false;
		row = &X86_evex_shift_rows[index - 1];
		regs[0] = ((~(unsigned)code[2] >> 3) & 15) |
			  ((~(unsigned)code[3] & 8) << 1);
		regs[1] = (modrm & 7) | ((rxb & 3) << 3);
	} else {
		const unsigned flags = code[prefix - 1];
		if ((flags & 3) != 1 || (prefix == 3 && (code[1] & 31) != 1))
			return false;
		width = (flags >> 2) & 1;
		w = prefix == 3 && (flags & 0x80);
		const unsigned index = X86_vex_shift_plans[op][group][2 * w + width];
		if (!index)
			return false;
		row = &X86_vex_shift_rows[index];
		regs[0] = (~flags >> 3) & 15;
		regs[1] = (modrm & 7) | ((rxb & 1) << 3);
	}
	if (X86_ATT64_UNSUPPORTED(handle, insn))
		return false;
	return writeATTVectorPairImm8(code, insn, length, row, prefix, width,
				       0x40 | (w << 3) | rxb, regs);
}

/* A single REX prefix does not change the 64-bit stack width. Its B bit
 * selects the upper register bank; all other metadata comes from the
 * canonical one-byte PUSH/POP row, including implicit stack accesses. */
#if defined(__ELF__) && defined(__clang__)
__attribute__((noinline, nouwtable, section(".cs_x86_att64_stack_text")))
#endif
static bool writeATT64RexStack(cs_struct *handle, const uint8_t *code,
			       cs_insn *insn, uint16_t *length)
{
	if (X86_ATT64_UNSUPPORTED(handle, insn))
		return false;
	const unsigned opcode = code[1];
	const unsigned plan = att64_plans[0][opcode];
	const struct X86SimpleOutput *row =
		&att64_scalar_rows[plan & X86_ATT64_ROW];
	const unsigned number = (opcode & 7) | ((code[0] & 1) << 3);
	const struct X86SimpleRegister *reg = &x86_simple_registers[3][number];
	insn->id = row->id;
	*length = insn->size = 2;
	memcpy(insn->bytes, code, 2);
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	memcpy(insn->mnemonic, row->mnemonic, sizeof(row->mnemonic));
	memset(insn->op_str, 0, sizeof(insn->op_str));
	writeATTRegister(insn->op_str, reg);
	if (insn->detail)
		X86_writeSimpleDetail(insn->detail, row, (uint8_t)opcode,
				      code[0], 0, reg->reg, 0);
	return true;
}

#if defined(__ELF__) && defined(__clang__)
#pragma clang section rodata = ".cs_x86_att_miss_rodata"
#endif

#if defined(__ELF__) && defined(__clang__)
__attribute__((noinline, section(".cs_x86_att_miss_text")))
#endif
static CS_PRESERVE_MOST bool writeATT64OutputMiss(cs_struct *handle,
						const uint8_t *code, size_t size,
						cs_insn *insn, uint16_t *length,
						bool batch)
{
	const unsigned opcode = code[0];
	unsigned prefix;
	/* The packed writer has already checked the VEX3 instruction. */
	if (opcode == 0xc4) {
		if (size >= 6 && (code[3] & 0xfe) == 4 &&
		    writeATT64VexPermute(handle, code, insn, length))
			return true;
		prefix = 3;
		goto vector;
	}
	const unsigned kind = att64_miss_kinds[opcode];
	if (kind == X86_ATT64_FULL_DECODE)
		goto fallback;
	unsigned escape;
	switch (kind) {
	case X86_ATT64_IMMEDIATE_GROUP:
#if defined(__clang__) && !defined(CAPSTONE_X86_PUBLIC_FIXED_RECORD)
		__attribute__((musttail))
#endif
		return writeATT64Group1Miss(handle, code, size, insn, length, batch);
	case X86_ATT64_REX_MISS:
		if (size >= 2 && (code[1] & 0xf0) == 0x50 &&
		    writeATT64RexStack(handle, code, insn, length))
			return true;
		if (size >= 2 && code[1] == 0x83) {
#if defined(__clang__) && !defined(CAPSTONE_X86_PUBLIC_FIXED_RECORD)
			__attribute__((musttail))
#endif
			return writeATT64Group1Miss(handle, code, size, insn, length, batch);
		}
		escape = 1;
		break;
	case X86_ATT64_LEGACY_ESCAPE:
		escape = 0;
		break;
	case X86_ATT64_LEGACY_PREFIX:
		if (size < 4)
			goto fallback;
		if (opcode == 0x66 && (code[1] == 0x2e || code[1] == 0x66))
			goto scalar;
		escape = 1 + ((code[1] & 0xf0) == 0x40);
		break;
	case X86_ATT64_EVEX_MISS:
		if (size >= 6 && (code[1] & 15) == 2 && code[5] < 0xc0 &&
		    !X86_ATT64_UNSUPPORTED(handle, insn) &&
		    writeATTEvexBroadcastMemory(code, size, insn, length, x86_simple_registers[3]))
			return true;
		prefix = 4;
		goto vector;
	case X86_ATT64_TEST_OR_INDIRECT:
		goto scalar;
	case X86_ATT64_VZERO:
		if (size >= 3 && (code[1] & 0xfb) == 0xf8 && code[2] == 0x77)
			goto scalar;
		prefix = 2;
		goto vector;
	default:
		goto fallback;
	}
	if (size >= escape + 3 && code[escape] == 0x0f) {
		if (writeATTLegacyVector64(handle, code, size, insn, length,
					   escape, kind == X86_ATT64_LEGACY_PREFIX))
			return true;
		const unsigned escaped_opcode = code[escape + 1];
		if (escaped_opcode == 0x1f &&
		    (escape == 0 || (escape == 1 && opcode == 0x66)))
			goto scalar;
		if (kind != X86_ATT64_LEGACY_PREFIX &&
		    ((escaped_opcode & 0xf0) == 0x40 || escaped_opcode == 0xa3) &&
		    code[escape + 2] >= 0xc0)
			goto scalar;
	}
	goto fallback;

vector:
	/* Do not call the group writer for unrelated vector misses. */
	if (size >= prefix + 3 && code[prefix] - 0x71u <= 2 &&
	    writeATT64Shift(handle, code, prefix, insn, length))
		return true;
fallback: {
#if defined(__clang__) && !defined(CAPSTONE_X86_PUBLIC_FIXED_RECORD)
	__attribute__((musttail))
#endif
	return cs_decode_full_insn(handle, code, size, insn, length, batch);
}
scalar: {
#if defined(__clang__) && !defined(CAPSTONE_X86_PUBLIC_FIXED_RECORD)
	__attribute__((musttail))
#endif
	return X86_decodeATT64ScalarMiss(handle, code, size, insn, length, batch);
}
}

#endif
#endif
