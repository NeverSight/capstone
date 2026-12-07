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
#include "X86UnsignedImmediate.h"
#include "X86GenATT64Scalar.inc"

static bool writeATTPlainEvexRegister(const uint8_t *code, cs_insn *insn,
				      uint16_t *length,
				      const struct VectorOutputRow *row,
				      unsigned width, unsigned rex,
				      const unsigned *regs, unsigned count)
{
	const unsigned extent = 6 + row->immediate;
	insn->id = row->id;
	*length = insn->size = (uint16_t)extent;
	memcpy(insn->bytes, code, extent);
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	memcpy(insn->mnemonic, row->mnemonic, sizeof(row->mnemonic));
	memset(insn->op_str, 0, sizeof(insn->op_str));

	char *out = insn->op_str;
	if (row->immediate) {
		*out++ = '$';
		out = writeUnsignedImmediate(out, code[6]);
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
		memcpy(x86->opcode, code, sizeof(x86->opcode));
		x86->addr_size = 8;
		x86->rex = (uint8_t)rex;
		x86->modrm = code[5];
		x86->encoding.modrm_offset = 5;
		x86->op_count = (uint8_t)(count + row->immediate);
		if (row->immediate) {
			x86->encoding.imm_offset = 6;
			x86->encoding.imm_size = 1;
			x86->operands[0].type = X86_OP_IMM;
			x86->operands[0].imm = code[6];
			x86->operands[0].size = 1;
			x86->operands[0].access = (cs_ac_type)row->access[count];
		}
		static const x86_reg bases[] = { X86_REG_XMM0, X86_REG_YMM0, X86_REG_ZMM0 };
		for (unsigned i = 0; i < count; ++i) {
			const unsigned src = count - 1 - i;
			cs_x86_op *operand = &x86->operands[i + row->immediate];
			operand->type = X86_OP_REG;
			operand->reg = (x86_reg)(bases[width] + regs[src]);
			operand->size = (uint8_t)(16u << width);
			operand->access = (cs_ac_type)row->access[src];
		}
	}
	return true;
}

#define X86_ATT64_UNSUPPORTED(handle, insn) \
	((handle)->syntax != CS_OPT_SYNTAX_ATT || \
	 (handle)->mode != CS_MODE_64 || (handle)->no_text || \
	 (handle)->imm_unsigned || (handle)->mnem_list || \
	 (handle)->doing_mem || (handle)->disasm != X86_getInstruction || \
	 (handle)->insn_id != X86_get_insn_id || \
	 (handle)->printer != X86_ATT_printInst || \
	 (handle)->post_printer != X86_postprinter || \
	 cs_vsnprintf != cs_default_vsnprintf || \
	 ((insn)->detail && !((handle)->detail_opt & CS_OPT_ON)))
#define X86_PLAIN_EVEX_ATT
#define X86_PLAIN_EVEX_UNSUPPORTED X86_ATT64_UNSUPPORTED
#include "X86PlainEvexRegisterImpl.h"
#undef X86_PLAIN_EVEX_UNSUPPORTED
#undef X86_PLAIN_EVEX_ATT

/* A zero primary plan has no record. Bit seven distinguishes PC-relative
 * immediates from the literal values displayed by PUSH and RET. */
enum { ATT64_RELATIVE = 0x80, ATT64_ROW_MASK = 0x7f };

static bool tryATTScalar64(cs_struct *handle, const uint8_t *code, size_t size,
			   cs_insn *insn, uint16_t *length)
{
	unsigned opcode = code[0];
	unsigned plan = att64_scalar_plans[opcode];
	const struct X86SimpleOutput *row;
	const bool escaped = opcode == 0x0f;
	if (escaped) {
		if (size < 6 || (code[1] & 0xf0) != 0x80)
			return false;
		opcode = code[1];
		row = &att64_near_branches[opcode & 15];
		plan = ATT64_RELATIVE;
	} else {
		if (!plan)
			return false;
		row = &att64_scalar_rows[plan & ATT64_ROW_MASK];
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
		if (plan & ATT64_RELATIVE) {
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

static bool tryATT64Output(cs_struct *handle, const uint8_t *code, size_t size,
			   cs_insn *insn, uint16_t *length)
{
	if (code[0] == 0x62)
		return tryATTEvexRegister(handle, code, size, insn, length);
	return tryATTScalar64(handle, code, size, insn, length);
}

#define CS_DECODE_TRY_OUTPUT tryATT64Output
#include "../../cs_disasm_internal.h"

CAPSTONE_INTERNAL bool X86_disasmIterATT64(csh handle, const uint8_t **code,
					   size_t *size, uint64_t *address, cs_insn *insn)
{
	return cs_disasm_iter_core(handle, code, size, address, insn);
}
#endif
#endif
