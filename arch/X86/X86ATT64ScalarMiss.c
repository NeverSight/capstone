/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#pragma clang section text = ".cs_x86_scalar64_miss_text" rodata = ".cs_x86_scalar64_miss_rodata"

#include "X86AMD64ScalarMiss.h"
#include "X86ATT64Options.h"
#include "X86OutputOptions.h"
#include "X86ATTMemoryOutput.h"
#include "X86GenSimpleOutput.inc"
#define GET_INSTRINFO_ENUM
#include "X86GenInstrInfo.inc"
#include "X86VzeroOutput.h"

#define X86_ESCAPED64_ATT
#include "X86EscapedGpr64Output.h"
#undef X86_ESCAPED64_ATT

/* Unprefixed TEST and near indirect branches with an ordinary memory operand. */
#include "X86GenIndirect64Output.inc"

static const struct X86SimpleOutput test_byte = {
	.id = X86_INS_TEST,
	.mnemonic = "testb",
	.flags = X86_EFLAGS_RESET_OF | X86_EFLAGS_RESET_CF |
		 X86_EFLAGS_MODIFY_SF | X86_EFLAGS_MODIFY_ZF |
		 X86_EFLAGS_MODIFY_PF | X86_EFLAGS_UNDEFINED_AF,
	.writes = { X86_REG_EFLAGS },
	.write_count = 1,
	.operand_count = 2,
	.address_size = 8,
	.modrm_offset = 1,
	.ops = { { 0, 1, 0 }, { 0, 1, CS_AC_READ } },
};

static bool
writeATT64BaseOperand(cs_struct *handle, const uint8_t *code, size_t size,
		      cs_insn *insn, uint16_t *length, bool test)
{
	if (size < 2u + test || X86_ATT64_UNSUPPORTED(handle, insn))
		return false;
	const unsigned modrm = code[1], mod = modrm >> 6, rm = modrm & 7;
	const unsigned field = (modrm >> 3) & 7;
	if (mod == 3 || rm == 4 || (test ? field != 0 : field != 2 && field != 4))
		return false;
	const bool rip = mod == 0 && rm == 5;
	const unsigned disp_size = mod == 2 || rip ? 4 : mod;
	const unsigned imm_offset = 2 + disp_size, extent = imm_offset + test;
	if (size < extent)
		return false;
	const int32_t disp = disp_size == 4 ? X86_readDisp32(code + 2) :
			     disp_size == 1 ? (int8_t)code[2] : 0;
	const unsigned imm = test ? code[imm_offset] : 0;
	const struct X86SimpleRegister *base = &x86_simple_registers[3][rm];
	const struct X86SimpleOutput *row =
		test ? &test_byte : &x86_indirect64[0][field == 4];
	insn->id = row->id;
	*length = insn->size = (uint16_t)extent;
	memcpy(insn->bytes, code, extent);
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	memcpy(insn->mnemonic, row->mnemonic, sizeof(row->mnemonic));
	if (!test)
		insn->mnemonic[field == 2 ? 4 : 3] = 'q';
	memset(insn->op_str, 0, sizeof(insn->op_str));
	char *out = insn->op_str;
	if (test) {
		*out++ = '$';
		out = writeUnsignedImmediate(out, imm);
		memcpy(out, ", ", 2);
		out += 2;
	} else {
		*out++ = '*';
	}
	writeATTMemoryAddress(out, base, NULL, 0, rip, disp);

	if (insn->detail) {
		X86_writeSimpleDetail(insn->detail, row, code[0], 0, modrm, 0, 0);
		cs_x86 *x86 = &insn->detail->x86;
		if (test) {
			x86->encoding.imm_offset = imm_offset;
			x86->encoding.imm_size = 1;
			x86->operands[0].type = X86_OP_IMM;
			x86->operands[0].imm = imm;
		}
		cs_x86_op *mem = &x86->operands[test];
		mem->type = X86_OP_MEM;
		mem->mem.base = rip ? X86_REG_RIP : (x86_reg)base->reg;
		mem->mem.scale = 1;
		mem->mem.disp = x86->disp = disp;
		if (disp_size) {
			x86->encoding.disp_offset = 2;
			x86->encoding.disp_size = disp_size;
		}
	}
	return true;
}

/* The existing miss table selects the scalar opcode family. */
CAPSTONE_INTERNAL CS_PRESERVE_MOST bool
X86_decodeATT64ScalarMiss(cs_struct *handle, const uint8_t *code, size_t size,
			 cs_insn *insn, uint16_t *length, cs_record_request request)
{
	if (!request && size >= 2) {
		const unsigned lead = code[0];
		if ((lead == 0xf6 || lead == 0xff) &&
		    writeATT64BaseOperand(handle, code, size, insn, length, lead == 0xf6))
			return true;
		if (lead == 0xc5 && size >= 3 && code[2] == 0x77 &&
		    (code[1] & 0xfb) == 0xf8 && !X86_ATT64_UNSUPPORTED(handle, insn)) {
			X86_writeVzeroRecord(handle, code, insn, length, true);
			return true;
		}
		if ((lead == 0x66 || (lead == 0x0f && code[1] == 0x1f)) &&
		    !X86_ATT64_UNSUPPORTED(handle, insn) &&
		    X86_writeNopMemory64(code, size, insn, length, true))
			return true;
		if ((lead == 0x0f || (lead & 0xf0) == 0x40) &&
		    writeEscapedGpr64Miss(handle, code, size, insn, length))
			return true;
	}
	__attribute__((musttail)) return cs_decode_full_insn(
		handle, code, size, insn, length, request);
}
