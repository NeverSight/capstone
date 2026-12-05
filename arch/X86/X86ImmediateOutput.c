/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#ifdef CAPSTONE_HAS_X86
#include "../../cs_priv.h"

#if !defined(CAPSTONE_DIET) && !defined(CAPSTONE_X86_REDUCE) && \
	defined(CAPSTONE_USE_SYS_DYN_MEM) && \
	!defined(CAPSTONE_HAS_OSXKERNEL) && !defined(_KERNEL_MODE) && \
	!defined(_WIN32_WCE)
#include "X86SimpleOutput.h"

#include "X86UnsignedImmediate.h"

static void writePushImmediate(cs_insn *insn, const uint8_t *code,
			       const struct X86SimpleOutput *row, bool wide,
			       uint16_t *insn_size, bool att)
{
	const bool imm8 = code[0] == 0x6a;
	const unsigned length = imm8 ? 2 : 5;
	int64_t value;
	if (imm8)
		value = (int8_t)code[1];
	else {
		uint32_t raw = (uint32_t)code[1] | (uint32_t)code[2] << 8 |
			       (uint32_t)code[3] << 16 |
			       (uint32_t)code[4] << 24;
		value = wide ? (int64_t)(int32_t)raw : (int64_t)raw;
	}
	*insn_size = insn->size = length;
	insn->id = row->id;
	memcpy(insn->bytes, code, length);
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	memcpy(insn->mnemonic, row->mnemonic, sizeof(row->mnemonic));
	memset(insn->op_str, 0, sizeof(insn->op_str));
	char *out = insn->op_str;
	if (att) {
		insn->mnemonic[4] = wide ? 'q' : 'l';
		*out++ = '$';
	}
	if (value < 0)
		*out++ = '-';
	writeUnsignedImmediate(out,
			       value < 0 ? (uint64_t)-value : (uint64_t)value);
	if (insn->detail) {
		X86_writeSimpleDetail(insn->detail, row, code[0], 0, 0, 0, 0);
		cs_x86_op *op = &insn->detail->x86.operands[0];
		op->type = X86_OP_IMM;
		op->imm = value;
	}
}

#include "X86RegisterImmediateOutput.h"

/* The /digit selects the same flags and register access as the corresponding
 * ALU register pair. The immediate's public width follows the destination. */
static void writeRegisterImmediate(cs_insn *insn,
				   const struct X86SimpleOutput *row,
				   const struct X86SimpleRegister *reg,
				   const uint8_t *code, uint8_t rex,
				   uint8_t modrm, uint8_t opcode,
				   uint16_t *insn_size, bool att)
{
	const unsigned offset = 2 + (rex != 0);
	const bool shift = opcode == 0xc1;
	const bool imm32 = opcode == 0x81;
	const unsigned imm_size = imm32 ? 4 : 1;
	int64_t immediate;
	if (imm32) {
		uint32_t raw = (uint32_t)X86_readDisp32(code + offset);
		immediate = (rex & 8) ? (int64_t)(int32_t)raw : (int64_t)raw;
	} else {
		immediate = shift ? code[offset] : (int8_t)code[offset];
	}
	const unsigned group = (modrm >> 3) & 7;
	const bool logical = !shift && (group == 1 || group == 4 || group == 6);
	const bool wide = (rex & 8) != 0;
	const bool negative = !logical && immediate < 0;
	const uint64_t value =
		logical ? (wide ? (uint64_t)(int64_t)immediate :
				  (uint32_t)immediate) :
			  (uint64_t)(negative ? -immediate : immediate);
	insn->id = row->id;
	*insn_size = insn->size = (uint16_t)(offset + imm_size);
	memcpy(insn->bytes, code, insn->size);
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	memcpy(insn->mnemonic, row->mnemonic, sizeof(row->mnemonic));
	memset(insn->op_str, 0, sizeof(insn->op_str));
	char *out = insn->op_str;
	if (att) {
		insn->mnemonic[strlen(row->mnemonic)] = wide ? 'q' : 'l';
		*out++ = '$';
	} else {
		memcpy(out, reg->name, sizeof(reg->name));
		out += reg->length;
		memcpy(out, ", ", 2);
		out += 2;
	}
	if (negative)
		*out++ = '-';
	out = writeUnsignedImmediate(out, value);
	if (att) {
		memcpy(out, ", %", 3);
		memcpy(out + 3, reg->name, reg->length);
	}
	if (insn->detail) {
		X86_writeSimpleDetail(insn->detail, row, opcode, rex, modrm,
				      reg->reg, 0);
		cs_x86 *x = &insn->detail->x86;
		x->operands[1].type = X86_OP_IMM;
		x->operands[1].imm = logical && !wide ?
					     (int64_t)(uint32_t)immediate :
					     immediate;
		if (!shift)
			x->operands[1].access = 0;
		x->encoding.imm_offset = (uint8_t)offset;
		x->encoding.imm_size = (uint8_t)imm_size;
		if (att) {
			cs_x86_op dst = x->operands[0];
			x->operands[0] = x->operands[1];
			x->operands[1] = dst;
		}
	}
}

/* Both public dialects consume the same immediate extent and operand row. */
static inline void writeImmediateOutput(const uint8_t *code, cs_insn *insn,
				       uint16_t *insn_size, uint8_t rex,
				       const struct X86SimpleOutput *row,
				       const struct X86SimpleRegister *reg,
				       bool att)
{
	const uint8_t opcode = code[rex != 0];
	if (opcode == 0x68 || opcode == 0x6a)
		writePushImmediate(insn, code, row, row->address_size == 8,
				   insn_size, att);
	else if ((opcode & 0xf8) == 0xb8)
		writeUnsignedRegisterImmediateRecord(insn, row, reg, code, rex,
						     0, 1 + (rex != 0), 4,
						     insn_size, att);
	else
		writeRegisterImmediate(insn, row, reg, code, rex,
				       code[1 + (rex != 0)], opcode, insn_size, att);
}

#ifdef CAPSTONE_X86_MIXED_ITERATOR
void X86_writeAttImmediateOutput(const uint8_t *code, cs_insn *insn,
				 uint16_t *insn_size, uint8_t rex,
				 const struct X86SimpleOutput *row,
				 const struct X86SimpleRegister *reg)
{
	writeImmediateOutput(code, insn, insn_size, rex, row, reg, true);
}
#endif

void X86_writeImmediateOutput(const uint8_t *code, cs_insn *insn,
			      uint16_t *insn_size, uint8_t rex,
			      const struct X86SimpleOutput *row,
			      const struct X86SimpleRegister *reg)
{
	writeImmediateOutput(code, insn, insn_size, rex, row, reg, false);
}
#endif
#endif
