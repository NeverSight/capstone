/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#ifdef CAPSTONE_HAS_X86
#if defined(__ELF__) && defined(__clang__)
#pragma clang section text = ".cs_x86_memory_fallback32_text" rodata = \
	".cs_x86_memory_fallback32_rodata"
#endif
#include "../../cs_priv.h"
#if !defined(CAPSTONE_DIET) && !defined(CAPSTONE_X86_REDUCE) && \
	defined(CAPSTONE_USE_SYS_DYN_MEM) && \
	!defined(CAPSTONE_HAS_OSXKERNEL) && !defined(_KERNEL_MODE) && \
	!defined(_WIN32_WCE)
#include "X86OutputOptions.h"
#include "X86SimpleOutput.h"
#ifdef X86_I386_SHARED_IMMEDIATE
#include "X86RegisterImmediateOutput.h"
#include "X86GenIndirectMemory.inc"
#endif
#include "X86VectorRegisterOutput.h"
#define X86_VEX32_REGISTER_MOVES
#include "X86GenVex32MemoryOutput.inc"
#undef X86_VEX32_REGISTER_MOVES
#include "X86GenSimpleOutput.inc"
#ifdef X86_I386_ESCAPED_GPR_OUTPUT
#include "X86ExtendRegisterOutput.h"
#include "X86GenEscapedGpr32.inc"
#endif
#include "../../cs_disasm_internal.h"
#define X86_MEMORY32_OUTPUT
#define X86_MEMORY_IMMEDIATE writeGroup1Memory32
#define X86_IMMEDIATE_WIDE 0
#define X86_GROUP1_IMMEDIATE
#include "X86MemoryOutputImpl.h"
#undef X86_GROUP1_IMMEDIATE
#undef X86_MEMORY_IMMEDIATE
#undef X86_IMMEDIATE_WIDE

#define X86_SEGMENT_LEA32 writeSegmentLea32
#include "X86MemoryOutputImpl.h"
#undef X86_SEGMENT_LEA32
#undef X86_MEMORY32_OUTPUT

#ifdef X86_I386_ESCAPED_GPR_OUTPUT
/* An admitted row describes both dword operands across the entire register bank. */
static bool writeEscapedGpr32(cs_struct *handle, const uint8_t *code,
			     cs_insn *insn, uint16_t *insn_size)
{
	const uint8_t mr = code[2];
	if (mr < 0xc0)
		return false;
	const uint8_t opcode = code[1];
	const unsigned plan = x86_escaped_gpr_plans[opcode];
	if (!plan || X86_OUTPUT_UNSUPPORTED(handle, false))
		return false;
	const unsigned reg = (mr >> 3) & 7, rm = mr & 7;
	const bool reverse = (plan & 0x80) != 0;
	const struct X86SimpleRegister *regs = x86_simple_registers[2];
	writeExtendRegisters(code, 3, insn, insn_size,
			     &x86_escaped_gpr_rows[plan & 0x7f],
			     &regs[reverse ? rm : reg], &regs[reverse ? reg : rm],
			     0, opcode, mr, true);
	return true;
}
#endif

/* The fixed-width iterator delegates uncommon encodings here. */
#ifdef X86_I386_SHARED_IMMEDIATE
static __attribute__((noinline)) CS_PRESERVE_MOST bool
decodeIntelMiss32(cs_struct *handle, const uint8_t *code, size_t size,
		       cs_insn *insn, uint16_t *insn_size, bool batch)
#else
CAPSTONE_INTERNAL CS_PRESERVE_MOST bool
X86_decodeOutputMiss32(cs_struct *handle, const uint8_t *code, size_t size,
		       cs_insn *insn, uint16_t *insn_size, bool batch)
#endif
{
	const unsigned opcode = code[0];
	switch (opcode) {
#ifdef X86_I386_ESCAPED_GPR_OUTPUT
	case 0x0f:
		if (size >= 3 &&
		    writeEscapedGpr32(handle, code, insn, insn_size))
			return true;
		break;
#endif
	case 0xc4:
		if (X86_writeVexRegisterImmediate(handle, code, size, insn,
						  insn_size, x86_simple_registers, false))
			return true;
		break;
	case 0xc5:
		if (size >= 4 && (code[1] & 0xf8) == 0xf8 && code[3] >= 0xc0 &&
		    (code[2] == 0x6f || code[2] == 0x7f) &&
		    ((code[1] & 3) == 1 || (code[1] & 3) == 2) &&
		    !X86_OUTPUT_UNSUPPORTED(handle, false)) {
			const unsigned ll = (code[1] >> 2) & 1;
			const unsigned reg = (code[3] >> 3) & 7,
				       rm = code[3] & 7;
			const bool load = code[2] == 0x6f;
			const unsigned operands[] = { load ? reg : rm,
						      load ? rm : reg };
			writeVectorRegisters(
				code, insn, insn_size,
				&vex32_move_rows[(code[1] & 3) - 1], 2, ll, 0,
				ll, operands, 2);
			if (insn->detail)
				insn->detail->x86.addr_size = 4;
			return true;
		}
		break;
	case 0x80:
	case 0x81:
	case 0x83:
		if (size >= 2 && code[1] < 0xc0 &&
		    !X86_OUTPUT_UNSUPPORTED(handle, false)) {
			/* The ModRM group selects the corresponding register ALU
			 * opcode; its row owns operand access and flag effects. */
			const unsigned reg_opcode = (code[1] & 0x38) | (opcode & 1);
			const unsigned row = x86_simple_plans[0][0][reg_opcode] >> 2;
			if (writeGroup1Memory32(code, size, insn, insn_size,
					   &x86_simple_outputs[row],
					   x86_simple_registers))
				return true;
		}
#ifdef X86_I386_SHARED_IMMEDIATE
		if (opcode == 0x80 && size >= 3 && code[1] >= 0xc0 &&
		    !X86_OUTPUT_UNSUPPORTED(handle, false)) {
			const unsigned row = x86_simple_plans[0][0][code[1] & 0x38] >> 2;
			X86_writeRegisterImmediate32(insn, &x86_simple_outputs[row],
						     code, 1, insn_size);
			return true;
		}
#endif
		break;
	case 0x26:
	case 0x2e:
	case 0x36:
	case 0x3e:
	case 0x64:
	case 0x65:
		if (size >= 3 && code[1] == 0x8d && code[2] < 0xc0 &&
		    !X86_OUTPUT_UNSUPPORTED(handle, false)) {
			const unsigned row = x86_simple_plans[0][0][0x8d] >> 2;
			if (writeSegmentLea32(code, size, insn, insn_size,
					      &x86_simple_outputs[row],
					      x86_simple_registers))
				return true;
		}
		break;
#ifdef X86_I386_SHARED_IMMEDIATE
	case 0xff: {
		if (size < 2)
			break;
		const uint8_t modrm = code[1];
		const unsigned group = modrm & 0xf8;
		if ((group != 0xd0 && group != 0xe0) ||
		    X86_OUTPUT_UNSUPPORTED(handle, false))
			break;
		/* Near CALL and JMP use the same implicit effects for every
		 * register target as for the corresponding memory target. */
		const struct X86SimpleOutput *row =
			&x86_indirect_memory[group == 0xe0];
		const struct X86SimpleRegister *reg =
			&x86_simple_registers[2][modrm & 7];
		insn->id = row->id;
		*insn_size = insn->size = 2;
		memcpy(insn->bytes, code, 2);
		memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
		memcpy(insn->mnemonic, row->mnemonic, sizeof(row->mnemonic));
		memset(insn->op_str, 0, sizeof(insn->op_str));
		memcpy(insn->op_str, reg->name, sizeof(reg->name));
		if (insn->detail)
			X86_writeSimpleDetail(insn->detail, row, opcode, 0,
					      modrm, reg->reg, 0);
		return true;
	}
	default:
		/* Each accumulator ALU opcode uses the access and flags of its
		 * register pair. Bit zero selects AL/imm8 or EAX/imm32. */
		if ((opcode & 0xc6) == 0x04) {
			const unsigned width = (opcode & 1) ? 4 : 1;
			if (size >= 1 + width &&
			    !X86_OUTPUT_UNSUPPORTED(handle, false)) {
				const unsigned row =
					x86_simple_plans[0][0][opcode & 0x39] >> 2;
				writeUnsignedRegisterImmediate(
					insn, &x86_simple_outputs[row],
					&x86_simple_registers[width == 4 ? 2 : 0][0],
					code, 0, 0, 1, width, insn_size);
				return true;
			}
		}
		break;
#endif
	}
	return X86_decodeRegisterFallback32(handle, code, size, insn, insn_size, batch);
}

#ifdef X86_I386_SHARED_IMMEDIATE
CAPSTONE_INTERNAL CS_PRESERVE_MOST bool
X86_decodeOutputMiss32(cs_struct *handle, const uint8_t *code, size_t size,
		       cs_insn *insn, uint16_t *insn_size, bool batch)
{
#ifndef CAPSTONE_X86_ATT_PRIVATE_RECORDS
	/* All register and memory miss handlers below produce Intel syntax. */
	if (handle->printer != X86_Intel_printInst)
		return cs_decode_full_insn(handle, code, size, insn, insn_size, batch);
#endif
	return decodeIntelMiss32(handle, code, size, insn, insn_size, batch);
}
#endif

#ifdef X86_MIXED_PUBLIC_ITER_ROUTE
/* Unprefixed A0..A3 carry an unsigned moffs32, not the signed
 * displacement of a ModR/M absolute address. */
CAPSTONE_INTERNAL __attribute__((section(".cs_x86_i386_accumulator_text"))) bool
X86_writeAccumulator32(const uint8_t *code, size_t size, cs_insn *insn,
		       uint16_t *length)
{
	const unsigned opcode = code[0];
	const bool test = (opcode & 0xfe) == 0xa8;
	const bool byte_mov = (opcode & 0xf8) == 0xb0;
	const bool dword = !byte_mov && (opcode & 1);
	const bool moffs = !test && !byte_mov;
	if (size < (moffs || dword ? 5u : 2u))
		return false;
	const unsigned pair = (test ? 0x84 : 0x88) | dword;
	const struct X86SimpleOutput *row =
		&x86_simple_outputs[x86_simple_plans[0][0][pair] >> 2];
	const struct X86SimpleRegister *reg =
		&x86_simple_registers[dword ? 2 : 0][byte_mov ? opcode & 7 : 0];
	if (!moffs) {
		writeUnsignedRegisterImmediate(insn, row, reg, code, 0, 0, 1,
					       dword ? 4 : 1, length);
		return true;
	}
	const bool load = !(opcode & 2);
	uint32_t address;
	memcpy(&address, code + 1, sizeof(address));
	insn->id = row->id;
	*length = insn->size = 5;
	memcpy(insn->bytes, code, 5);
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	memcpy(insn->mnemonic, row->mnemonic, sizeof(row->mnemonic));
	memset(insn->op_str, 0, sizeof(insn->op_str));
	char *out = insn->op_str;
	if (load) {
		memcpy(out, reg->name, reg->length);
		out += reg->length;
		memcpy(out, ", ", 2);
		out += 2;
	}
	memcpy(out, dword ? "dword ptr [" : "byte ptr [", 10 + dword);
	out = writeUnsignedImmediate(out + 10 + dword, address);
	*out++ = ']';
	if (!load) {
		memcpy(out, ", ", 2);
		memcpy(out + 2, reg->name, reg->length);
	}
	if (insn->detail) {
		X86_writeSimpleDetail(insn->detail, row, opcode, 0, 0,
				      load ? reg->reg : 0, load ? 0 : reg->reg);
		cs_x86 *x = &insn->detail->x86;
		x->encoding.modrm_offset = 0;
		x->encoding.disp_offset = 1;
		x->encoding.disp_size = 4;
		cs_x86_op *mem = &x->operands[load ? 1 : 0];
		mem->type = X86_OP_MEM;
		mem->mem.scale = 1;
		mem->mem.disp = x->disp = address;
	}
	return true;
}
#endif
#endif
#endif
