/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#include "../../cs_priv.h"
#if defined(__ELF__) && defined(__clang__)
#pragma clang section text = ".cs_x86_vex3_memory_text" rodata = \
	".cs_x86_vex3_memory_rodata"
#endif
#ifdef X86_MIXED_SIB_TRANSFERS
/* Keep the compiled extents of the other architecture readers. */
__asm__(".pushsection .cs_x86_vex3_memory_text,\"ax\",@progbits\n"
        ".subsection 1\n"
        ".fill 32, 1, 0x90\n"
        ".popsection");
#endif
#define X86_VEX_HEX_BYTE_PAIRS
#ifdef X86_MIXED_SIB_TRANSFERS
#define X86_VEX_MEMORY_REGISTER_NAMES
#define X86_PLAIN_VEX_FLOAT_MEMORY
#endif
#include "X86OutputOptions.h"
#include "X86SimpleOutput.h"
#include "X86VexBaseMemory.h"
#ifdef X86_MIXED_SIB_TRANSFERS
#include "X86VexSibTransfer.h"

/* This AMD64-only VEX2 fallback owns register-direct KMOV and
 * word KXNOR. The existing generated KMOV rows also name the
 * mask widths and groups for the register forms. */
static __attribute__((noinline, minsize, section(".cs_x86_vex_extra_transfer_text"))) bool
writeMaskRegister64(cs_struct *handle, const uint8_t *code, cs_insn *insn,
		    uint16_t *size, const struct X86SimpleRegister *gpr)
{
	const unsigned flags = code[1], op = code[2], modrm = code[3];
	const unsigned r = (~flags >> 4) & 8;
	const bool arithmetic = op == 0x46;
	const bool to_gpr = op == 0x93;
	const unsigned dst = ((modrm >> 3) & 7) | r, rm = modrm & 7;
	const unsigned src = (~flags >> 3) & 15;
	const unsigned pp = flags & 3;
	if (arithmetic ? (flags & 0x87) != 0x84 || src >= 8 :
			 (flags & 0x7c) != 0x78 || pp > 1 || (!to_gpr && r))
		return false;
	if (X86_OUTPUT_UNSUPPORTED(handle, false))
		return false;

	const struct VexSibTransfer *row = &vex_sib_transfers[pp];
	const unsigned count = 2 + arithmetic;
	insn->id = arithmetic ? X86_INS_KXNORW : row->id;
	*size = insn->size = 4;
	memcpy(insn->bytes, code, 4);
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	if (arithmetic)
		memcpy(insn->mnemonic, "kxnorw", sizeof("kxnorw"));
	else
		memcpy(insn->mnemonic, row->mnemonic, sizeof(row->mnemonic));
	memset(insn->op_str, 0, sizeof(insn->op_str));
	char *out = insn->op_str;
	if (arithmetic) {
		out = writeTransferRegister(out, true, dst);
		memcpy(out, ", ", 2);
		out = writeTransferRegister(out + 2, true, src);
		memcpy(out, ", ", 2);
		writeTransferRegister(out + 2, true, rm);
	} else {
		const struct X86SimpleRegister *reg = &gpr[to_gpr ? dst : rm];
		if (to_gpr) {
			memcpy(out, reg->name, sizeof(reg->name));
			out += reg->length;
			memcpy(out, ", ", 2);
			writeTransferRegister(out + 2, true, rm);
		} else {
			out = writeTransferRegister(out, true, dst);
			memcpy(out, ", ", 2);
			memcpy(out + 2, reg->name, sizeof(reg->name));
		}
	}
	if (insn->detail) {
		cs_detail *detail = insn->detail;
		memset(detail, 0, offsetof(cs_detail, x86) + sizeof(cs_x86));
		memcpy(detail->groups, row->groups, sizeof(row->groups));
		detail->groups_count = row->group_count;
		cs_x86 *x = &detail->x86;
		x->addr_size = 8;
		x->rex = (uint8_t)(0x40 | (r >> 1));
		memcpy(x->opcode, code, 2);
		x->modrm = (uint8_t)modrm;
		x->encoding.modrm_offset = 3;
		x->op_count = (uint8_t)count;
		const unsigned ids[] = {
			to_gpr ? gpr[dst].reg : X86_REG_K0 + dst,
			arithmetic ? X86_REG_K0 + src :
			to_gpr ? X86_REG_K0 + rm : gpr[rm].reg,
			X86_REG_K0 + rm,
		};
		for (unsigned i = 0; i < count; ++i) {
			cs_x86_op *operand = &x->operands[i];
			operand->type = X86_OP_REG;
			operand->reg = (x86_reg)ids[i];
			operand->size = (!arithmetic && i == (unsigned)!to_gpr) ?
						4 : row->reg_size;
			operand->access = i == 0 ? CS_AC_WRITE : CS_AC_READ;
		}
	}
	return true;
}
#endif
#ifndef CAPSTONE_SHARED_X86_READERS
#define X86_VEX3_ALIGNED_INDEXED_LOADS
#include "X86VexIndexedMemory.h"
#endif

/* The fixed AMD64 iterator has already declined this two-byte VEX prefix.
 * Reuse the generated arithmetic records and the same address reader as VEX3. */
static inline bool writeVex2MemoryMiss(cs_struct *handle, const uint8_t *code,
				       size_t size, cs_insn *insn,
				       uint16_t *insn_size,
				       const struct X86SimpleRegister *regs)
{
#ifdef X86_MIXED_SIB_TRANSFERS
	/* Both callers already checked a complete memory ModR/M. The base
	 * reader declines SIB addresses, so these records are disjoint. */
	if (X86_OUTPUT_UNSUPPORTED(handle, false))
		return false;
	if ((code[3] & 7) == 4)
		return size >= 5 && writeVexSibTransfer(code, size, 2, insn,
						       insn_size, regs);
	return writeVexBaseMemory(code, size, 2, insn, insn_size, regs);
#else
	return size >= 4 && code[3] < 0xc0 &&
	       (code[1] & 3) == 1 && !X86_OUTPUT_UNSUPPORTED(handle, false) &&
	       writeVexBaseMemory(code, size, 2, insn, insn_size, regs);
#endif
}

CAPSTONE_INTERNAL bool
X86_writeVexOutputMiss(cs_struct *handle, const uint8_t *code, size_t size,
		    cs_insn *insn, uint16_t *insn_size,
		    const struct X86SimpleRegister regs[4][16], bool wide)
{
	if (code[0] == 0xc5) {
		if (!wide || size < 4)
			return false;
		if (code[3] >= 0xc0) {
#ifdef X86_MIXED_SIB_TRANSFERS
			const unsigned opcode = code[2];
			if (opcode == 0x46 || opcode - 0x92u < 2)
				return writeMaskRegister64(handle, code, insn,
							  insn_size, regs[2]);
#endif
			return X86_writeVexRegisterImmediate(handle, code, size,
						     insn, insn_size, regs, true);
		}
		return writeVex2MemoryMiss(handle, code, size, insn,
					   insn_size, regs[3]);
	}
	if (wide && size >= 5 && code[4] < 0xc0) {
		if (X86_OUTPUT_UNSUPPORTED(handle, false))
			return false;
#ifdef X86_VEX3_ALIGNED_INDEXED_LOADS
		/* This two-operand opcode has no arithmetic base-memory plan. */
		if ((code[1] & 31) == 1 && code[3] == 0x28)
			return writeVexIndexedOutput(code, size, insn, insn_size,
						     regs[3]);
#endif
#ifdef X86_MIXED_SIB_TRANSFERS
		if ((code[4] & 7) == 4)
			return (code[1] & 31) == 1 && size >= 6 &&
			       writeVexSibTransfer(code, size, 3, insn,
						   insn_size, regs[3]);
#endif
		return writeVexBaseMemory(code, size, 3, insn, insn_size, regs[3]);
	}
	return X86_writeVexRegisterImmediate(handle, code, size, insn, insn_size,
					     regs, wide);
}
