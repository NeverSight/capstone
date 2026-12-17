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

#ifdef X86_MIXED_PUBLIC_ITER_ROUTE
/* Bare VEX2 F8/F9 90 with a register ModR/M. The checked R and vvvv
 * fields imply two mask registers, not a GPR like KMOV 92/93. */
CAPSTONE_INTERNAL __attribute__((nouwtable,
				 section(".cs_x86_amd64_mask_text"))) bool
X86_writeMaskCopy64(const uint8_t *code, cs_insn *insn, uint16_t *length)
{
	const struct VexSibTransfer *row = &vex_sib_transfers[code[1] & 1];
	unsigned dst = (code[3] >> 3) & 7, src = code[3] & 7;
	insn->id = row->id;
	insn->size = *length = 4;
	memcpy(insn->bytes, code, 4);
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	memcpy(insn->mnemonic, row->mnemonic, sizeof(row->mnemonic));
	memset(insn->op_str, 0, sizeof(insn->op_str));
	char *out = writeTransferRegister(insn->op_str, true, dst);
	memcpy(out, ", ", 2);
	writeTransferRegister(out + 2, true, src);
	if (insn->detail) {
		cs_detail *d = insn->detail;
		memset(d, 0, offsetof(cs_detail, x86) + sizeof(cs_x86));
		memcpy(d->groups, row->groups, sizeof(row->groups));
		d->groups_count = row->group_count;
		cs_x86 *x = &d->x86;
		x->addr_size = 8;
		x->rex = 0x40;
		memcpy(x->opcode, code, 2);
		x->modrm = code[3];
		x->encoding.modrm_offset = 3;
		x->op_count = 2;
		for (unsigned i = 0; i < 2; ++i) {
			cs_x86_op *reg = &x->operands[i];
			reg->type = X86_OP_REG;
			reg->reg = (x86_reg)(X86_REG_K0 + (i ? src : dst));
			reg->size = row->reg_size;
			reg->access = i ? CS_AC_READ : CS_AC_WRITE;
		}
	}
	return true;
}

/* The BMI2 VEX.0F38.F7 family reads the count from vvvv. Unlike
 * a legacy shift it does not read CL implicitly or change flags. */
CAPSTONE_INTERNAL char *X86_writeCommonDisplacement(char *out, int32_t disp);

static __attribute__((noinline, nouwtable, minsize,
		      section(".cs_x86_amd64_vex_text"))) void
writeBmiShiftDetail(cs_detail *detail, const uint8_t *code, unsigned rex,
		    unsigned base, unsigned dst, unsigned count, int32_t disp)
{
	memset(detail, 0, offsetof(cs_detail, x86) + sizeof(cs_x86));
	detail->groups_count = 1;
	detail->groups[0] = X86_GRP_BMI2;
	cs_x86 *x = &detail->x86;
	memcpy(x->opcode, code, 3);
	x->addr_size = 8;
	x->rex = (uint8_t)rex;
	x->modrm = code[4];
	x->encoding.modrm_offset = 4;
	const bool sib = (code[4] & 7) == 4;
	if (sib) {
		x->sib = code[5];
		x->sib_base = (x86_reg)base;
		x->sib_scale = 1;
	}
	x->encoding.disp_offset = 5 + sib;
	x->encoding.disp_size = 1;
	x->op_count = 3;
	cs_x86_op *op = x->operands;
	op[0].type = op[2].type = X86_OP_REG;
	op[0].size = op[1].size = op[2].size = 8;
	op[0].reg = (x86_reg)dst;
	op[0].access = CS_AC_WRITE;
	op[1].type = X86_OP_MEM;
	op[1].mem.base = (x86_reg)base;
	op[1].mem.scale = 1;
	op[1].mem.disp = x->disp = disp;
	op[2].reg = (x86_reg)count;
	op[1].access = op[2].access = CS_AC_READ;
}

/* Only W1, L0, base+disp8. An extended index field on a stack SIB
 * selects R12, not an absent index. */
static __attribute__((noinline, nouwtable, minsize,
		      section(".cs_x86_amd64_index_text"))) bool
writeBmiShift64(const uint8_t *code, size_t size, cs_insn *insn,
		uint16_t *length, const struct X86SimpleRegister *regs)
{
	const unsigned flags = code[2], mr = code[4], rm = mr & 7;
	const bool sib = rm == 4;
	const unsigned extent = 6u + sib;
	if ((flags & 0x84) != 0x80 || !(flags & 3) || mr >> 6 != 1 ||
	    size < extent || (sib && (!(code[1] & 0x40) || code[5] != 0x24)))
		return false;
	const unsigned rxb = (~(unsigned)code[1] >> 5) & 7;
	const struct X86SimpleRegister *dst =
		&regs[((mr >> 3) & 7) | ((rxb & 4) << 1)];
	const struct X86SimpleRegister *base = &regs[rm | ((rxb & 1) << 3)];
	const struct X86SimpleRegister *count = &regs[(~flags >> 3) & 15];
	const int32_t disp = (int8_t)code[extent - 1];
	*length = insn->size = (uint16_t)extent;
	memcpy(insn->bytes, code, 4);
	memcpy(insn->bytes + extent - 4, code + extent - 4, 4);
	const unsigned kind = flags & 3;
	insn->id = kind == 1 ? X86_INS_SHLX :
		   kind == 2 ? X86_INS_SARX :
			       X86_INS_SHRX;
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	if (kind == 1)
		memcpy(insn->mnemonic, "shlx", 4);
	else if (kind == 2)
		memcpy(insn->mnemonic, "sarx", 4);
	else
		memcpy(insn->mnemonic, "shrx", 4);
	memset(insn->op_str, 0, sizeof(insn->op_str));
	char *out = insn->op_str;
	memcpy(out, dst->name, sizeof(dst->name));
	out += dst->length;
	static const char operand_prefix[]
		__attribute__((section(".cs_x86_amd64_vex_rows"))) =
			", qword ptr [";
	memcpy(out, operand_prefix, sizeof(operand_prefix));
	out += sizeof(operand_prefix) - 1;
	memcpy(out, base->name, sizeof(base->name));
	out = X86_writeCommonDisplacement(out + base->length, disp);
	memcpy(out, "], ", sizeof("], "));
	memcpy(out + 3, count->name, sizeof(count->name));
	if (insn->detail)
		writeBmiShiftDetail(insn->detail, code, 0x48 | rxb, base->reg,
				    dst->reg, count->reg, disp);
	return true;
}

/* The AMD64 iterator has checked all live output options and the memory
 * ModR/M. SIB transfers are defined only in map 0F. */
CAPSTONE_INTERNAL
	__attribute__((nouwtable, section(".cs_x86_amd64_register_text"))) bool
	X86_writeAdmittedMemory64(const uint8_t *code, size_t size,
				  unsigned prefix, cs_insn *insn,
				  uint16_t *length,
				  const struct X86SimpleRegister *regs)
{
	const unsigned op = code[prefix];
	const unsigned map = prefix == 2 ? 1 : code[1] & 31;
	if ((map == 3 && ((op & 0xfe) == 4 || (op & 0xfe) == 0x18)) ||
	    (map == 2 && (op & 0xfe) == 0xa6 && (code[4] & 7) == 4))
		return X86_writeVexLaneMemory64(code, size, insn, length);
	if (map == 2 && op == 0xf7)
		return writeBmiShift64(code, size, insn, length, regs);
	if ((map == 2 && op - 0x18u <= 2) ||
	    (map == 1 &&
	     ((op & 0xfe) == 0x10 ||
	      ((op & 0xfb) == 0x12 && (code[prefix - 1] & 0x7a) == 0x7a))))
		return X86_writeScalarTransfer64(code, size, prefix, insn,
						 length);
	if (prefix == 2) {
		if ((code[3] & 7) == 4)
			return size >= 5 &&
			       writeVexSibTransfer(code, size, 2, insn, length,
						   regs);
		return writeVexBaseMemory(code, size, 2, insn, length, regs);
	}
	if ((code[1] & 31) == 1 && code[3] == 0x28)
		return writeVexIndexedOutput(code, size, insn, length, regs);
	if ((code[4] & 7) == 4)
		return (code[1] & 31) == 1 && size >= 6 &&
		       writeVexSibTransfer(code, size, 3, insn, length, regs);
	return writeVexBaseMemory(code, size, 3, insn, length, regs);
}
#endif
