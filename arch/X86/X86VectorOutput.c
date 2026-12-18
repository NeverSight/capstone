/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

#ifdef CAPSTONE_HAS_X86
#include "../../cs_priv.h"
#if !defined(CAPSTONE_DIET) && !defined(CAPSTONE_X86_REDUCE) && \
	defined(CAPSTONE_USE_SYS_DYN_MEM) && \
	!defined(CAPSTONE_HAS_OSXKERNEL) && !defined(_KERNEL_MODE) && \
	!defined(_WIN32_WCE)
#include "X86SimpleOutput.h"
#include "X86EvexAdmission.h"

#ifdef X86_VECTOR_REGISTER_TOKENS
/* Preserve the following backends' offsets after shrinking register output. */
__asm__(".pushsection .text,\"ax\",@progbits\n"
	".subsection 1\n"
	".fill 64, 1, 0x90\n"
	".popsection");
#endif

struct PaddingOutput {
	unsigned id;
	uint8_t length;
	char mnemonic[8], operands[48];
	uint8_t prefix[4], opcode[4], groups[4];
	unsigned group_count, addr_size, modrm, sib, sib_base, sib_index,
		sib_scale;
	unsigned modrm_offset, disp_offset, disp_size, mem_size, access, base,
		index, scale;
};

#include "X86GenVectorOutput.inc"

#ifdef X86_EVEX_INT_BROADCAST
/* Export the generated rows without changing their internal linkage.
 * C aliases cause Clang to emit these first, moving unrelated lookups. */
__asm__(".globl X86_vex_shift_plans\n"
	".hidden X86_vex_shift_plans\n"
	".set X86_vex_shift_plans, vex_shift_plans\n"
	".globl X86_vex_shift_rows\n"
	".hidden X86_vex_shift_rows\n"
	".set X86_vex_shift_rows, vex_shift_rows");
#endif

#include "X86VectorRegisterOutput.h"

#ifndef CAPSTONE_X86_EVEX_MEMORY_OUTPUT
static bool writeEvexBroadcast(const uint8_t *code, size_t size, cs_insn *insn,
			       uint16_t *insn_size,
			       const struct X86SimpleRegister *regs);
#endif

#if defined(_MSC_VER)
__declspec(noinline)
#elif defined(__GNUC__)
__attribute__((noinline))
#endif
static bool writeEvexOutput(const uint8_t *code, size_t size, cs_insn *insn,
			    uint16_t *insn_size,
			    const struct X86SimpleRegister *address_regs)
{
	if (size >= 6 && code[5] < 0xc0)
#ifdef CAPSTONE_X86_EVEX_MEMORY_OUTPUT
		return X86_writeEvexMemoryDispatch(code, size, insn, insn_size,
						   address_regs);
#else
		return writeEvexBroadcast(code, size, insn, insn_size,
					  address_regs);
#endif
	if (X86_EVEX_REGISTER_PREFIX_REJECTS(code, size))
		return false;
	const unsigned ll = code[3] >> 5;
	const unsigned w = code[2] >> 7;
	const unsigned key = ((code[1] & 15) << 8) | code[4];
	const struct VectorOutputRow *row = evexOutputRow(key, w, ll);
	if (!row || (row->immediate && size < 7))
		return false;
	const unsigned rxb = (~(unsigned)code[1] >> 5) & 7;
	const unsigned regs[] = { ((code[5] >> 3) & 7) | ((rxb & 4) << 1) |
					  (~(unsigned)code[1] & 16),
				  ((~(unsigned)code[2] >> 3) & 15) |
					  ((~(unsigned)code[3] & 8) << 1),
				  (code[5] & 7) | ((rxb & 3) << 3) };
	/* These EVEX.0F3A extracts use r/m as the narrow destination, reg as
     * the full-width source, and reserve vvvv/V'. */
	if (X86_EVEX_REGISTER_EXTRACT(key)) {
		if (X86_EVEX_EXTRACT_SOURCE_REJECTS(code))
			return false;
		const unsigned pair[] = { regs[2], regs[0] };
		return writeVectorRegisters(code, insn, insn_size, row, 4, ll,
					    0x40 | (w << 3) | rxb,
					    (key & 2) != 0, pair, 2);
	}
	return writeVectorRegisters(code, insn, insn_size, row, 4, ll,
				    0x40 | (w << 3) | rxb, ll, regs, 3);
}

#include "X86VexIndexedMemory.h"

static bool writeLegacyRegisterOutput(const uint8_t *code, size_t size,
				      cs_insn *insn, uint16_t *insn_size,
				      bool wide)
{
	if (size < 4)
		return false;
	const bool has_rex = wide && (code[1] & 0xf0) == 0x40;
	const unsigned length = 4 + has_rex;
	if (size < length || code[1 + has_rex] != 0x0f)
		return false;
	const uint8_t opcode = code[2 + has_rex];
	const unsigned plan = legacy_register_plans[opcode];
	const uint8_t modrm = code[3 + has_rex];
	if (!plan || modrm < 0xc0)
		return false;

	const struct VectorOutputRow *row = &legacy_register_rows[plan & 127];
	const uint8_t rex = has_rex ? code[1] : 0;
	const unsigned reg = ((modrm >> 3) & 7) | ((rex & 4) << 1);
	const unsigned rm = (modrm & 7) | ((rex & 1) << 3);
	const unsigned first = plan & 128 ? rm : reg;
	const unsigned second = plan & 128 ? reg : rm;
	*insn_size = insn->size = (uint16_t)length;
	insn->id = row->id;
	memcpy(insn->bytes, code, length);
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	memcpy(insn->mnemonic, row->mnemonic, sizeof(row->mnemonic));
	memset(insn->op_str, 0, sizeof(insn->op_str));
	char *out = writeVectorRegister(insn->op_str, 0, first);
	memcpy(out, ", ", 2);
	writeVectorRegister(out + 2, 0, second);
	if (insn->detail) {
		cs_detail *d = insn->detail;
		memset(d, 0, offsetof(cs_detail, x86) + sizeof(cs_x86));
		memcpy(d->groups, row->groups, sizeof(row->groups));
		d->groups_count = row->group_count;
		cs_x86 *x = &d->x86;
		x->prefix[2] = 0x66;
		x->opcode[0] = 0x0f;
		x->opcode[1] = opcode;
		x->rex = rex;
		x->addr_size = wide ? 8 : 4;
		x->modrm = modrm;
		x->encoding.modrm_offset = (uint8_t)(length - 1);
		x->op_count = 2;
		for (unsigned i = 0; i < 2; ++i) {
			cs_x86_op *op = &x->operands[i];
			op->type = X86_OP_REG;
			op->reg =
				(x86_reg)(X86_REG_XMM0 + (i ? second : first));
			op->size = 16;
			op->access = (cs_ac_type)row->access[i];
		}
	}
	return true;
}

/* The caller has identified a two-byte VEX prefix and RIP-relative ModR/M. */
static bool writeVexRipLoad(const uint8_t *code, size_t size, cs_insn *insn,
			    uint16_t *insn_size)
{
	const uint8_t flags = code[1], opcode = code[2];
	if (size < 8 || (flags & 0x78) != 0x78 ||
	    (opcode != 0x10 && opcode != 0x28 && opcode != 0x6f))
		return false;
	const unsigned map = opcode == 0x10 ? 0 : opcode == 0x28 ? 1 : 2;
	const struct VexRipLoad *row = &vex_rip_loads[map][flags & 7];
	if (!row->id)
		return false;
	const unsigned high = (~(unsigned)flags >> 4) & 8;
	const unsigned dst = high | ((code[3] >> 3) & 7);
	const int32_t displacement = X86_readDisp32(code + 4);
	insn->id = row->id;
	*insn_size = insn->size = 8;
	memcpy(insn->bytes, code, 8);
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	memcpy(insn->mnemonic, row->mnemonic, sizeof(row->mnemonic));
	memset(insn->op_str, 0, sizeof(insn->op_str));
	char *out = writeVectorRegister(insn->op_str, row->length_code, dst);
	memcpy(out, row->address, sizeof(row->address));
	out += row->address_length;
	*X86_writeDisplacement(out, displacement) = ']';
	if (insn->detail) {
		cs_detail *d = insn->detail;
		memset(d, 0, offsetof(cs_detail, x86) + sizeof(cs_x86));
		memcpy(d->groups, row->groups, sizeof(row->groups));
		d->groups_count = row->group_count;
		cs_x86 *x = &d->x86;
		memcpy(x->opcode, code, 2);
		x->rex = (uint8_t)(0x40 | (high >> 1));
		x->addr_size = 8;
		x->modrm = code[3];
		x->disp = displacement;
		x->encoding.modrm_offset = 3;
		x->encoding.disp_offset = 4;
		x->encoding.disp_size = 4;
		x->op_count = 2;
		cs_x86_op *reg = &x->operands[0];
		reg->type = X86_OP_REG;
		reg->reg = (x86_reg)((row->length_code ? X86_REG_YMM0 :
							 X86_REG_XMM0) +
				     dst);
		reg->size = row->reg_size;
		reg->access = (cs_ac_type)row->reg_access;
		cs_x86_op *mem = &x->operands[1];
		mem->type = X86_OP_MEM;
		mem->size = row->mem_size;
		mem->access = (cs_ac_type)row->mem_access;
		mem->mem.base = X86_REG_RIP;
		mem->mem.scale = 1;
		mem->mem.disp = displacement;
	}
	return true;
}

static bool writePaddingOutput(const uint8_t *code, size_t size, cs_insn *insn,
			       uint16_t *insn_size, bool wide)
{
	const bool operand_prefix = code[0] == 0x66;
	unsigned row = 0;
	if (code[0] == 0xf3) {
		if (size < 4 || code[1] != 0x0f || code[2] != 0x1e ||
		    (code[3] & 0xfe) != 0xfa)
			return false;
		row = 8 + (code[3] & 1);
	} else if (operand_prefix && size >= 2 && code[1] == 0x90) {
		row = 5;
	} else {
		const size_t lead = operand_prefix;
		if (size < lead + 3 || code[lead] != 0x0f ||
		    code[lead + 1] != 0x1f)
			return false;
		const uint8_t modrm = code[lead + 2];
		unsigned trailing;
		switch (modrm) {
		case 0x00:
			row = 0;
			trailing = 0;
			break;
		case 0x40:
			row = 1;
			trailing = 1;
			break;
		case 0x44:
			row = 2;
			trailing = 2;
			break;
		case 0x80:
			row = 3;
			trailing = 4;
			break;
		case 0x84:
			row = 4;
			trailing = 5;
			break;
		default:
			return false;
		}
		if (operand_prefix) {
			if (row != 2 && row != 4)
				return false;
			row = row == 2 ? 6 : 7;
		}
		static const uint8_t zero[5] = { 0 };
		if (size < lead + 3 + trailing ||
		    memcmp(code + lead + 3, zero, trailing))
			return false;
	}
	const struct PaddingOutput *p = &padding_rows[wide][row];
	insn->id = p->id;
	*insn_size = insn->size = p->length;
	memcpy(insn->bytes, code, p->length);
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	memcpy(insn->mnemonic, p->mnemonic, sizeof(p->mnemonic));
	memset(insn->op_str, 0, sizeof(insn->op_str));
	memcpy(insn->op_str, p->operands, sizeof(p->operands));
	if (insn->detail) {
		cs_detail *d = insn->detail;
		memset(d, 0, offsetof(cs_detail, x86) + sizeof(cs_x86));
		d->groups_count = (uint8_t)p->group_count;
		memcpy(d->groups, p->groups, sizeof(p->groups));
		cs_x86 *x = &d->x86;
		memcpy(x->prefix, p->prefix, 4);
		memcpy(x->opcode, p->opcode, 4);
		x->addr_size = (uint8_t)p->addr_size;
		x->modrm = (uint8_t)p->modrm;
		x->sib = (uint8_t)p->sib;
		x->sib_base = (x86_reg)p->sib_base;
		x->sib_index = (x86_reg)p->sib_index;
		x->sib_scale = (int8_t)p->sib_scale;
		x->encoding.modrm_offset = (uint8_t)p->modrm_offset;
		x->encoding.disp_offset = (uint8_t)p->disp_offset;
		x->encoding.disp_size = (uint8_t)p->disp_size;
		if (p->mem_size) {
			x->op_count = 1;
			cs_x86_op *m = &x->operands[0];
			m->type = X86_OP_MEM;
			m->size = (uint8_t)p->mem_size;
			m->access = (cs_ac_type)p->access;
			m->mem.base = (x86_reg)p->base;
			m->mem.index = (x86_reg)p->index;
			m->mem.scale = (int)p->scale;
		}
	}
	return true;
}

/* The VEX register plan supplies the public fields for vvvv register operands.
 * Memory forms and unsupported vector widths fall back before any output. */
static bool writeVexRegisterOutput(const uint8_t *code, size_t size,
				   cs_insn *insn, uint16_t *insn_size,
				   unsigned prefix)
{
	const unsigned flags = code[prefix - 1];
	const unsigned map = prefix == 2 ? 1 : code[1] & 31;
	if ((flags & 3) != 1 || !map || map > 3)
		return false;
	const unsigned ll = (flags >> 2) & 1;
	const unsigned w = prefix == 3 && (flags & 0x80);
	const unsigned rxb = (~(unsigned)code[1] >> 5) & (prefix == 2 ? 4 : 7);
	const unsigned modrm = code[prefix + 1];
	const unsigned opcode = code[prefix];
	if (map == 1 && opcode >= 0x71 && opcode <= 0x73) {
		unsigned index = vex_shift_plans[opcode - 0x71]
						[(modrm >> 3) & 7][w * 2 + ll];
		if (!index || size < prefix + 3)
			return false;
		const unsigned regs[] = { (~flags >> 3) & 15,
					  (modrm & 7) | ((rxb & 1) << 3) };
		return writeVectorRegisters(code, insn, insn_size,
					    &vex_shift_rows[index], prefix, ll,
					    0x40 | (w << 3) | rxb, ll, regs, 2);
	}
	const unsigned plan = vex_register_plans[map - 1][code[prefix]];
	const unsigned index = vex_register_widths[plan][w * 2 + ll];
	if (!index)
		return false;
	const struct VectorOutputRow *row = &vex_register_rows[index];
	if (size < prefix + 2 + row->immediate)
		return false;
	const unsigned regs[] = { ((modrm >> 3) & 7) | ((rxb & 4) << 1),
				  (~flags >> 3) & 15,
				  (modrm & 7) | ((rxb & 1) << 3) };
	return writeVectorRegisters(code, insn, insn_size, row, prefix, ll,
				    0x40 | (w << 3) | rxb, ll, regs, 3);
}

bool X86_writeVectorOutput(const uint8_t *code, size_t size, cs_insn *insn,
			   uint16_t *insn_size,
			   const struct X86SimpleRegister *regs, bool wide)
{
	if (code[0] == 0x0f || code[0] == 0xf3 ||
	    (code[0] == 0x66 && size >= 2 &&
	     (code[1] == 0x90 ||
	      (size >= 3 && code[1] == 0x0f && code[2] == 0x1f))))
		return writePaddingOutput(code, size, insn, insn_size, wide);
	if (code[0] == 0x66)
		return writeLegacyRegisterOutput(code, size, insn, insn_size,
						 wide);
	if (code[0] == 0x62)
		return writeEvexOutput(code, size, insn, insn_size, regs);
	if (code[0] == 0xc5 && size >= 4 && (code[3] & 0xc7) == 5)
		return writeVexRipLoad(code, size, insn, insn_size);
	const unsigned prefix = code[0] == 0xc5 ? 2 : 3;
	if (size >= prefix + 2 && code[prefix + 1] >= 0xc0)
		return writeVexRegisterOutput(code, size, insn, insn_size,
					      prefix);
	return writeVexIndexedOutput(code, size, insn, insn_size, regs);
}
/* A regular base, an unmasked destination and a full 128-bit memory tuple.
 * Indexed, absolute and RIP-relative addresses go through the ordinary reader. */
#if defined(_MSC_VER)
__declspec(noinline)
#elif defined(__GNUC__)
__attribute__((noinline))
#endif
#ifdef CAPSTONE_X86_EVEX_MEMORY_OUTPUT
bool X86_writeEvexBroadcastPrechecked(const uint8_t *code, size_t size,
				      cs_insn *insn, uint16_t *insn_size,
				      const struct X86SimpleRegister *regs)
#else
static bool writeEvexBroadcast(const uint8_t *code, size_t size, cs_insn *insn,
			       uint16_t *insn_size,
			       const struct X86SimpleRegister *regs)
#endif
{
	if (
#ifndef CAPSTONE_X86_EVEX_MEMORY_OUTPUT
		size < 6 ||
#endif
		(code[1] & 15) != 2 || (code[2] & 0x7f) != 0x7d ||
		(code[3] & 0x9f) != 8 ||
#ifdef X86_EVEX_INT_BROADCAST
		(code[4] & 0xbf) != 0x1a)
#else
		code[4] != 0x1a)
#endif
		return false;
	const unsigned ll = code[3] >> 5, w = code[2] >> 7;
	const uint8_t modrm = code[5];
	const unsigned mod = modrm >> 6, rm = modrm & 7;
#ifdef X86_EVEX_INT_BROADCAST
	/* These 128-bit tuples broadcast only to YMM or ZMM. */
	if (ll - 1 >= 2 || mod > 1 || (!mod && rm == 5))
#else
	if (ll >= 3 || mod > 1 || (!mod && rm == 5))
#endif
		return false;
	const struct VectorOutputRow *row = &broadcast_rows[w][ll];
#ifdef X86_EVEX_INT_BROADCAST
	if (code[4] == 0x5a)
		row = &integer_broadcast_rows[w][ll];
#endif
	const bool sib = rm == 4;
	const unsigned offset = 6 + sib, length = offset + mod;
	const unsigned rxb = (~(unsigned)code[1] >> 5) & 7;
	if (
#ifndef X86_EVEX_INT_BROADCAST
	    !row->id ||
#endif
	    size < length ||
	    (sib && ((rxb & 2) || code[6] != 0x24)))
		return false;
	const unsigned dst = ((modrm >> 3) & 7) | ((rxb & 4) << 1) |
			     (~(unsigned)code[1] & 16);
	const struct X86SimpleRegister *base = &regs[rm | ((rxb & 1) << 3)];
	const int displacement = mod ? (int8_t)code[offset] * 16 : 0;
	insn->id = row->id;
	*insn_size = insn->size = (uint16_t)length;
#ifdef X86_EVEX_INT_BROADCAST
	/* The complete 6- to 8-byte encoding was checked above. */
	memcpy(insn->bytes, code, 4);
	memcpy(insn->bytes + length - 4, code + length - 4, 4);
#else
	memcpy(insn->bytes, code, length);
#endif
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	memcpy(insn->mnemonic, row->mnemonic, sizeof(row->mnemonic));
	memset(insn->op_str, 0, sizeof(insn->op_str));
	char *out = writeVectorRegister(insn->op_str, ll, dst);
	memcpy(out, ", xmmword ptr [", 15);
	out += 15;
	memcpy(out, base->name, sizeof(base->name));
	out += base->length;
	if (displacement) {
		const unsigned mag = displacement < 0 ?
					     (unsigned)-displacement :
					     (unsigned)displacement;
		memcpy(out, displacement < 0 ? " - 0x" : " + 0x", 5);
		out += 5;
		static const char digits[] = "0123456789abcdef";
		if (mag >= 256)
			*out++ = digits[mag >> 8];
		*out++ = digits[(mag >> 4) & 15];
		*out++ = '0';
	}
	*out = ']';
	if (insn->detail) {
		cs_detail *d = insn->detail;
		memset(d, 0, offsetof(cs_detail, x86) + sizeof(cs_x86));
		d->groups_count = row->group_count;
		memcpy(d->groups, row->groups, sizeof(row->groups));
		cs_x86 *x = &d->x86;
		memcpy(x->opcode, code, sizeof(x->opcode));
		x->rex = (uint8_t)(0x40 | w << 3 | rxb);
		x->addr_size = 8;
		x->modrm = modrm;
		x->encoding.modrm_offset = 5;
		if (mod) {
			x->encoding.disp_offset = (uint8_t)offset;
			x->encoding.disp_size = 1;
		}
		if (sib) {
			x->sib = code[6];
			x->sib_scale = 1;
			x->sib_base = (x86_reg)base->reg;
		}
		x->op_count = 2;
		cs_x86_op *op = &x->operands[0];
		op->type = X86_OP_REG;
		op->size = (uint8_t)(16u << ll);
		static const x86_reg vector_bases[] = { X86_REG_XMM0,
							X86_REG_YMM0,
							X86_REG_ZMM0 };
		op->reg = (x86_reg)(vector_bases[ll] + dst);
		op->access = (cs_ac_type)row->access[0];
		op = &x->operands[1];
		op->type = X86_OP_MEM;
		op->size = 16;
		op->mem.base = (x86_reg)base->reg;
		op->mem.scale = 1;
		op->mem.disp = x->disp = displacement;
		op->access = (cs_ac_type)row->access[1];
	}
	return true;
}

#ifdef X86_MIXED_PUBLIC_ITER_ROUTE
/* These records share the Intel vector writer. VPERMIL needs an immediate
 * and reserves vvvv. Scalar arithmetic takes its second operand from vvvv. */
#define X86_VEX_EXTRA __attribute__((section(".cs_x86_amd64_vex_rows")))
#define X86_VEX_SS_SD(op, spelling) \
	{ X86_INS_V##op##SS, \
	  "v" spelling "ss", \
	  1, \
	  { X86_GRP_AVX }, \
	  { CS_AC_WRITE, CS_AC_READ, CS_AC_READ }, \
	  0 }, \
		{ X86_INS_V##op##SD, \
		  "v" spelling "sd", \
		  1, \
		  { X86_GRP_AVX }, \
		  { CS_AC_WRITE, CS_AC_READ, CS_AC_READ }, \
		  0 }
static const struct VectorOutputRow vex_scalar[] X86_VEX_EXTRA = {
	X86_VEX_SS_SD(ADD, "add"),
	X86_VEX_SS_SD(MUL, "mul"),
	X86_VEX_SS_SD(SUB, "sub"),
	X86_VEX_SS_SD(MIN, "min"),
	X86_VEX_SS_SD(DIV, "div"),
	X86_VEX_SS_SD(MAX, "max"),
	{ X86_INS_VADDSUBPS,
	  "vaddsubps",
	  1,
	  { X86_GRP_AVX },
	  { CS_AC_WRITE, CS_AC_READ, CS_AC_READ },
	  0 },
	{ X86_INS_VMOVQ,
	  "vmovq",
	  1,
	  { X86_GRP_AVX },
	  { CS_AC_WRITE, CS_AC_READ },
	  0 },
};
#undef X86_VEX_SS_SD
#pragma clang section rodata = ".cs_x86_amd64_vex_rows"
#include "X86GenATTVexPermute.inc"
#pragma clang section rodata = ""
#undef X86_VEX_EXTRA

static __attribute__((noinline, nouwtable,
		      section(".cs_x86_amd64_register_text"))) bool
writeScalarVexRegisters(const uint8_t *code, size_t size, unsigned prefix,
			cs_insn *insn, uint16_t *length)
{
	const bool vex2 = prefix == 2;
	const unsigned map = vex2 ? 1 : code[1] & 31;
	const unsigned op = code[prefix], mr = code[prefix + 1];
	const unsigned flags = code[prefix - 1] & (vex2 ? 127 : 255);
	const unsigned rxb = (~(unsigned)code[1] >> 5) & (vex2 ? 4 : 7);
	const unsigned dst = ((mr >> 3) & 7) | ((rxb & 4) << 1);
	const unsigned src = (mr & 7) | ((rxb & 1) << 3);
	const unsigned pair[] = { dst, src };
	const unsigned ll = (flags >> 2) & 1;
	if (map == 3 && (op & 0xfe) == 4 && (flags & 0xfb) == 0x79 && size >= 6)
		return writeVectorRegisters(code, insn, length,
					    &att_vex_permute_rows[op & 1], 3,
					    ll, 0x40 | rxb, ll, pair, 2);
	if (map != 1)
		return false;
	if (op == 0x7e && flags == 0x7a)
		return writeVectorRegisters(code, insn, length, &vex_scalar[13],
					    prefix, 0, 0x40 | rxb, 0, pair, 2);
	unsigned index;
	if (op == 0xd0 && (flags & 0x83) == 3) {
		index = 12;
	} else {
		if ((flags & 0x86) != 2 || (op - 0x58u >= 2 && op - 0x5cu >= 4))
			return false;
		index = 2 * (op - (op < 0x5c ? 0x58 : 0x5a)) + (flags & 1);
	}
	const unsigned triple[] = { dst, (~flags >> 3) & 15, src };
	return writeVectorRegisters(code, insn, length, &vex_scalar[index],
				    prefix, ll, 0x40 | rxb, ll, triple, 3);
}
#endif

#ifdef X86_MIXED_PUBLIC_ITER_ROUTE
/* This entry receives only bare EVEX and VEX. Register records and RIP
 * loads retain their shared writers. Indexed FMA and VMOVAPS precede
 * the base and SIB records just as they do in the general iterator. */
CAPSTONE_INTERNAL
	__attribute__((nouwtable, section(".cs_x86_amd64_transfer_text"))) bool
	X86_writeAdmittedVector64(const uint8_t *code, size_t size,
				  cs_insn *insn, uint16_t *length,
				  const struct X86SimpleRegister *regs,
				  bool wide)
{
	(void)wide;
	if (code[0] == 0x62) {
		if (size >= 6 && code[5] < 0xc0 &&
		    (((code[1] & 15) == 2 &&
		      (code[4] - 0x18u <= 2 ||
		       ((code[4] - 0xa6u < 3 || code[4] == 0xb8) &&
			(code[3] & 0xe7) == 0x40 && (code[2] & 7) == 5 &&
			(code[4] < 0xa8 || (code[3] & 0x10) ||
			 (code[5] & 7) == 4)))) ||
		     ((code[1] & 15) == 1 &&
		      ((code[4] & 0xfb) == 0x12 ||
		       ((code[3] & 7) && (code[4] & 0xfe) == 0x10)))))
			return X86_writeScalarTransfer64(code, size, 4, insn,
							 length);
		return writeEvexOutput(code, size, insn, length, regs);
	}
	const unsigned prefix = code[0] == 0xc5 ? 2 : 3;
	if (size < prefix + 2)
		return false;
	const unsigned modrm = code[prefix + 1];
	if (modrm >= 0xc0) {
		if (prefix == 2 && code[2] == 0x90 && (code[1] & 0xfe) == 0xf8)
			return X86_writeMaskCopy64(code, insn, length);
		/* Packed and FMA registers use pp=66. The two immediate
         * permutations are the only map 0F3A exceptions. */
		if ((code[prefix - 1] & 3) == 1 &&
		    !(prefix == 3 && (code[1] & 31) == 3 &&
		      (code[3] & 0xfe) == 4))
			return writeVexRegisterOutput(code, size, insn, length,
						      prefix);
		return writeScalarVexRegisters(code, size, prefix, insn,
					       length);
	}
	if (prefix == 2 && (modrm & 0xc7) == 5 &&
	    (code[2] == 0x10 || code[2] == 0x28 || code[2] == 0x6f))
		return writeVexRipLoad(code, size, insn, length);
	if ((modrm & 7) == 4 &&
	    (prefix == 2 ? code[2] == 0x28 :
			   ((code[1] & 31) == 2 && code[3] == 0xa8)))
		return writeVexIndexedOutput(code, size, insn, length, regs);
	return X86_writeAdmittedMemory64(code, size, prefix, insn, length,
					 regs);
}

CAPSTONE_INTERNAL
__attribute__((nouwtable, section(".cs_x86_pe32_vex_register_text"))) bool
X86_writeAdmittedVector32(const uint8_t *code, size_t size, cs_insn *insn,
			  uint16_t *insn_size,
			  const struct X86SimpleRegister *regs, bool wide)
{
	(void)regs;
	(void)wide;
	const unsigned prefix = code[0] == 0xc5 ? 2 : 3;
	return writeVexRegisterOutput(code, size, insn, insn_size, prefix);
}
#endif
#endif
#endif
