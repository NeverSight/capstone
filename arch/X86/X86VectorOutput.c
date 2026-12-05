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

static inline bool writeLegacyRegisterOutput(const uint8_t *code, size_t size,
				      cs_insn *insn, uint16_t *insn_size,
				      bool wide, bool att)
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
	const bool rm_first = ((plan & 128) != 0) != att;
	const unsigned first = rm_first ? rm : reg;
	const unsigned second = rm_first ? reg : rm;
	*insn_size = insn->size = (uint16_t)length;
	insn->id = row->id;
	memcpy(insn->bytes, code, length);
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	memcpy(insn->mnemonic, row->mnemonic, sizeof(row->mnemonic));
	memset(insn->op_str, 0, sizeof(insn->op_str));
	char *out = insn->op_str;
	if (att)
		*out++ = '%';
	out = writeVectorRegister(out, 0, first);
	memcpy(out, ", %", att ? 3 : 2);
	writeVectorRegister(out + (att ? 3 : 2), 0, second);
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
			op->access = (cs_ac_type)row->access[i ^ att];
		}
	}
	return true;
}

#ifdef CAPSTONE_X86_MIXED_ITERATOR
bool X86_writeAttLegacyRegisters(const uint8_t *code, size_t size,
				 cs_insn *insn, uint16_t *insn_size, bool wide)
{
	return writeLegacyRegisterOutput(code, size, insn, insn_size, wide, true);
}
#endif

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

#define X86_VEX_REGISTER_PLAN writeVexRegisterOutput
#define X86_WRITE_VEX_REGISTERS writeVectorRegisters
#include "X86VexRegisterPlanImpl.h"
#undef X86_WRITE_VEX_REGISTERS
#undef X86_VEX_REGISTER_PLAN

#ifdef CAPSTONE_X86_MIXED_ITERATOR
#include "X86OutputOptions.h"
#include "X86UnsignedImmediate.h"

static bool writeAttVectorRegisters(const uint8_t *code, cs_insn *insn,
		uint16_t *insn_size, const struct VectorOutputRow *row,
		unsigned prefix, unsigned ll, unsigned rex, unsigned first_ll,
		const unsigned *regs, unsigned reg_count)
{
	startVectorRegisters(code, insn, insn_size, row, prefix);
	char *out = insn->op_str;
	if (row->immediate) {
		*out++ = '$';
		out = writeUnsignedImmediate(out, code[prefix + 2]);
		memcpy(out, ", ", 2);
		out += 2;
	}
	for (unsigned n = reg_count; n; --n) {
		*out++ = '%';
		out = writeVectorRegister(out, n == 1 ? first_ll : ll, regs[n - 1]);
		if (n > 1) {
			memcpy(out, ", ", 2);
			out += 2;
		}
	}
	if (insn->detail) {
		cs_x86 *x = startVectorRegisterDetail(code, insn, row, prefix, rex, reg_count);
		for (unsigned i = 0; i < reg_count; ++i) {
			const unsigned width = i ? ll : first_ll;
			const struct X86SimpleRegister *reg = &vector_register_tokens[width][regs[i]];
			setVectorRegisterOperand(&x->operands[x->op_count - 1 - i],
						 reg, width, row->access[i]);
		}
		if (row->immediate) {
			cs_x86_op *imm = &x->operands[0];
			imm->type = X86_OP_IMM;
			imm->imm = code[prefix + 2];
			imm->access = (cs_ac_type)row->access[reg_count];
			imm->size = 1;
			x->encoding.imm_offset = (uint8_t)(prefix + 2);
			x->encoding.imm_size = 1;
		}
	}
	return true;
}

#define X86_VEX_REGISTER_PLAN writeAttVexRegisterOutput
#define X86_WRITE_VEX_REGISTERS writeAttVectorRegisters
#include "X86VexRegisterPlanImpl.h"
#undef X86_WRITE_VEX_REGISTERS
#undef X86_VEX_REGISTER_PLAN

#define X86_VEX32_REGISTER_MOVES
#include "X86GenVex32MemoryOutput.inc"
#undef X86_VEX32_REGISTER_MOVES

bool X86_tryAttVexOutput(cs_struct *handle, const uint8_t *code, size_t size,
			 cs_insn *insn, uint16_t *insn_size)
{
	const bool wide = handle->mode == CS_MODE_64;
	const unsigned prefix = code[0] == 0xc5 ? 2 : 3;
	if (size < prefix + 2)
		return false;
	/* In 32-bit mode these rows use only low vector registers, with W clear. */
	if (!wide && (prefix == 2 ? (code[1] & 0xc0) != 0xc0 :
			(code[1] & 0xe0) != 0xe0 || (code[2] & 0xc0) != 0x40))
		return false;
	if (X86_OUTPUT_UNSUPPORTED_FOR(handle, !wide && handle->mode != CS_MODE_32,
				       handle->syntax != CS_OPT_SYNTAX_ATT,
				       X86_ATT_printInst))
		return false;
	if (code[prefix + 1] < 0xc0)
		return X86_writeAttVexMemory(code, size, prefix, wide, insn, insn_size);
	/* Both directions of VMOVDQA and VMOVDQU share these generated register
	 * records. W=1, other maps and encodings naming vvvv retain the decoder. */
	const unsigned flags = code[prefix - 1], opcode = code[prefix], pp = flags & 3;
	if ((opcode & 0xef) == 0x6f && (flags & 0x78) == 0x78 &&
	    (pp == 1 || pp == 2) &&
	    (prefix == 2 || ((code[1] & 31) == 1 && !(flags & 0x80)))) {
		const unsigned rxb = (~(unsigned)code[1] >> 5) & (prefix == 2 ? 4 : 7);
		const unsigned modrm = code[prefix + 1], ll = (flags >> 2) & 1;
		const unsigned reg = ((modrm >> 3) & 7) | ((rxb & 4) << 1);
		const unsigned rm = (modrm & 7) | ((rxb & 1) << 3);
		const unsigned regs[] = { opcode == 0x6f ? reg : rm, opcode == 0x6f ? rm : reg };
		writeAttVectorRegisters(code, insn, insn_size, &vex32_move_rows[pp - 1],
					prefix, ll, wide ? 0x40 | rxb : 0, ll, regs, 2);
		if (!wide && insn->detail)
			insn->detail->x86.addr_size = 4;
		return true;
	}
	if (!writeAttVexRegisterOutput(code, size, insn, insn_size, prefix))
		return false;
	if (!wide && insn->detail) {
		insn->detail->x86.rex = 0;
		insn->detail->x86.addr_size = 4;
	}
	return true;
}
#endif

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
						 wide, false);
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
		(code[3] & 0x9f) != 8 || code[4] != 0x1a)
		return false;
	const unsigned ll = code[3] >> 5, w = code[2] >> 7;
	const uint8_t modrm = code[5];
	const unsigned mod = modrm >> 6, rm = modrm & 7;
	if (ll >= 3 || mod > 1 || (!mod && rm == 5))
		return false;
	const struct VectorOutputRow *row = &broadcast_rows[w][ll];
	const bool sib = rm == 4;
	const unsigned offset = 6 + sib, length = offset + mod;
	const unsigned rxb = (~(unsigned)code[1] >> 5) & 7;
	if (!row->id || size < length ||
	    (sib && ((rxb & 2) || code[6] != 0x24)))
		return false;
	const unsigned dst = ((modrm >> 3) & 7) | ((rxb & 4) << 1) |
			     (~(unsigned)code[1] & 16);
	const struct X86SimpleRegister *base = &regs[rm | ((rxb & 1) << 3)];
	const int displacement = mod ? (int8_t)code[offset] * 16 : 0;
	insn->id = row->id;
	*insn_size = insn->size = (uint16_t)length;
	memcpy(insn->bytes, code, length);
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

#endif
#endif
