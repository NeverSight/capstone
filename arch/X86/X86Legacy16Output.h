/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

/* Exact CS_MODE_16 on the mixed static public iterator. Keep this reader
 * and its plans outside the PE32/AMD64 instruction and data sections. */
#ifdef CS_X86_WORD_LEGACY16
#define X86_LEGACY16_FALLBACK X86_disasmIterOrdinary
#else
#define X86_LEGACY16_FALLBACK cs_disasm_iter_default
#pragma clang section text = ".cs_x86_legacy16_text" rodata = \
	".cs_x86_legacy16_rodata"
#endif
#include "X86OutputOptions.h"
#define X86_VEX_HEX_BYTE_PAIRS
#include "X86SimpleOutput.h"
#undef X86_VEX_HEX_BYTE_PAIRS

struct Legacy16Plans {
	uint16_t primary[2][256], near_jcc[16], escaped[2][5], shift[2][8],
		unary[3][6];
};

/* MOVS has two implicit addresses and REP adds a counter read/write. */
struct Legacy16String {
	uint16_t id;
	char mnemonic[12], operands[36];
	uint16_t reads[5], writes[3];
	uint8_t read_count, write_count;
	uint64_t flags;
	struct {
		uint16_t segment, base;
		uint8_t size, access;
	} ops[2];
};
#include "X86GenLegacy16.inc"

static inline uint32_t legacy16Value(const uint8_t *p, unsigned width)
{
	if (width == 1)
		return p[0];
	if (width == 2)
		return (uint16_t)(p[0] | p[1] << 8);
	return (uint32_t)X86_readDisp32(p);
}

/* Only logical group-1 operations mask a sign-extended imm8 back
 * to operand width in the public record. */
static inline int64_t legacy16SignExtended(const struct X86SimpleOutput *row,
					   int8_t value, bool op32)
{
	if (row->id == X86_INS_OR || row->id == X86_INS_AND ||
	    row->id == X86_INS_XOR)
		return op32 ? (uint32_t)value : (uint16_t)value;
	return value;
}

/* Only the high byte can have a leading zero nibble. The second
 * store overwrites it for a one-digit result. */
static inline char *legacy16Top(char *out, unsigned byte)
{
	const char *pair = x86_hex_byte_pairs + 2 * byte;
	*out = pair[0];
	out += byte >= 16;
	*out++ = pair[1];
	return out;
}

/* Both printers use this for addresses, immediates and far pointers.
 * Keep one copy of the variable-length conversion. */
static __attribute__((noinline)) char *legacy16Unsigned(char *out, uint32_t n,
							bool hex)
{
	if (!hex && n <= HEX_THRESHOLD) {
		*out++ = (char)('0' + n);
		return out;
	}
	memcpy(out, "0x", 2);
	out += 2;
	if (n < 256)
		return legacy16Top(out, n);
	if (n < 65536)
		out = legacy16Top(out, n >> 8);
	else {
		if (n < 0x1000000)
			out = legacy16Top(out, n >> 16);
		else {
			out = legacy16Top(out, n >> 24);
			memcpy(out, x86_hex_byte_pairs + 2 * ((n >> 16) & 255),
			       2);
			out += 2;
		}
		memcpy(out, x86_hex_byte_pairs + 2 * ((n >> 8) & 255), 2);
		out += 2;
	}
	memcpy(out, x86_hex_byte_pairs + 2 * (n & 255), 2);
	return out + 2;
}

static inline char *legacy16Number(char *out, int64_t n)
{
	if (n < 0)
		*out++ = '-';
	return legacy16Unsigned(out, (uint32_t)(n < 0 ? -n : n), false);
}

static inline char *
legacy16Register(char *out, const struct X86SimpleRegister *r, bool att)
{
	if (att)
		*out++ = '%';
	memcpy(out, r->name, sizeof(r->name));
	return out + r->length;
}

/* A scan publishes exactly the checked 1..15 bytes. For lengths of
 * four or more the first and last chunks can overlap, never overread. */
static inline __attribute__((always_inline)) void
legacy16CopyScan(cs_insn *insn, const uint8_t *code, unsigned length)
{
	if (length <= 2) {
		if (length == 2)
			memcpy(insn->bytes, code, 2);
		else
			insn->bytes[0] = code[0];
	} else if (length == 3) {
		memcpy(insn->bytes, code, 2);
		insn->bytes[2] = code[2];
	} else if (length < 8) {
		memcpy(insn->bytes, code, 4);
		memcpy(insn->bytes + length - 4, code + length - 4, 4);
	} else {
		memcpy(insn->bytes, code, 8);
		memcpy(insn->bytes + length - 8, code + length - 8, 8);
	}
}

static inline __attribute__((always_inline)) void
legacy16Header(cs_insn *insn, const uint8_t *code, unsigned length, unsigned id,
	       const char *mnemonic)
{
	insn->id = id;
	insn->size = (uint16_t)length;
	copy_insn_bytes(insn, code, true);
	memset(insn->mnemonic, 0, sizeof(insn->mnemonic));
	memcpy(insn->mnemonic, mnemonic, sizeof(legacy16_rows[0].mnemonic));
	memset(insn->op_str, 0, sizeof(insn->op_str));
}

static inline __attribute__((always_inline)) void
legacy16Record(cs_insn *insn, const uint8_t *code, unsigned length,
	       const struct X86SimpleOutput *row)
{
	legacy16Header(insn, code, length, row->id, row->mnemonic);
}

static bool legacy16String(const uint8_t *code, cs_insn *insn,
			   cs_detail *detail, bool rep, bool att)
{
	const uint8_t opcode = code[rep];
	const struct Legacy16String *row =
		&legacy16_strings[att][rep][opcode & 1];
	legacy16Header(insn, code, 1 + rep, row->id, row->mnemonic);
	memcpy(insn->op_str, row->operands, sizeof(row->operands));
	if (detail) {
		memset(detail, 0, offsetof(cs_detail, x86) + sizeof(cs_x86));
		memcpy(detail->regs_read, row->reads, sizeof(row->reads));
		memcpy(detail->regs_write, row->writes, sizeof(row->writes));
		detail->regs_read_count = row->read_count;
		detail->regs_write_count = row->write_count;
		cs_x86 *x = &detail->x86;
		if (rep)
			x->prefix[0] = X86_PREFIX_REP;
		x->opcode[0] = opcode;
		x->addr_size = 2;
		x->eflags = row->flags;
		x->op_count = 2;
		for (unsigned i = 0; i < 2; ++i) {
			cs_x86_op *o = &x->operands[i];
			o->type = X86_OP_MEM;
			o->size = row->ops[i].size;
			o->access = (cs_ac_type)row->ops[i].access;
			o->mem.base = (x86_reg)row->ops[i].base;
			o->mem.segment = (x86_reg)row->ops[i].segment;
			o->mem.scale = 1;
		}
	}
	return true;
}

/* A far pointer encodes the offset before the selector, but both printers
 * place the selector first and report its encoding as the last immediate. */
static bool legacy16Far(const uint8_t *code, size_t size, cs_insn *insn,
			cs_detail *detail, const struct X86SimpleOutput *row,
			unsigned at, bool op32, bool att)
{
	const unsigned width = 2u << op32;
	if (size < at + width + 2)
		return false;
	uint8_t opcode = code[at - 1];
	uint32_t offset = legacy16Value(code + at, width);
	uint32_t selector = legacy16Value(code + at + width, 2);
	legacy16Record(insn, code, at + width + 2, row);
	char *out = insn->op_str;
	if (att)
		*out++ = '$';
	out = legacy16Unsigned(out, selector, att);
	if (opcode == 0xea)
		*out++ = ':';
	else {
		memcpy(out, ", ", 2);
		out += 2;
	}
	if (att)
		*out++ = '$';
	legacy16Unsigned(out, offset, att);
	if (detail) {
		X86_writeSimpleDetail(detail, row, opcode, 0, 0, 0, 0);
		cs_x86 *x = &detail->x86;
		if (op32)
			x->prefix[2] = X86_PREFIX_OPSIZE;
		x->operands[0].type = x->operands[1].type = X86_OP_IMM;
		x->operands[0].imm = selector;
		x->operands[1].imm = offset;
	}
	return true;
}

struct Legacy16Operand {
	const struct X86SimpleRegister *reg;
	unsigned width;
};

static inline char *legacy16Operand(char *out, const struct Legacy16Operand *op,
				    int64_t imm, bool att)
{
	if (op->reg)
		return legacy16Register(out, op->reg, att);
	if (att)
		*out++ = '$';
	return legacy16Number(out, imm);
}

static inline void legacy16SetImmediate(cs_x86 *x, unsigned i, int64_t imm,
					unsigned offset, unsigned width)
{
	x->operands[i].type = X86_OP_IMM;
	x->operands[i].imm = imm;
	x->operands[i].access = 0;
	x->encoding.imm_offset = (uint8_t)offset;
	x->encoding.imm_size = (uint8_t)width;
}

/* Both dialects share the address reader. The row gives the public operand
 * order, not the order in which the fields occurred in the encoding. */
static bool legacy16Memory(const uint8_t *code, size_t size, cs_insn *insn,
			   cs_detail *detail, unsigned at,
			   const struct X86SimpleOutput *row,
			   struct Legacy16Operand other, bool reg_first,
			   bool addr32, bool op32, bool att, unsigned segment)
{
	/* A0-A3 carry an unsigned address in place of ModR/M. */
	const uint8_t opcode = code[at - 1];
	const bool moffs = (opcode & 0xfc) == 0xa0;
	const uint8_t mr = moffs ? 0 : code[at];
	const unsigned mod = mr >> 6, rm = mr & 7;
	const bool sib = addr32 && rm == 4;
	const bool absolute = moffs || (!mod && !addr32 && rm == 6);
	const unsigned offset = at + !moffs + sib;
	const unsigned width = mod == 2 || absolute ? (addr32 ? 4 : 2) : mod;
	const unsigned tail = offset + width;
	if (size < tail + other.width || (addr32 && !mod && rm == 5))
		return false;
	const struct X86SimpleRegister *base = NULL, *index = NULL;
	unsigned scale = 0;
	if (addr32 && !moffs) {
		unsigned b = rm;
		if (sib) {
			const uint8_t s = code[offset - 1];
			b = s & 7;
			const unsigned i = (s >> 3) & 7;
			scale = s >> 6;
			if ((!mod && b == 5) || (i == 4 && s != 0x24))
				return false;
			if (i != 4)
				index = &legacy16_regs[2][i];
		}
		base = &legacy16_regs[2][b];
	} else if (!absolute) {
		static const uint8_t bases[] = { 3, 3, 5, 5, 6, 7, 5, 3 };
		base = &legacy16_regs[1][bases[rm]];
		if (rm < 4)
			index = &legacy16_regs[1][6 + (rm & 1)];
	}
	const bool escaped = at >= 2 && code[at - 2] == 0x0f;
	int64_t imm = 0;
	if (other.width) {
		imm = legacy16Value(code + tail, other.width);
		if (opcode == 0x83)
			imm = legacy16SignExtended(row, (int8_t)imm, op32);
	}
	int64_t disp = 0;
	if (moffs)
		disp = legacy16Value(code + offset, width);
	else if (width == 1)
		disp = (int8_t)code[offset];
	else if (width == 2)
		disp = (int16_t)legacy16Value(code + offset, 2);
	else if (width == 4)
		disp = X86_readDisp32(code + offset);
	const uint32_t address = addr32 ? (uint32_t)disp : (uint16_t)disp;
	legacy16Record(insn, code, tail + other.width, row);
	char *out = insn->op_str;
	if (reg_first) {
		out = legacy16Operand(out, &other, imm, att);
		memcpy(out, ", ", 2);
		out += 2;
	}
	if (!att && opcode != 0x8d) {
		const unsigned n = row->ops[reg_first].size;
		if (n == 4) {
			memcpy(out, "dword ptr ", 10);
			out += 10;
		} else {
			memcpy(out, n == 1 ? "byte ptr " : "word ptr ", 9);
			out += 9;
		}
	}
	if (segment) {
		out = legacy16Register(out, &legacy16_segments[segment - 1],
				       att);
		*out++ = ':';
	}
	if (att) {
		if (absolute)
			out = legacy16Unsigned(out, address, false);
		else {
			if (disp)
				out = legacy16Number(out, disp);
			*out++ = '(';
			out = legacy16Register(out, base, true);
			if (index) {
				memcpy(out, ", ", 2);
				out += 2;
				out = legacy16Register(out, index, true);
				if (scale) {
					memcpy(out, ", ", 2);
					out += 2;
					*out++ = (char)('0' + (1u << scale));
				}
			}
			*out++ = ')';
		}
	} else {
		*out++ = '[';
		if (absolute)
			out = legacy16Unsigned(out, address, false);
		else {
			out = legacy16Register(out, base, false);
			if (index)
				out = X86_writeScaledIndex(out, index, scale);
			out = X86_writeDisplacement(out, (int32_t)disp);
		}
		*out++ = ']';
	}
	if (!reg_first && row->operand_count == 2) {
		memcpy(out, ", ", 2);
		legacy16Operand(out + 2, &other, imm, att);
	}
	if (detail) {
		unsigned reg = other.reg ? other.reg->reg : 0;
		X86_writeSimpleDetail(detail, row, escaped ? 0x0f : opcode, 0,
				      mr, reg_first ? reg : 0,
				      reg_first ? 0 : reg);
		cs_x86 *x = &detail->x86;
		if (escaped)
			x->opcode[1] = opcode;
		if (segment)
			x->prefix[1] = code[0];
		if (op32)
			x->prefix[2] = X86_PREFIX_OPSIZE;
		if (addr32) {
			x->prefix[3] = X86_PREFIX_ADDRSIZE;
			x->addr_size = 4;
		}
		x->encoding.modrm_offset = moffs ? 0 : (uint8_t)at;
		if (other.width)
			legacy16SetImmediate(x, !reg_first, imm, tail,
					     other.width);
		cs_x86_op *mem = &x->operands[reg_first];
		mem->type = X86_OP_MEM;
		if (segment)
			mem->mem.segment =
				(x86_reg)legacy16_segments[segment - 1].reg;
		if (base)
			mem->mem.base = (x86_reg)base->reg;
		if (index)
			mem->mem.index = (x86_reg)index->reg;
		mem->mem.scale = 1 << scale;
		mem->mem.disp = x->disp = disp;
		if (width) {
			x->encoding.disp_offset = (uint8_t)offset;
			x->encoding.disp_size = (uint8_t)width;
		}
		if (sib) {
			x->sib = code[offset - 1];
			x->sib_base = mem->mem.base;
			x->sib_index = mem->mem.index;
			x->sib_scale = (int8_t)mem->mem.scale;
		}
	}
	return true;
}

static inline __attribute__((always_inline)) bool
legacy16Immediate(const uint8_t *code, size_t size, cs_insn *insn,
		  cs_detail *detail, unsigned lead, uint8_t opcode, bool op32,
		  bool addr32, bool att, unsigned segment)
{
	const struct Legacy16Plans *plans = &legacy16_plans[att];
	unsigned offset = lead + 1;
	bool byte = !(opcode & 1);
	unsigned r = 0, pair;
	uint8_t mr = 0;
	const bool shift = opcode == 0xc1 || opcode == 0xd1;
	if ((opcode & 0xf0) == 0xb0) {
		byte = opcode < 0xb8;
		pair = byte ? 0x88 : 0x89;
		r = opcode & 7;
	} else if ((opcode & 0xc6) == 4 || (opcode & 0xfe) == 0xa8) {
		pair = opcode < 0x40 ? opcode & 0x39 : opcode - 0x24;
	} else if (opcode == 0x80 || opcode == 0x81 || opcode == 0x83 ||
		   shift || (opcode & 0xfe) == 0xf6 ||
		   (opcode & 0xfe) == 0xc6) {
		if (size <= offset)
			return false;
		mr = code[offset++];
		if ((opcode & 0xfe) == 0xc6) {
			if (mr & 0x38)
				return false;
			pair = opcode & 1 ? 0x89 : 0x88;
		} else {
			if (opcode >= 0xf6 && (mr & 0x38)) {
				const unsigned group = (mr >> 3) & 7;
				if (group == 1)
					return false;
				const unsigned bank = byte ? 0 : 1 + op32;
				const struct X86SimpleOutput *row =
					&legacy16_rows[plans->unary[bank]
								   [group - 2]];
				if (mr < 0xc0)
					return legacy16Memory(
						code, size, insn, detail,
						offset - 1, row,
						(struct Legacy16Operand){ 0 },
						false, addr32, op32, att,
						segment);
				if (segment || addr32)
					return false;
				const struct X86SimpleRegister *reg =
					&legacy16_regs[bank][mr & 7];
				legacy16Record(insn, code, offset, row);
				legacy16Register(insn->op_str, reg, att);
				if (detail) {
					X86_writeSimpleDetail(detail, row,
							      opcode, 0, mr,
							      reg->reg, 0);
					if (op32)
						detail->x86.prefix[2] =
							X86_PREFIX_OPSIZE;
					detail->x86.encoding.modrm_offset =
						(uint8_t)(offset - 1);
				}
				return true;
			}
			pair = (opcode >= 0xf6 ? 0x84 : (mr & 0x38)) |
			       (opcode & 1);
		}
		r = mr & 7;
	} else if ((opcode & 0xfc) == 0xa0) {
		/* The MOV pair gives the accumulator order in either syntax. */
		pair = 0x88 | ((opcode & 3) ^ 2);
		const unsigned plan = plans->primary[op32][pair];
		const struct X86SimpleRegister *acc =
			&legacy16_regs[byte ? 0 : 1 + op32][0];
		return legacy16Memory(code, size, insn, detail, offset,
				      &legacy16_rows[plan >> 2],
				      (struct Legacy16Operand){ .reg = acc },
				      (plan & 3) == X86_SIMPLE_REG_RM, addr32,
				      op32, att, segment);
	} else
		return false;
	const unsigned width = opcode == 0xd1		       ? 0 :
			       byte || shift || opcode == 0x83 ? 1 :
								 2u << op32;
	const unsigned index = shift ? plans->shift[op32][(mr >> 3) & 7] :
				       plans->primary[op32][pair] >> 2;
	const struct X86SimpleOutput *row = &legacy16_rows[index];
	if (offset == lead + 2 && mr < 0xc0) {
		if (shift)
			return false;
		return legacy16Memory(
			code, size, insn, detail, offset - 1, row,
			(struct Legacy16Operand){ .width = width }, att, addr32,
			op32, att, segment);
	}
	if (segment || addr32 || size < offset + width)
		return false;
	const struct X86SimpleRegister *reg =
		&legacy16_regs[byte ? 0 : 1 + op32][r];
	int64_t value = width ? legacy16Value(code + offset, width) : 1;
	if (opcode == 0x83)
		value = legacy16SignExtended(row, (int8_t)value, op32);
	legacy16Record(insn, code, offset + width, row);
	char *out = insn->op_str;
	if (att) {
		*out++ = '$';
		out = legacy16Number(out, value);
		memcpy(out, ", ", 2);
		legacy16Register(out + 2, reg, true);
	} else {
		out = legacy16Register(out, reg, false);
		memcpy(out, ", ", 2);
		legacy16Number(out + 2, value);
	}
	if (detail) {
		X86_writeSimpleDetail(detail, row, opcode, 0, mr,
				      att ? 0 : reg->reg, att ? reg->reg : 0);
		cs_x86 *x = &detail->x86;
		if (op32)
			x->prefix[2] = X86_PREFIX_OPSIZE;
		x->encoding.modrm_offset = mr ? (uint8_t)(1 + op32) : 0;
		legacy16SetImmediate(x, !att, value, width ? offset : 0, width);
		if (!width)
			x->operands[!att].size = att ? 1 : x->operands[0].size;
	}
	return true;
}

static inline bool legacy16SegmentPrefix(uint8_t opcode)
{
	return (opcode & 0xe7) == 0x26 || (opcode & 0xfe) == 0x64;
}

static inline __attribute__((always_inline)) bool
legacy16Read(const uint8_t *code, size_t size, cs_insn *insn, cs_detail *detail,
	     bool att)
{
	const struct Legacy16Plans *plans = &legacy16_plans[att];
	unsigned lead = 0, segment = 0;
	uint8_t opcode = code[0];
	/* Size prefixes have dedicated maps. A leading string operation or
	 * segment override belongs to the unprojected part of map zero. */
	bool op32 = false, addr32 = false;
	if ((opcode & 0xfe) != 0x66 && !plans->primary[0][opcode]) {
		if ((opcode & 0xfe) == 0xa4 ||
		    (opcode == 0xf3 && size > 1 && (code[1] & 0xfe) == 0xa4))
			return legacy16String(code, insn, detail,
					      opcode == 0xf3, att);
		if (legacy16SegmentPrefix(opcode)) {
			if (size < 2)
				return false;
			segment = opcode >= 0x64 ? 5 + (opcode & 1) :
						   1 + ((opcode >> 3) & 3);
			opcode = code[++lead];
		}
	}
	if ((opcode & 0xfe) == 0x66) {
		if (size <= ++lead)
			return false;
		addr32 = opcode == 0x67;
		op32 = !addr32;
		if (code[lead] == (opcode ^ 1)) {
			if (size <= ++lead)
				return false;
			op32 = addr32 = true;
		}
		opcode = code[lead];
	}
	unsigned plan = plans->primary[op32][opcode];
	const bool escaped = opcode == 0x0f;
	const bool segment_move = (opcode == 0x8c || opcode == 0x8e);
	unsigned at = lead + 1;
	uint8_t sub = 0;
	if (!plan) {
		if (!escaped)
			return legacy16Immediate(code, size, insn, detail, lead,
						 opcode, op32, addr32, att,
						 segment);
		if (size <= at)
			return false;
		sub = code[at++];
		if (!op32 && (sub & 0xf0) == 0x80)
			plan = (plans->near_jcc[sub & 15] << 2) |
			       X86_SIMPLE_RELATIVE;
		else if (sub == 0xaf || (sub & 0xf6) == 0xb6) {
			const unsigned bank =
				sub == 0xaf ? 4 : ((sub >> 2) & 2) + (sub & 1);
			plan = (plans->escaped[op32][bank] << 2) |
			       (att ? X86_SIMPLE_RM_REG : X86_SIMPLE_REG_RM);
		} else
			return false;
	}
	const struct X86SimpleOutput *row = &legacy16_rows[plan >> 2];
	/* Embedded registers do not carry an immediate or ModR/M. */
	if ((opcode & 0xe0) == 0x40) {
		if (segment || addr32)
			return false;
		const struct X86SimpleRegister *reg =
			&legacy16_regs[1 + op32][opcode & 7];
		legacy16Record(insn, code, 1 + op32, row);
		legacy16Register(insn->op_str, reg, att);
		if (detail) {
			X86_writeSimpleDetail(detail, row, opcode, 0, 0,
					      reg->reg, 0);
			if (op32)
				detail->x86.prefix[2] = X86_PREFIX_OPSIZE;
		}
		return true;
	}
	const unsigned form = plan & 3;
	if (form == X86_SIMPLE_FIXED || form == X86_SIMPLE_RELATIVE) {
		if (segment || addr32)
			return false;
		if (opcode == 0x9a || opcode == 0xea) {
			return legacy16Far(code, size, insn, detail, row, at,
					   op32, att);
		}
		const unsigned n = row->imm_size;
		if (size < at + n)
			return false;
		legacy16Record(insn, code, at + n, row);
		if (detail)
			X86_writeSimpleDetail(detail, row, opcode, 0, 0,
					      row->ops[0].reg, row->ops[1].reg);
		if (!n)
			memcpy(insn->op_str, row->operands,
			       sizeof(row->operands));
		else {
			const uint32_t raw = legacy16Value(code + at, n);
			int64_t value = raw;
			unsigned i = 0;
			if (form == X86_SIMPLE_RELATIVE) {
				const int64_t delta = n == 1 ? (int8_t)raw :
						      n == 2 ? (int16_t)raw :
							       (int32_t)raw;
				value = (int64_t)X86_relativeBranchTarget(
					CS_MODE_16, insn->address, insn->size,
					delta, n);
				legacy16Unsigned(insn->op_str, (uint32_t)value,
						 false);
			} else {
				const bool port = opcode >= 0xe4 &&
						  opcode <= 0xe7;
				if (opcode == 0x6a)
					value = (int8_t)raw;
				const struct X86SimpleRegister *acc =
					&legacy16_regs[(opcode & 1) ? 1 + op32 :
								      0][0];
				i = port && (att == (opcode >= 0xe6));
				char *out = insn->op_str;
				if (i) {
					out = legacy16Register(out, acc, att);
					memcpy(out, ", ", 2);
					out += 2;
				}
				if (att)
					*out++ = '$';
				out = legacy16Number(out, value);
				if (port && !i) {
					memcpy(out, ", ", 2);
					legacy16Register(out + 2, acc, att);
				}
			}
			if (detail) {
				if (escaped)
					detail->x86.opcode[1] = sub;
				legacy16SetImmediate(&detail->x86, i, value, at,
						     n);
			}
		}
	} else {
		if (size <= at)
			return false;
		const uint8_t mr = code[at];
		const unsigned r = (mr >> 3) & 7, rm = mr & 7;
		const bool first = form == X86_SIMPLE_REG_RM;
		const unsigned bank =
			escaped || segment_move || (opcode & 1) ? 1 + op32 : 0;
		if (segment_move && (r >= 6 || (opcode == 0x8e && r == 1)))
			return false;
		const struct X86SimpleRegister *reg =
			segment_move ? &legacy16_segments[r] :
				       &legacy16_regs[bank][r];
		if (mr < 0xc0) {
			if ((opcode & 0xfe) == 0x86 ||
			    (escaped && sub == 0xaf) ||
			    (opcode == 0x8d && segment))
				return false;
			return legacy16Memory(
				code, size, insn, detail, at, row,
				(struct Legacy16Operand){ .reg = reg }, first,
				addr32, op32, att, segment);
		}
		if (opcode == 0x8d || addr32 || segment)
			return false;
		legacy16Record(insn, code, at + 1, row);
		const struct X86SimpleRegister *other =
			&legacy16_regs[escaped && sub != 0xaf ? sub & 1 : bank]
				      [rm];
		const struct X86SimpleRegister *a = first ? reg : other,
					       *b = first ? other : reg;
		char *out = legacy16Register(insn->op_str, a, att);
		memcpy(out, ", ", 2);
		legacy16Register(out + 2, b, att);
		if (detail) {
			X86_writeSimpleDetail(detail, row, opcode, 0, mr,
					      a->reg, b->reg);
			detail->x86.encoding.modrm_offset = (uint8_t)at;
			if (escaped)
				detail->x86.opcode[1] = sub;
		}
	}
	if (detail && op32)
		detail->x86.prefix[2] = X86_PREFIX_OPSIZE;
	return true;
}

/* The projection already carries the public ID and the fixed part of
 * the extent. Bit four requests ModR/M. A nonzero plan with no fixed
 * bytes uses its upper bits as the group index instead of the ID.
 * Successful scans replace all five low bits with the final length. */
static inline uint32_t legacy16Extent(const uint8_t *code, size_t size,
				      unsigned off, unsigned plan, bool addr32)
{
	if (!(plan & 0x10))
		return (plan & 15) + off <= size ? plan + off : 0;
	if (size <= off + 1)
		return 0;
	/* Both address sizes use the same register/memory group slot. */
	const unsigned modrm = x86Legacy16ModRM[code[off + 1]];
	if (!(plan & 15)) {
		plan = x86Legacy16Groups[plan >> 5][modrm >> 2];
		if (!plan)
			return 0;
	}
	unsigned tail = modrm & 3;
	if (addr32 && !addressBytes(code, size, off + 1, &tail))
		return 0;
	/* Only the extent tag is removed. The verified fixed length
	 * plus prefixes and address bytes fits in the low five bits. */
	const unsigned extra = off + tail;
	return extra + (plan & 15) <= size ? (plan & ~0x10u) + extra : 0;
}

/* The address override, escape map and special opcodes need additional
 * validation. Do not keep their prefix state live for primary opcodes. */
static inline uint32_t legacy16ExtendedScan(const uint8_t *code, size_t size)
{
	unsigned off = 0, map = 0;
	uint8_t op = code[0];
	const bool segment = legacy16SegmentPrefix(op);
	if (segment) {
		if (size <= ++off)
			return 0;
		op = code[off];
	}
	if ((op & 0xfe) == 0x66) {
		const uint8_t other = op ^ 1;
		if (size <= ++off)
			return 0;
		map = 1 + (op & 1);
		op = code[off];
		if (op == other) {
			if (size <= ++off)
				return 0;
			map = 3;
			op = code[off];
		}
	}
	/* A0-A3 encode an absolute offset, not a ModR/M operand. Only the
	 * address override changes its width. All four forms map to MOV. */
	if ((op & 0xfc) == 0xa0) {
		const unsigned length = off + 1 + ((map & 2) ? 4 : 2);
		return size >= length ? (X86_INS_MOV << 5) | length : 0;
	}
	/* A segment override on a plain MOV changes neither its public ID
	 * nor the ModR/M extent. Other overrides stay with the decoder. */
	if (segment && (op & 0xfc) != 0x88)
		return 0;
	unsigned plan = x86Legacy16Scan[map & 1][op];
	if (!plan) {
		if (op == 0x0f) {
			if (size <= off + 1)
				return 0;
			const uint8_t sub = code[++off];
			/* Operand-size-prefixed near branches use getIDForMode. */
			if ((map & 1) && (sub & 0xf0) == 0x80)
				return 0;
			plan = x86Legacy16Scan[2][sub];
			/* Bit three marks an address-override-only escape. */
			if ((plan & 8) && !(map & 2))
				return 0;
			plan &= ~8u;
			if (!plan)
				return 0;
		} else if ((op & 0xfe) == 0xa4 && !map)
			return ((op & 1 ? X86_INS_MOVSW : X86_INS_MOVSB) << 5) |
			       1;
		else if (!map && op == 0xf3 && size > 1 &&
			 (code[1] & 0xfe) == 0xa4)
			return ((code[1] & 1 ? X86_INS_MOVSW : X86_INS_MOVSB)
				<< 5) |
			       2;
		else {
			if ((op != 0x8c && op != 0x8e) || size <= off + 1)
				return 0;
			const unsigned reg = (code[off + 1] >> 3) & 7;
			if (reg >= 6 || (op == 0x8e && reg == 1))
				return 0;
			plan = (X86_INS_MOV << 5) | 0x12;
		}
	}
	return legacy16Extent(code, size, off, plan, map & 2);
}

static inline uint32_t legacy16PrimaryScan(const uint8_t *code, size_t size)
{
	/* One bound covers prefix, opcode and ModR/M. Let the extended
	 * reader decode the last one or two bytes with exact bounds. */
	if (size < 3)
		return 0;
	unsigned off = 0;
	unsigned op = code[0];
	if (op == 0x66) {
		op = code[1];
		off = 1;
	}
	const unsigned plan = x86Legacy16Scan[off][op];
	if (!plan)
		return 0;
	return legacy16Extent(code, size, off, plan, false);
}

static inline __attribute__((always_inline)) bool
legacy16Iter(csh ud, const uint8_t **code, size_t *size, uint64_t *address,
	     cs_insn *insn, bool att, bool with_detail)
{
	cs_struct *handle = (cs_struct *)(uintptr_t)ud;
	handle->errnum = CS_ERR_OK;
	insn->address = *address;
	cs_detail *detail = with_detail && handle->detail_opt ? insn->detail :
								NULL;
	if (handle->imm_unsigned || handle->mnem_list || handle->doing_mem ||
	    handle->disasm != X86_getInstruction ||
	    handle->insn_id != X86_get_insn_id ||
	    handle->printer !=
		    (att ? X86_ATT_printInst : X86_Intel_printInst) ||
	    handle->post_printer != X86_postprinter ||
	    cs_vsnprintf != cs_default_vsnprintf ||
	    !legacy16Read(*code, *size, insn, detail, att))
		return false;
	cs_disasm_iter_advance(code, size, address, insn->size);
	return true;
}

static bool X86_disasmIterIntel16(csh ud, const uint8_t **code, size_t *size,
				  uint64_t *address, cs_insn *insn)
{
	if (legacy16Iter(ud, code, size, address, insn, false, true))
		return true;
	__attribute__((musttail)) return X86_LEGACY16_FALLBACK(ud, code, size,
							       address, insn);
}

/* The selector is refreshed on CS_OPT_DETAIL changes. A cache retained
 * after detail was disabled must remain untouched. */
static bool X86_disasmIterText16(csh ud, const uint8_t **code, size_t *size,
				 uint64_t *address, cs_insn *insn)
{
	if (legacy16Iter(ud, code, size, address, insn, false, false))
		return true;
	__attribute__((musttail)) return X86_LEGACY16_FALLBACK(ud, code, size,
								address, insn);
}

static bool X86_disasmIterATT16(csh ud, const uint8_t **code, size_t *size,
				uint64_t *address, cs_insn *insn)
{
	if (legacy16Iter(ud, code, size, address, insn, true, true))
		return true;
	__attribute__((musttail)) return X86_LEGACY16_FALLBACK(ud, code, size,
								address, insn);
}

#ifndef CS_X86_WORD_LEGACY16
#pragma clang section text = ".cs_x86_legacy16_scan_text"
#endif
static inline __attribute__((always_inline)) bool
legacy16PublishScan(csh ud, const uint8_t **code, size_t *size,
		    uint64_t *address, cs_insn *insn, uint32_t word)
{
	cs_struct *handle = (cs_struct *)(uintptr_t)ud;
	handle->errnum = CS_ERR_OK;
	insn->address = *address;
	const uint8_t *const first = *code;
	const unsigned length = word & 31;
	insn->size = (uint16_t)length;
	insn->id = word >> 5;
	legacy16CopyScan(insn, first, length);
	insn->mnemonic[0] = insn->op_str[0] = '\0';
	cs_disasm_iter_advance(code, size, address, length);
	return true;
}

/* Tail-dispatch the uncommon maps with the iterator ABI. The primary
 * reader need not save its five arguments across an extended decode. */
static __attribute__((noinline)) bool
X86_disasmIterExtended16(csh ud, const uint8_t **code, size_t *size,
			 uint64_t *address, cs_insn *insn)
{
	const uint32_t word = legacy16ExtendedScan(*code, *size);
	if (!word) {
		__attribute__((musttail)) return X86_LEGACY16_FALLBACK(
			ud, code, size, address, insn);
	}
	return legacy16PublishScan(ud, code, size, address, insn, word);
}

static bool X86_disasmIterPacked16(csh ud, const uint8_t **code, size_t *size,
				   uint64_t *address, cs_insn *insn)
{
	const uint32_t word = legacy16PrimaryScan(*code, *size);
	if (!word) {
		__attribute__((musttail)) return X86_disasmIterExtended16(
			ud, code, size, address, insn);
	}
	return legacy16PublishScan(ud, code, size, address, insn, word);
}

/* Start from the ordinary iterator. Never project a scan with live detail,
 * even if a cache allocated before the option change has no detail slot. */
static cs_public_iter_reader legacy16Reader(const cs_struct *handle)
{
	if (handle->mode != CS_MODE_16 || handle->skipdata)
		return NULL;
	if (handle->no_text) {
		if (!handle->detail_opt && handle->insn_id == X86_get_insn_id &&
		    handle->disasm == X86_getInstruction)
			return X86_disasmIterPacked16;
	} else if (handle->syntax == CS_OPT_SYNTAX_INTEL)
		return handle->detail_opt ? X86_disasmIterIntel16 :
					    X86_disasmIterText16;
	else if (handle->syntax == CS_OPT_SYNTAX_ATT)
		return X86_disasmIterATT16;
	return NULL;
}

#undef X86_LEGACY16_FALLBACK
