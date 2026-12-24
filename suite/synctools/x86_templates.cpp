/// Capstone Disassembly Engine
/// SPDX-License-Identifier: BSD-3-Clause
///
/// Compile the output of x86 instructions into word templates.
///
/// x86 instructions are not words, but X86WordFields.h makes one of each: a
/// word of fields that holds everything an instruction's output depends on,
/// except the displacement, the immediate and the address. This tool asks the
/// ordinary decoder for the output of every combination of the fields that
/// decide about the form of an instruction, each with several choices of all
/// the rest, and reduces the answers to the tables of WordTemplate.h. A
/// combination the tables do not reproduce is left to the ordinary decoder.
///
/// Link to a reference library built with -DCAPSTONE_X86_WORD_TEMPLATES=OFF.
/// See docs/ARCHITECTURE.md for the build and verification commands.
///
///   x86_templates 64 arch/X86/X86GenWordTemplates64.inc
///   x86_templates 32 arch/X86/X86GenWordTemplates32.inc
///
/// Pass --check to compare with the file instead of writing it, --threads=N,
/// and --map=N or --opcode=N to look at a part. X86_TEMPLATES_VERBOSE lists
/// what is left to the ordinary decoder.

#include "../../arch/X86/X86WordTemplate.h"
#include "../../cs_priv.h"
#include "template_tables.h"

namespace
{

struct Mode {
	const char *name, *prefix;
	cs_mode mode;
	bool wide; /* 64-bit mode */
};
const Mode modes[] = { { "64", "X86_64", CS_MODE_64, true },
		       { "32", "X86_32", CS_MODE_32, false } };
const Mode *mode = nullptr;
x86_word_layout layout;

constexpr uint32_t rootCount = X86_MAPS * 256;
/// An instruction with more bytes is none.
constexpr unsigned longest = 15;

bool isVex(uint32_t root)
{
	return root >> 8 >= X86_MAP_VEX_0F;
}

/// How often every form is decoded, each time with other registers in the
/// address, another displacement, immediate and address. There are more forms
/// with a third register.
unsigned roundsOf(uint32_t root)
{
	return isVex(root) ? 3 : 24;
}

constexpr Word bit(unsigned at)
{
	return Word(1) << at;
}

//===----------------------------------------------------------------------===//
// Encoding
//===----------------------------------------------------------------------===//

/// Random numbers that depend only on the seed.
struct Random {
	uint64_t state;
	explicit Random(uint64_t seed)
		: state(mix(0x9d39247e33776d41ull, seed))
	{
	}
	uint64_t next()
	{
		return state = mix(state, 0x2b5ad5c4795c026ull);
	}
	unsigned below(unsigned n)
	{
		return unsigned(next() >> 20) % n;
	}
};

/// A number as programs have them, and as they test the printer: small,
/// negative, at the edge of a size, or anything.
uint64_t someNumber(Random &random)
{
	static const uint64_t edges[] = { 0,
					  1,
					  9,
					  10,
					  0x7f,
					  0x80,
					  0xff,
					  0x100,
					  0x7fff,
					  0x8000,
					  0xffff,
					  0x10000,
					  0x7fffffff,
					  0x80000000,
					  0xffffffff,
					  ~0ull,
					  ~0ull - 8,
					  ~0ull - 9,
					  0x7fffffffffffffffull,
					  0x8000000000000000ull };
	switch (random.below(4)) {
	case 0:
		return edges[random.below(std::size(edges))];
	case 1:
		return random.next() & 0x7f;
	case 2:
		return 0 - (random.next() & 0x7f);
	default:
		return random.next();
	}
}

/// The fields that decide about the form of an instruction.
Word controlBits(uint32_t root)
{
	Word bits = 7ull << X86_WORD_RM | 7ull << X86_WORD_REG |
		    bit(X86_WORD_MEMORY) | 3ull << X86_WORD_REPEAT;
	if (mode->wide)
		bits |= bit(X86_WORD_RM + 3) | bit(X86_WORD_REG + 3) |
			bit(X86_WORD_WIDE);
	if (isVex(root))
		return bits | bit(X86_WORD_WIDE) | bit(X86_WORD_LENGTH) |
		       15ull << X86_WORD_SECOND;
	if (mode->wide)
		bits |= bit(X86_WORD_RM + 4) | bit(X86_WORD_REG + 4);
	/* Addresses of 16 bits are for the ordinary decoder. */
	return bits | bit(X86_WORD_OPSIZE) |
	       (mode->wide ? bit(X86_WORD_ADSIZE) : 0);
}

/// Roots where the immediate decides about the mnemonic.
std::vector<uint8_t> immediateDecides(rootCount);
constexpr Word immediateBits = 0xffull << X86_WORD_IMMEDIATE;
/// Roots where one kind of output has its registers in different places. The
/// fields that are no registers tell the kinds apart.
std::vector<uint8_t> flagsDecide(rootCount);
constexpr Word flagBits = bit(X86_WORD_WIDE) | bit(X86_WORD_OPSIZE) |
			  3ull << X86_WORD_REPEAT | bit(X86_WORD_LENGTH);
/// Roots where a segment prefix can mean something else. Their rows take none.
std::vector<uint8_t> segmentDecides(rootCount);
constexpr Word segmentBits = 7ull << X86_WORD_SEGMENT;

/// True if some instruction has these fields. The library never looks up the
/// others.
bool reachable(uint32_t root, Word word)
{
	const bool modrm = layout.opcodes[root] & X86_OPCODE_MODRM;
	const Word fields = 7ull << X86_WORD_RM | 7ull << X86_WORD_REG |
			    bit(X86_WORD_MEMORY);
	if (!modrm && (word & fields))
		return false;
	if (isVex(root))
		return true;
	const bool rex = word >> (X86_WORD_RM + 4) & 1;
	if (rex != (word >> (X86_WORD_REG + 4) & 1))
		return false;
	return rex || !(word & (bit(X86_WORD_RM + 3) | bit(X86_WORD_REG + 3) |
				bit(X86_WORD_WIDE)));
}

/// Parts of an instruction to fix instead of drawing them.
struct Choice {
	int segment = -1;
	int address = -1; /* mod in the upper byte, SIB in the lower one */
	int extend = -1; /* REX.X */
	int immediate = -1; /* first byte */
};

/// An instruction with the given control fields and any other ones.
struct Encoded {
	uint8_t bytes[32];
	uint8_t opcode_at;
	uint32_t rex;
	Word prefixes; /* their fields */
};

Encoded encode(uint32_t root, Word word, uint64_t seed,
	       const Choice &choice = Choice())
{
	int segment = choice.segment;
	const int address = choice.address;
	Random random(seed);
	Encoded e;
	memset(&e, 0, sizeof(e));
	const unsigned map = root >> 8;
	const bool memory = word >> X86_WORD_MEMORY & 1,
		   modrm = layout.opcodes[root] & X86_OPCODE_MODRM;
	size_t at = 0;
	auto put = [&](unsigned byte) { e.bytes[at++] = uint8_t(byte); };
	const unsigned b = word >> (X86_WORD_RM + 3) & 1,
		       r = word >> (X86_WORD_REG + 3) & 1,
		       w = word >> X86_WORD_WIDE & 1,
		       x = !mode->wide	      ? 0 :
			   choice.extend >= 0 ? unsigned(choice.extend) :
						random.below(2),
		       repeat = word >> X86_WORD_REPEAT & 3;
	if (isVex(root)) {
		static const uint8_t maps[] = { 1, 2, 3 };
		const unsigned second = word >> X86_WORD_SECOND & 15,
			       length = word >> X86_WORD_LENGTH & 1;
		put(0xc4);
		put((!r << 7) | (!x << 6) | (!b << 5) |
		    maps[map - X86_MAP_VEX_0F]);
		put(w << 7 | (~second & 15) << 3 | length << 2 | repeat);
		e.rex = w << 3 | r << 2 | x << 1 | b;
		e.prefixes = Word(w) << X86_WORD_WIDE |
			     Word(b) << (X86_WORD_RM + 3) |
			     Word(r) << (X86_WORD_REG + 3) |
			     Word(repeat) << X86_WORD_REPEAT |
			     Word(second) << X86_WORD_SECOND |
			     Word(length) << X86_WORD_LENGTH |
			     Word(b) << (X86_WORD_BASE + 3) |
			     Word(x) << (X86_WORD_INDEX + 3);
	} else {
		static const uint8_t segments[] = { 0,	  0x2e, 0x36, 0x3e,
						    0x26, 0x64, 0x65 };
		static const uint8_t repeats[] = { 0, 0xf3, 0xf2, 0xf0 };
		uint8_t legacy[4];
		size_t count = 0;
		if (segment < 0)
			segment = memory && !segmentDecides[root] &&
						  random.below(4) == 0 ?
					  int(random.below(7)) :
					  0;
		if (segment)
			legacy[count++] = segments[segment];
		if (word >> X86_WORD_OPSIZE & 1)
			legacy[count++] = 0x66;
		if (word >> X86_WORD_ADSIZE & 1)
			legacy[count++] = 0x67;
		if (repeat)
			legacy[count++] = repeats[repeat];
		for (size_t i = count; i > 1; --i)
			std::swap(legacy[i - 1],
				  legacy[random.below(unsigned(i))]);
		for (size_t i = 0; i < count; ++i)
			put(legacy[i]);
		if (word >> (X86_WORD_RM + 4) & 1) {
			e.rex = 0x40 | w << 3 | r << 2 | x << 1 | b;
			put(e.rex);
		}
		if (map)
			put(0x0f);
		if (map == X86_MAP_0F38)
			put(0x38);
		if (map == X86_MAP_0F3A)
			put(0x3a);
		e.prefixes =
			layout.rex[e.rex ? (e.rex & 15) + 16 : 0] |
			(word & (bit(X86_WORD_OPSIZE) | bit(X86_WORD_ADSIZE) |
				 3ull << X86_WORD_REPEAT)) |
			Word(segment) << X86_WORD_SEGMENT;
	}
	e.opcode_at = uint8_t(at);
	put(root & 0xff);
	unsigned disp = 0;
	if (modrm) {
		const unsigned rm = word >> X86_WORD_RM & 7,
			       reg = word >> X86_WORD_REG & 7;
		const unsigned mod = !memory	  ? 3 :
				     address >= 0 ? unsigned(address >> 8) :
						    random.below(3);
		const unsigned sib = address >= 0 ? address & 0xff :
						    random.below(256);
		put(mod << 6 | reg << 3 | rm);
		if (memory && rm == 4)
			put(sib);
		if (memory)
			disp = mod == 1					 ? 1 :
			       mod == 2 || (rm == 4 ? sib & 7 : rm) == 5 ? 4 :
									   0;
		uint64_t value = someNumber(random);
		for (unsigned i = 0; i < disp; ++i)
			put(unsigned(value >> 8 * i));
	}
	uint64_t value = someNumber(random);
	if (immediateDecides[root])
		value = (value & ~0xffull) |
			(word >> X86_WORD_IMMEDIATE & 0xff);
	else if (choice.immediate >= 0)
		value = (value & ~0xffull) | unsigned(choice.immediate);
	const uint64_t rest = random.next();
	for (unsigned i = 0; i < 8; ++i)
		put(unsigned(value >> 8 * i));
	for (unsigned i = 0; at < sizeof(e.bytes) && i < 8; ++i)
		put(unsigned(rest >> 8 * i));
	return e;
}

//===----------------------------------------------------------------------===//
// The ordinary decoder
//===----------------------------------------------------------------------===//

/// One handle on the ordinary decoder.
struct Engine {
	csh handle;
	cs_insn *insn;

	explicit Engine(bool text)
	{
		if (cs_open(CS_ARCH_X86, mode->mode, &handle) ||
		    cs_option(handle, CS_OPT_DETAIL,
			      text ? CS_OPT_ON : CS_OPT_OFF) ||
		    cs_option(handle, CS_OPT_TEXT,
			      text ? CS_OPT_ON : CS_OPT_OFF))
			die("cannot open the decoder");
		insn = cs_malloc(handle);
	}
	~Engine()
	{
		cs_free(insn, 1);
		cs_close(&handle);
	}
	bool decode(const uint8_t *code, uint64_t address)
	{
		size_t size = 32;
		return cs_disasm_iter(handle, &code, &size, &address, insn);
	}
};

const x86_reg wideIds[] = { X86_REG_RAX, X86_REG_RCX, X86_REG_RDX, X86_REG_RBX,
			    X86_REG_RSP, X86_REG_RBP, X86_REG_RSI, X86_REG_RDI,
			    X86_REG_R8,	 X86_REG_R9,  X86_REG_R10, X86_REG_R11,
			    X86_REG_R12, X86_REG_R13, X86_REG_R14, X86_REG_R15 };
const x86_reg narrowIds[] = { X86_REG_EAX,  X86_REG_ECX,  X86_REG_EDX,
			      X86_REG_EBX,  X86_REG_ESP,  X86_REG_EBP,
			      X86_REG_ESI,  X86_REG_EDI,  X86_REG_R8D,
			      X86_REG_R9D,  X86_REG_R10D, X86_REG_R11D,
			      X86_REG_R12D, X86_REG_R13D, X86_REG_R14D,
			      X86_REG_R15D };

/// True if the instruction's addresses have 64 bits.
bool wideAddress(Word word)
{
	return mode->wide && !(word >> X86_WORD_ADSIZE & 1);
}

/// The members of cs_x86 that follow from the encoding alone, the same way for
/// every instruction. The library computes them as this function does.
void encodingMembers(const Encoded &e, uint32_t root, const x86_word_parts &p,
		     bool offset, cs_x86 &x)
{
	memset(&x, 0, sizeof(x));
	const Word word = p.word;
	static const uint8_t segments[] = { 0,	  0x2e, 0x36, 0x3e,
					    0x26, 0x64, 0x65, 0 };
	static const uint8_t repeats[] = { 0, 0xf3, 0xf2, 0xf0 };
	const unsigned map = root >> 8;
	if (isVex(root)) {
		memcpy(x.opcode, e.bytes, p.opcode_at);
		x.rex = uint8_t(mode->wide ? 0x40 | e.rex : 0);
	} else {
		x.prefix[0] = repeats[word >> X86_WORD_REPEAT & 3];
		x.prefix[1] = segments[word >> X86_WORD_SEGMENT & 7];
		x.prefix[2] = word >> X86_WORD_OPSIZE & 1 ? 0x66 : 0;
		x.prefix[3] = word >> X86_WORD_ADSIZE & 1 ? 0x67 : 0;
		unsigned at = 0;
		if (map)
			x.opcode[at++] = 0x0f;
		if (map >= X86_MAP_0F38)
			x.opcode[at++] = map == X86_MAP_0F38 ? 0x38 : 0x3a;
		x.opcode[at] = uint8_t(root);
		x.rex = uint8_t(e.rex);
	}
	x.addr_size = wideAddress(word) ? 8 : 4;
	x.modrm = uint8_t(p.modrm);
	x.sib = uint8_t(p.sib);
	if (p.has_sib) {
		const unsigned index = word >> X86_WORD_INDEX & 15,
			       base = word >> X86_WORD_BASE & 31;
		const x86_reg *ids = wideAddress(word) ? wideIds : narrowIds;
		x.sib_index = index == 4 ? X86_REG_INVALID : ids[index];
		x.sib_scale = int8_t(1 << (word >> X86_WORD_SCALE & 3));
		x.sib_base = base < 16 ? ids[base] : X86_REG_INVALID;
	}
	unsigned dispSize = X86_ADDRESS_DISP(p.address),
		 dispAt = p.immediate_at - dispSize,
		 immediateAt = p.immediate_at, immediateSize = p.immediate_size;
	if (offset) {
		dispAt = immediateAt;
		dispSize = immediateSize;
		immediateSize = 0;
	}
	uint64_t raw;
	memcpy(&raw, e.bytes + dispAt, 8);
	const unsigned cut = 64 - 8 * dispSize;
	x.disp = !dispSize	       ? 0 :
		 offset && !mode->wide ? int64_t(raw << cut >> cut) :
					 int64_t(raw << cut) >> cut;
	x.encoding.modrm_offset = layout.opcodes[root] & X86_OPCODE_MODRM ?
					  uint8_t(p.opcode_at + 1) :
					  0;
	x.encoding.disp_offset = uint8_t(dispSize ? dispAt : 0);
	x.encoding.disp_size = uint8_t(dispSize);
	x.encoding.imm_offset = uint8_t(immediateSize ? immediateAt : 0);
	x.encoding.imm_size = uint8_t(immediateSize);
}

/// One varying part of the output. Strings and numbers of the operand text
/// come first, in order; members of cs_detail follow.
struct Variable {
	enum Kind : uint8_t { String, Number, Member32, Member64 } kind;
	uint16_t offset = 0; /* in cs_detail */
	int64_t value = 0;
	std::string text;
	std::string literal; /* what precedes it */
};

/// What an instruction's output looks like.
// A mode restriction can shorten the logical list after copying the
// mappings (e.g. VZEROUPPER in 32-bit mode). Preserve that initialization.
template <size_t N>
unsigned initializedRegisters(const uint16_t (&regs)[N], unsigned count)
{
	unsigned n = N;
	while (n > count && !regs[n - 1])
		--n;
	return n;
}

struct Reading {
	Key key; /* everything that does not vary */
	const char *strange; /* not something a row can hold */
	x86_word_parts parts;
	uint64_t next; /* the address behind it */
	int64_t disp;
	uint64_t raw; /* eight bytes from the immediate on */
	bool offset; /* the immediate is a place in memory */
	uint32_t id;
	std::string mnemonic, tail; /* the literal at the end */
	int address; /* the variable that starts the memory operand */
	std::vector<Variable> variables;
	cs_detail detail;
};

bool wordChar(char c)
{
	return isalnum((unsigned char)c) || c == '_';
}

/// The number as the library writes it.
std::string writeNumber(uint64_t value, bool isSigned)
{
	std::string s;
	if (isSigned && int64_t(value) < 0) {
		s = "-";
		value = 0 - value;
	}
	char digits[24];
	snprintf(digits, sizeof(digits), value > 9 ? "0x%" PRIx64 : "%" PRIu64,
		 value);
	return s + digits;
}

/// True if the address has neither a base nor an index in its text.
bool absolute(Word word)
{
	return (word >> X86_WORD_NO_BASE & 1) &&
	       (!(word >> X86_WORD_SIB & 1) ||
		((word >> X86_WORD_INDEX & 15) == 4 &&
		 (!(word >> X86_WORD_SCALE & 3) || !wideAddress(word))));
}

void split(const Encoded &e, uint32_t root, x86_word_parts &parts)
{
	uint64_t bytes;
	memcpy(&bytes, e.bytes + e.opcode_at, 8);
	x86_split(layout.opcodes, layout.modrm, layout.sib, e.bytes, bytes,
		  e.opcode_at, root, e.prefixes, &parts);
}

std::string writeDisplacement(int64_t disp, Word word)
{
	if (absolute(word))
		return writeNumber(mode->wide ? uint64_t(disp) : uint32_t(disp),
				   false);
	if (!disp)
		return "";
	return (disp < 0 ? " - " : " + ") +
	       writeNumber(disp < 0 ? 0 - uint64_t(disp) : uint64_t(disp),
			   false);
}

struct Decoder {
	Engine text{ true }, scan{ false };

	/// Split the operand text into literals, names and numbers. The memory
	/// operand of a ModRM byte gives three parts: the text up to the base,
	/// the index, and the displacement.
	void split(const char *s, Reading &out)
	{
		std::string literal;
		auto add = [&](Variable::Kind kind, std::string text,
			       int64_t value) {
			Variable v;
			v.kind = kind;
			v.text = std::move(text);
			v.value = value;
			v.literal = std::move(literal);
			literal.clear();
			out.variables.push_back(std::move(v));
		};
		const Word word = out.parts.word;
		const char *open =
			word >> X86_WORD_MEMORY & 1 ? strchr(s, '[') : nullptr;
		const char *start = open;
		if (open) {
			/* "dword ptr fs:[" */
			if (start - s >= 3 && start[-1] == ':')
				start -= 3;
			if (start - s >= 5 && !strncmp(start - 5, " ptr ", 5)) {
				start -= 5;
				while (start > s && wordChar(start[-1]))
					--start;
			}
		}
		for (const char *p = s; *p;) {
			if (p == start) {
				const char *q = open + 1, *begin = p;
				const bool base =
					!(word >> X86_WORD_NO_BASE & 1);
				out.address = int(out.variables.size());
				if (base)
					while (wordChar(*q))
						++q;
				add(Variable::String, std::string(begin, q), 0);
				begin = q;
				const char *name = q + (base ? 3 : 0);
				if (base ? !strncmp(q, " + ", 3) &&
						    isalpha((
							    unsigned char)*name) :
					   isalpha((unsigned char)*name)) {
					q = name;
					while (wordChar(*q) || *q == '*')
						++q;
				}
				add(Variable::String, std::string(begin, q), 0);
				begin = q;
				while (*q && *q != ']')
					++q;
				if (std::string(begin, q) !=
				    writeDisplacement(out.disp, word))
					out.strange = "displacement";
				p = q;
				open = nullptr;
				continue;
			}
			const char *begin = p;
			const bool minus = *p == '-' &&
					   isdigit((unsigned char)p[1]);
			if (minus || isdigit((unsigned char)*p)) {
				p += minus;
				const bool hex = p[0] == '0' && p[1] == 'x';
				const uint64_t value =
					strtoull(p, (char **)&p, hex ? 16 : 10);
				if (!wordChar(*p) && *p != '.') {
					add(Variable::Number,
					    std::string(begin, p),
					    int64_t(minus ? 0 - value : value));
					continue;
				}
			}
			if (wordChar(*p)) {
				while (wordChar(*p))
					++p;
				add(Variable::String, std::string(begin, p), 0);
				continue;
			}
			literal += *p++;
		}
		out.tail = literal;
		if (open)
			out.strange = "memory operand";
	}

	void members(const cs_detail *d, Reading &out)
	{
		const cs_x86 &x = d->x86;
		const size_t start =
			offsetof(cs_detail, x86) + offsetof(cs_x86, operands);
		Key &key = out.key;
		key.add(x.xop_cc | uint64_t(x.sse_cc) << 16 |
			uint64_t(x.avx_cc) << 32 | uint64_t(x.avx_rm) << 48 |
			uint64_t(x.avx_sae) << 60);
		key.add(x.eflags);
		key.add(x.op_count);
		auto member = [&](Variable::Kind kind, size_t offset,
				  int64_t value) {
			Variable v;
			v.kind = kind;
			v.offset = uint16_t(offset);
			v.value = value;
			out.variables.push_back(v);
		};
		for (unsigned i = 0; i < x.op_count; ++i) {
			const cs_x86_op &o = x.operands[i];
			const size_t at = start + i * sizeof(o);
			key.add(o.type | uint64_t(o.size) << 8 |
				uint64_t(o.access) << 16 |
				uint64_t(o.avx_bcast) << 24 |
				uint64_t(o.avx_zero_opmask) << 40);
			switch (o.type) {
			case X86_OP_REG:
				member(Variable::Member32,
				       at + offsetof(cs_x86_op, reg), o.reg);
				break;
			case X86_OP_IMM:
				member(Variable::Member64,
				       at + offsetof(cs_x86_op, imm), o.imm);
				break;
			case X86_OP_MEM:
				member(Variable::Member32,
				       at + offsetof(cs_x86_op, mem.segment),
				       o.mem.segment);
				member(Variable::Member32,
				       at + offsetof(cs_x86_op, mem.base),
				       o.mem.base);
				member(Variable::Member32,
				       at + offsetof(cs_x86_op, mem.index),
				       o.mem.index);
				member(Variable::Member32,
				       at + offsetof(cs_x86_op, mem.scale),
				       o.mem.scale);
				member(Variable::Member64,
				       at + offsetof(cs_x86_op, mem.disp),
				       o.mem.disp);
				break;
			default:
				out.strange = "operand type";
				break;
			}
		}
		key.add(d->regs_read_count | d->regs_write_count << 8 |
			d->groups_count << 16 | d->writeback << 24);
		for (unsigned i = 0;
		     i < initializedRegisters(d->regs_read, d->regs_read_count);
		     ++i)
			key.add(d->regs_read[i]);
		for (unsigned i = 0;
		     i <
		     initializedRegisters(d->regs_write, d->regs_write_count);
		     ++i)
			key.add(d->regs_write[i]);
		for (unsigned i = 0; i < d->groups_count; ++i)
			key.add(d->groups[i]);
	}

	/// Decode an instruction and split its output. False if there is none.
	bool read(uint32_t root, const Encoded &e, uint64_t seed, Reading &out)
	{
		Random random(mix(seed, 0x5bf03635));
		const uint64_t address =
			random.next() &
			(mode->wide ? 0x0000ffffffffffffull : 0xffffffffull);
		x86_word_parts &p = out.parts;
		::split(e, root, p);
		if (!text.decode(e.bytes, address))
			return false;
		const cs_insn *insn = text.insn;
		out.key = Key();
		out.strange = nullptr;
		out.address = -1;
		out.variables.clear();
		out.id = insn->id;
		out.mnemonic = insn->mnemonic;
		out.detail = *insn->detail;
		out.offset = !X86_ADDRESS_DISP(p.address) && p.immediate_size &&
			     insn->detail->x86.encoding.disp_size ==
				     p.immediate_size;
		cs_x86 expected;
		encodingMembers(e, root, p, out.offset, expected);
		out.disp = expected.disp;
		if (!out.offset && (p.modrm || p.has_sib) &&
		    out.disp != x86_displacement(e.bytes, &p))
			die("displacement");
		memcpy(&out.raw, e.bytes + p.immediate_at, 8);
		out.next = address + p.length;
		if (insn->size != p.length)
			out.strange = "length";
		const cs_x86 &x = insn->detail->x86;
		/* Not every instruction shows its repeat prefix. */
		if ((x.prefix[0] && x.prefix[0] != expected.prefix[0]) ||
		    memcmp(x.prefix + 1, expected.prefix + 1, 3))
			out.strange = "prefix";
		else if (memcmp(x.opcode, expected.opcode, 4))
			out.strange = "opcode";
		else if (x.rex != expected.rex || x.rex2)
			out.strange = "rex";
		else if (x.addr_size != expected.addr_size)
			out.strange = "address size";
		else if (x.modrm != expected.modrm || x.sib != expected.sib)
			out.strange = "modrm";
		else if (x.sib_index != expected.sib_index ||
			 x.sib_scale != expected.sib_scale ||
			 x.sib_base != expected.sib_base)
			out.strange = "sib";
		else if (x.disp != expected.disp ||
			 memcmp(&x.encoding, &expected.encoding,
				sizeof(x.encoding)))
			out.strange = "offsets";
		if (insn->illegal || insn->is_alias || insn->alias_id ||
		    insn->usesAliasDetails)
			out.strange = "alias";
		split(insn->op_str, out);
		Key &key = out.key;
		key.add(insn->id);
		key.add(flagsDecide[root] ? p.word & flagBits : 0);
		key.add(p.immediate_size | out.offset << 8 |
			unsigned(x.addr_size) << 16 |
			unsigned(x.prefix[0] != 0) << 24);
		key.add(uint64_t(int64_t(out.address)));
		auto add = [&](const std::string &s) {
			key.add(s.size());
			for (char c : s)
				key.add((unsigned char)c);
		};
		add(out.mnemonic);
		for (const Variable &v : out.variables) {
			key.add(v.kind);
			add(v.literal);
		}
		add(out.tail);
		members(insn->detail, out);
		return true;
	}
	uint32_t scanId(const Encoded &e)
	{
		return scan.decode(e.bytes, 0) ? scan.insn->id : 0;
	}
};

Decoder &decoder()
{
	thread_local std::unique_ptr<Decoder> mine;
	if (!mine)
		mine.reset(new Decoder);
	return *mine;
}

/// Fill the opcode table: which opcodes have a ModRM byte, and how large the
/// immediates are. An opcode whose instructions do not have the lengths of any
/// entry is not for the templates.
void probe()
{
	for (unsigned modrm = 0; modrm < 256; ++modrm) {
		const unsigned mod = modrm >> 6, rm = modrm & 7;
		uint32_t fields = rm << X86_WORD_RM | (modrm >> 3 & 7)
							      << X86_WORD_REG;
		unsigned disp = 0;
		uint32_t rex = X86_WORD_REX_REGISTERS;
		uint64_t flags = 0;
		if (mod != 3) {
			fields |= 1u << X86_WORD_MEMORY;
			if (rm == 4) {
				/* The entry of the SIB byte has the rest. */
				layout.modrm[modrm] = fields |
						      X86_ADDRESS_NONE |
						      X86_ADDRESS_HAS_SIB;
				continue;
			}
			disp = mod == 1 ? 1 : mod == 2 || rm == 5 ? 4 : 0;
			if (mod == 0 && rm == 5) {
				if (mode->wide)
					fields |= X86_BASE_RIP << X86_WORD_BASE;
				else {
					fields |= X86_BASE_NONE
							  << X86_WORD_BASE |
						  1u << X86_WORD_NO_BASE;
					flags |= X86_ADDRESS_ABSOLUTE;
				}
			} else {
				fields |= rm << X86_WORD_BASE;
				rex |= X86_WORD_REX_BASE;
			}
		}
		layout.modrm[modrm] =
			X86_ADDRESS_MAKE(fields, 1 + disp, disp, rex, flags);
	}
	for (unsigned entry = 0; entry < 0x400; ++entry) {
		const unsigned mod = entry & 3, scale = entry >> 8,
			       index = entry >> 5 & 7, base = entry >> 2 & 7;
		if (mod == 3)
			continue;
		const bool none = mod == 0 && base == 5,
			   plain = index == 4 && !scale && base == 4;
		const unsigned disp = mod == 1 ? 1 : mod == 2 || none ? 4 : 0;
		uint32_t fields = scale << X86_WORD_SCALE |
				  index << X86_WORD_INDEX;
		uint32_t rex = X86_WORD_REX_INDEX;
		uint64_t flags = 0;
		if (!plain)
			fields |= 1u << X86_WORD_SIB;
		if (none) {
			fields |= X86_BASE_NONE << X86_WORD_BASE |
				  1u << X86_WORD_NO_BASE;
			if (index == 4 && (!scale || !mode->wide))
				flags |= X86_ADDRESS_ABSOLUTE;
		} else {
			fields |= base << X86_WORD_BASE;
			rex |= X86_WORD_REX_BASE;
		}
		layout.sib[entry] =
			X86_ADDRESS_MAKE(fields, 2 + disp, disp, rex, flags);
	}
	for (unsigned rex = 0; rex < 32; ++rex)
		if (rex & 16)
			layout.rex[rex] = 1u << (X86_WORD_RM + 4) |
					  1u << (X86_WORD_REG + 4) |
					  (rex & 1) << (X86_WORD_RM + 3) |
					  (rex & 1) << (X86_WORD_BASE + 3) |
					  (rex >> 1 & 1)
						  << (X86_WORD_INDEX + 3) |
					  (rex >> 2 & 1) << (X86_WORD_REG + 3) |
					  (rex >> 3 & 1) << X86_WORD_WIDE;
	parallel(rootCount, [&](size_t root) {
		layout.opcodes[root] = X86_OPCODE_OTHER;
		// In long mode these bytes start VEX or EVEX, never LES, LDS
		// or BOUND. Probing them as legacy opcodes can mistake a prefix
		// byte for ModRM and send an entire vector map through two trees.
		if (mode->wide &&
		    (root == 0xc4 || root == 0xc5 || root == 0x62))
			return;
		Engine &engine = decoder().text;
		/* The size of the immediate for each operand size and reg, or
		 * -1 without an instruction and -2 without a single size. */
		int sizes[2][4][8];
		memset(sizes, -1, sizeof(sizes));
		bool modrm[2] = { false, false };
		for (unsigned pass = 0; pass < 2; ++pass)
			for (unsigned size = 0; size < 4; ++size)
				for (unsigned byte = 0; byte < 256; ++byte)
					for (unsigned repeat = 0; repeat < 8;
					     ++repeat) {
						/* A VEX instruction has two bits
						 * for its prefix and one for the
						 * length. */
						if (repeat > 2 &&
						    !isVex(uint32_t(root)))
							break;
						if (!mode->wide && size & 2 &&
						    !isVex(uint32_t(root)))
							continue;
						if (isVex(uint32_t(root)) &&
						    size & 1)
							continue;
						/* Treat the opcode as one with a
						 * ModRM byte in the first pass
						 * and as one without after it. */
						layout.opcodes[root] =
							pass ? 0 :
							       X86_OPCODE_MODRM;
						Word word =
							Word(size & 1)
								<< X86_WORD_OPSIZE |
							Word(size >> 1)
								<< X86_WORD_WIDE |
							Word(repeat & 3)
								<< X86_WORD_REPEAT |
							Word(repeat >> 2)
								<< X86_WORD_LENGTH;
						if (size & 2 &&
						    !isVex(uint32_t(root)))
							word |= bit(X86_WORD_RM +
								    4) |
								bit(X86_WORD_REG +
								    4);
						if (!pass)
							word |= (byte & 7) |
								Word(byte >> 3 &
								     7) << X86_WORD_REG |
								Word(byte >> 6 !=
								     3) << X86_WORD_MEMORY;
						Choice choice;
						choice.segment = 0;
						choice.address = (byte >> 6) % 3
								 << 8;
						choice.immediate = int(byte);
						const Encoded e = encode(
							uint32_t(root), word,
							byte, choice);
						if (!engine.decode(e.bytes, 0))
							continue;
						const cs_x86 &x =
							engine.insn->detail->x86;
						if (x.encoding.modrm_offset) {
							modrm[0] = true;
							if (pass)
								continue;
						} else {
							modrm[1] = true;
							if (!pass)
								continue;
						}
						x86_word_parts p;
						split(e, uint32_t(root), p);
						const int left =
							int(engine.insn->size) -
							p.immediate_at;
						int &mine =
							sizes[pass][size]
							     [pass ? 0 :
								     byte >> 3 &
									      7];
						if (mine == -1)
							mine = left;
						else if (mine != left)
							mine = -2;
					}
		layout.opcodes[root] = X86_OPCODE_OTHER;
		if (modrm[0] == modrm[1])
			return;
		const auto &mine = sizes[modrm[0] ? 0 : 1];
		uint32_t entry = modrm[0] ? X86_OPCODE_MODRM : 0;
		bool group3 = false;
		for (unsigned size = 0; size < 4; ++size) {
			int first = -1, others = -1;
			for (unsigned reg = 0; reg < 8; ++reg) {
				int &group = reg < 2 ? first : others;
				if (mine[size][reg] == -1)
					continue;
				if (group == -1)
					group = mine[size][reg];
				else if (group != mine[size][reg])
					group = -2;
			}
			if (first == -2 || others == -2 || first > 8 ||
			    others > 8)
				return;
			if (first > 0 && others == 0)
				group3 = true;
			else if (first >= 0 && others >= 0 && first != others)
				return;
			const int one = first > 0 ? first : std::max(others, 0);
			entry |= uint32_t(one) << X86_OPCODE_IMMEDIATE_SHIFT(
					 (size & 1) << 1 | size >> 1);
		}
		layout.opcodes[root] = entry | (group3 ? X86_OPCODE_GROUP3 : 0);
	});
}

//===----------------------------------------------------------------------===//
// Where each part comes from
//===----------------------------------------------------------------------===//

struct Field {
	uint8_t low, length;
	bool operator==(const Field &o) const
	{
		return low == o.low && length == o.length;
	}
	uint32_t of(Word word) const
	{
		return uint32_t(word >> low) & ((1u << length) - 1);
	}
	Word mask() const
	{
		return ((Word(1) << length) - 1) << low;
	}
};

constexpr Field headField = { X86_WORD_BASE, 8 };
constexpr Field indexField = { X86_WORD_SCALE, 8 };
constexpr Field immediateField = { X86_WORD_IMMEDIATE, 8 };

/// The fields a name or a member can follow from, the likely ones first.
const Field fields[] = {
	{ X86_WORD_RM, 5 },
	{ X86_WORD_REG, 5 },
	{ X86_WORD_RM, 4 },
	{ X86_WORD_REG, 4 },
	{ X86_WORD_RM, 3 },
	{ X86_WORD_REG, 3 },
	{ X86_WORD_SECOND, 4 },
	{ X86_WORD_SECOND, 3 },
	{ X86_WORD_IMMEDIATE + 4, 4 },
	{ X86_WORD_IMMEDIATE + 4, 3 },
	{ X86_WORD_BASE, 5 },
	{ X86_WORD_BASE, 8 },
	{ X86_WORD_SEGMENT, 3 },
	{ X86_WORD_SCALE, 8 },
	{ X86_WORD_IMMEDIATE, 8 },
};

/// How to compute a number that is not the displacement.
struct NumberRule {
	uint8_t size = 0; /* bytes of the immediate */
	uint8_t width = 64; /* bits that are left of the number */
	bool target = false; /* add the address of the next instruction */
	bool isSigned = false; /* as it is written */
	uint64_t operator()(uint64_t raw, uint64_t next) const
	{
		const unsigned cut = 64 - 8 * size, narrow = 64 - width;
		const uint64_t value = uint64_t(int64_t(raw << cut) >> cut) +
				       (target ? next : 0);
		return value << narrow >> narrow;
	}
	bool operator==(const NumberRule &o) const
	{
		return size == o.size && width == o.width && target == o.target;
	}
};

struct Source {
	enum How : uint8_t { Constant, Table, Number, Disp } how = Constant;
	Field field = { 0, 0 };
	NumberRule rule;
	/* By the value of the field. A constant has one entry. */
	std::vector<std::string> strings;
	std::vector<int64_t> values;
	std::vector<uint8_t> known;
};

/// How to write the instructions of one structure.
struct Program {
	uint32_t root = 0;
	Word example = 0;
	uint64_t seed = 0;
	std::vector<Source> sources;
	Word ones = ~Word(0), zeros = ~Word(0);
	uint32_t scanId = 0;
	std::string text; /* of the example */
	const char *failed = nullptr;
	size_t words = 0;
	int row = -1;
};

uint64_t seedOf(uint32_t root, Word word, unsigned round)
{
	return mix(mix(root, word), round);
}

/// The first bytes of the immediate as a table entry would see them.
uint64_t rawOf(unsigned immediate)
{
	return immediate;
}

/// Infer the program of one structure and check it.
struct Inference {
	uint32_t root;
	const std::vector<Word> &words;
	const Cube &cube;
	uint32_t number;
	Key key;
	Program &program;
	std::vector<unsigned> candidates; /* the next field for each variable */

	Inference(uint32_t root, const std::vector<Word> &words,
		  const Cube &cube, uint32_t number, const Key &key,
		  Program &program)
		: root(root)
		, words(words)
		, cube(cube)
		, number(number)
		, key(key)
		, program(program)
	{
	}

	bool same(const Variable &v, const Source &source, size_t entry) const
	{
		return v.kind == Variable::String ||
				       v.kind == Variable::Number ?
			       source.strings[entry] == v.text :
			       source.values[entry] == v.value;
	}
	bool fits(const Variable &v, const Source &source,
		  const Reading &r) const
	{
		switch (source.how) {
		case Source::Constant:
			return same(v, source, 0);
		case Source::Table: {
			const uint32_t entry = source.field.of(r.parts.word);
			return !source.known[entry] || same(v, source, entry);
		}
		case Source::Disp:
			return v.value == r.disp;
		case Source::Number: {
			const uint64_t value = source.rule(r.raw, r.next);
			return v.kind == Variable::Number ?
				       v.text == writeNumber(
							 value,
							 source.rule.isSigned) :
				       uint64_t(v.value) == value;
		}
		}
		return false;
	}

	/// Choose how to compute a variable from the samples, going through
	/// the candidates after the ones that failed before.
	bool choose(size_t v, const std::vector<Reading> &samples)
	{
		Source &source = program.sources[v];
		const Variable &first = samples[0].variables[v];
		unsigned &next = candidates[v];
		for (;; ++next) {
			source = Source();
			unsigned at = next;
			if (at == 0) {
				source.how = Source::Constant;
				source.strings = { first.text };
				source.values = { first.value };
				source.known = { 1 };
			} else if (--at == 0) {
				if (first.kind != Variable::Member64)
					continue;
				source.how = Source::Disp;
			} else if (--at < 16) {
				if (first.kind != Variable::Member64 &&
				    first.kind != Variable::Number)
					continue;
				if (!samples[0].parts.immediate_size)
					continue;
				source.how = Source::Number;
				source.rule.size =
					samples[0].parts.immediate_size;
				source.rule.width = uint8_t(64 >> (at & 3));
				source.rule.isSigned = at >> 2 & 1;
				source.rule.target = at >> 3 & 1;
				if (source.rule.isSigned &&
				    first.kind != Variable::Number)
					continue;
				/* Few samples wrap, or none. */
				if (source.rule.target && !mode->wide &&
				    source.rule.width == 64)
					continue;
			} else if ((at -= 16) < std::size(fields)) {
				source.how = Source::Table;
				source.field = fields[at];
				const size_t size = size_t(1)
						    << source.field.length;
				source.strings.resize(size);
				source.values.resize(size);
				source.known.resize(size);
			} else
				return false;
			bool good = true;
			for (const Reading &r : samples)
				if (!(good = learn(v, r)))
					break;
			if (good)
				return true;
		}
	}

	/// Compare a variable with its source, and fill a table entry that no
	/// instruction reached before.
	bool learn(size_t v, const Reading &r)
	{
		Source &source = program.sources[v];
		const Variable &variable = r.variables[v];
		if (!fits(variable, source, r))
			return false;
		if (source.how != Source::Table)
			return true;
		const uint32_t entry = source.field.of(r.parts.word);
		source.strings[entry] = variable.text;
		source.values[entry] = variable.value;
		source.known[entry] = 1;
		return true;
	}

	bool belongs(Word word) const
	{
		return cube.values[extract(word, cube.bits)] == number;
	}

	/// Read an instruction and learn from it. Returns the first variable
	/// that does not fit, or -1.
	int check(Word word, uint64_t seed, const Choice &choice, bool &fatal)
	{
		static thread_local Reading r;
		const Encoded e = encode(root, word, seed, choice);
		if (!decoder().read(root, e, seed, r)) {
			/* The library does not take these either. */
			fatal = r.parts.length <= longest;
			return -1;
		}
		if (r.strange || !(r.key == key)) {
			fatal = true;
			return 0;
		}
		for (size_t v = 0; v < r.variables.size(); ++v)
			if (!learn(v, r)) {
				if (getenv("X86_DEBUG")) {
					const Source &x = program.sources[v];
					const uint32_t entry =
						x.how == Source::Table ?
							x.field.of(
								r.parts.word) :
							0;
					fprintf(stderr,
						"    %s %s: v%zu how %d field %u+%u entry %x has '%s' %lld, now '%s' %lld word %llx\n",
						r.mnemonic.c_str(),
						decoder().text.insn->op_str, v,
						x.how, x.field.low,
						x.field.length, entry,
						x.how <= 1 ? x.strings[entry]
								     .c_str() :
							     "",
						x.how <= 1 ?
							(long long)x
								.values[entry] :
							0,
						r.variables[v].text.c_str(),
						(long long)r.variables[v].value,
						(unsigned long long)
							r.parts.word);
				}
				return int(v);
			}
		return -1;
	}

	/// Go through the instructions of the structure. Returns the first
	/// variable that does not fit, or -1.
	int all(bool &fatal)
	{
		const bool memory = program.example >> X86_WORD_MEMORY & 1;
		int bad;
		for (unsigned round = 0; round < roundsOf(root); ++round)
			for (Word word : words) {
				bad = check(word,
					    seedOf(root, word, 100 + round),
					    Choice(), fatal);
				if (fatal || bad >= 0)
					return bad;
			}
		auto tables = [&](Field field) {
			for (const Source &source : program.sources)
				if (source.how == Source::Table &&
				    source.field.mask() & field.mask())
					return true;
			return false;
		};
		Choice choice;
		if (tables(immediateField) && !immediateDecides[root])
			for (choice.immediate = 0; choice.immediate < 256;
			     ++choice.immediate)
				for (unsigned i = 0; i < 2; ++i) {
					const Word word =
						words[(choice.immediate * 2 + i) %
						      words.size()];
					bad = check(word,
						    seedOf(root, word, 200 + i),
						    choice, fatal);
					if (fatal || bad >= 0)
						return bad;
				}
		choice = Choice();
		if (!memory)
			return -1;
		/* Every start of an address with every segment, and every
		 * index with and without a base. */
		const Word registers = 15ull << X86_WORD_RM;
		std::set<Word> seen;
		for (Word word : words) {
			if (!seen.insert(word & registers).second)
				continue;
			const bool sib = (word & 7) == 4;
			for (int mod = 0; mod < 3; ++mod)
				for (choice.segment = 0;
				     choice.segment <
				     (isVex(root) || segmentDecides[root] ? 1 :
									    7);
				     ++choice.segment)
					for (int byte = 0;
					     byte < (sib ? 256 : 1); ++byte)
						for (choice.extend = 0;
						     choice.extend <
						     (sib && mode->wide ? 2 :
									  1);
						     ++choice.extend) {
							if (choice.segment &&
							    byte >= 8)
								continue;
							choice.address =
								mod << 8 | byte;
							bad = check(
								word,
								seedOf(root,
								       word,
								       300 + unsigned(
										     byte)),
								choice, fatal);
							if (fatal || bad >= 0)
								return bad;
						}
		}
		return -1;
	}

	void run()
	{
		std::vector<Reading> samples;
		const size_t step = std::max<size_t>(1, words.size() / 128);
		for (size_t at = 0; at < words.size(); at += step)
			for (unsigned round = 0; round < 6; ++round) {
				const uint64_t seed =
					seedOf(root, words[at], round);
				Reading r;
				if (!decoder().read(
					    root, encode(root, words[at], seed),
					    seed, r) &&
				    r.parts.length > longest)
					continue;
				if (!(r.key == key)) {
					program.failed = "unstable";
					return;
				}
				samples.push_back(std::move(r));
			}
		program.example = samples[0].parts.word;
		program.sources.resize(samples[0].variables.size());
		candidates.assign(program.sources.size(), 0);
		for (size_t v = 0; v < program.sources.size(); ++v)
			if (!choose(v, samples)) {
				program.failed = "variable";
				program.text +=
					" <" + samples[0].variables[v].text +
					"> @" +
					std::to_string(
						samples[0].variables[v].offset);
				return;
			}
		for (unsigned attempt = 0;; ++attempt) {
			bool fatal = false;
			const int bad = all(fatal);
			if (fatal) {
				program.failed = "unstable";
				return;
			}
			if (bad < 0)
				return;
			++candidates[size_t(bad)];
			if (attempt > 400 || !choose(size_t(bad), samples)) {
				program.failed = "variable";
				program.text +=
					" {" +
					samples[0].variables[size_t(bad)].text +
					"} @" +
					std::to_string(
						samples[0]
							.variables[size_t(bad)]
							.offset);
				return;
			}
		}
	}
};

//===----------------------------------------------------------------------===//
// Enumeration
//===----------------------------------------------------------------------===//

/// The programs of the instructions of one opcode, and the program of every
/// combination of the control fields.
struct Opcode {
	Cube cube;
	std::vector<std::unique_ptr<Program> > programs; /* from one on */
	std::map<std::string, size_t> strange;
	size_t valid = 0;
};
std::vector<Opcode> opcodes(rootCount);

/// The ID that the instructions have with text off, whatever their segment
/// prefix, or zero if it varies.
uint32_t scanIdOf(uint32_t root, const std::vector<Word> &words)
{
	uint32_t id = 0;
	const size_t step = std::max<size_t>(1, words.size() / 16);
	for (size_t at = 0; at < words.size(); at += step)
		for (int segment = 0; segment < (isVex(root) ? 1 : 7);
		     ++segment) {
			Choice choice;
			choice.segment = segment;
			choice.address = 0; /* short enough for any prefix */
			if (segment && !(words[at] >> X86_WORD_MEMORY & 1))
				break;
			const Encoded e = encode(root, words[at],
						 seedOf(root, words[at], 500),
						 choice);
			const uint32_t mine = decoder().scanId(e);
			if (!mine || (id && id != mine))
				return 0;
			id = mine;
		}
	return id;
}

void enumerate(uint32_t root)
{
	Opcode &mine = opcodes[root];
	if (layout.opcodes[root] & X86_OPCODE_OTHER) {
		mine.cube.values.assign(1, 0);
		return;
	}
	static thread_local Reading r;
	std::vector<Key> keys;
	std::vector<std::vector<Word> > words;
again:
	const Word control = controlBits(root) |
			     (immediateDecides[root] ? immediateBits : 0);
	mine.cube.bits = bitsOf(control);
	mine.cube.values.assign(size_t(1) << mine.cube.bits.size(), 0);
	mine.strange.clear();
	mine.valid = 0;
	keys.assign(1, Key());
	words.assign(1, {});
	std::unordered_map<Key, uint32_t, KeyHash> numbers;
	for (uint32_t index = 0; index < mine.cube.values.size(); ++index) {
		const Word word = deposit(index, mine.cube.bits);
		if (!reachable(root, word)) {
			mine.cube.values[index] = anyRow;
			continue;
		}
		/* An address size without an address is for the ordinary
		 * decoder: it counts for string instructions, and else nobody
		 * writes it. */
		if ((word >> X86_WORD_ADSIZE & 1) &&
		    !(word >> X86_WORD_MEMORY & 1))
			continue;
		uint32_t number = 0;
		const char *reason = nullptr;
		std::string mnemonic;
		bool valid = false;
		for (unsigned round = 0; round < roundsOf(root); ++round) {
			const uint64_t seed = seedOf(root, word, round);
			const Encoded e = encode(root, word, seed);
			if (!decoder().read(root, e, seed, r)) {
				if (r.parts.length > longest)
					continue;
				if (valid)
					reason = "sometimes valid";
				break;
			}
			if (!valid)
				mnemonic = r.mnemonic;
			else if (mnemonic != r.mnemonic) {
				if (!immediateDecides[root] &&
				    r.parts.immediate_size == 1) {
					immediateDecides[root] = 1;
					goto again;
				}
				if (!segmentDecides[root] &&
				    r.parts.word >> X86_WORD_MEMORY & 1 &&
				    !isVex(root)) {
					segmentDecides[root] = 1;
					goto again;
				}
			}
			if (r.strange)
				reason = r.strange;
			valid = true;
			auto at = numbers.emplace(r.key, uint32_t(keys.size()));
			if (at.second) {
				keys.push_back(r.key);
				words.push_back({});
			}
			if (number && number != at.first->second && !reason)
				reason = "several structures";
			number = at.first->second;
			if (reason)
				break;
		}
		mine.valid += valid;
		if (reason) {
			++mine.strange[std::string(reason) + ": " + r.mnemonic];
			continue;
		}
		if (!valid)
			continue;
		mine.cube.values[index] = number;
		words[number].push_back(word);
	}
	mine.programs.resize(keys.size());
	for (uint32_t number = 1; number < keys.size(); ++number) {
		if (words[number].empty())
			continue;
		std::unique_ptr<Program> program(new Program);
		program->root = root;
		program->words = words[number].size();
		const Word word = words[number][0];
		Encoded e;
		for (unsigned round = 0;; ++round) {
			program->seed = seedOf(root, word, round);
			e = encode(root, word, program->seed);
			if (decoder().read(root, e, program->seed, r))
				break;
		}
		program->text = r.mnemonic + " " + decoder().text.insn->op_str;
		program->scanId = scanIdOf(root, words[number]);
		for (Word w : words[number]) {
			program->ones &= w;
			program->zeros &= ~w;
		}
		/* Only what the forms of the opcode differ in counts. */
		const Word shown = control |
				   (segmentDecides[root] ? segmentBits : 0);
		program->ones &= shown;
		program->zeros &= shown;
		Inference(root, words[number], mine.cube, number, keys[number],
			  *program)
			.run();
		/* The example has to be the one of the seed. */
		program->example = word;
		if (program->failed && !strcmp(program->failed, "variable") &&
		    !flagsDecide[root]) {
			flagsDecide[root] = 1;
			mine.programs.clear();
			goto again;
		}
		mine.programs[number] = std::move(program);
	}
}

//===----------------------------------------------------------------------===//
// Rows
//===----------------------------------------------------------------------===//

Pool<std::string> texts, wides;
Pool<uint32_t> values;
std::vector<x86_word_row> rows(1);
std::vector<cs_word_detail> details(1);
std::vector<uint64_t> images, controls;
std::vector<x86_word_piece> pieces(1);
std::vector<cs_word_more_patch> morePatches(1);
std::map<std::string, uint32_t> knownRows, knownDetails, knownImages,
	knownPieces, knownMorePatches;

/* One byte stays zero, which makes every entry a C string. */
constexpr size_t textLimit = sizeof(cs_word_text::text) - 1;
constexpr size_t wideLimit = sizeof(x86_word_wide::text) - 1;

/// A piece of the operand text: a string that a field selects, or a number.
struct Token {
	enum Kind { Text, Base, Index, Disp, Number } kind = Text;
	uint8_t low = 0, length = 0;
	std::vector<std::string> strings = { "" };
	std::vector<uint8_t> known = { 1 };
	NumberRule rule;
	bool comma = false; /* in front of the number */

	size_t longest() const
	{
		size_t most = 0;
		for (size_t i = 0; i < strings.size(); ++i)
			if (known[i])
				most = std::max(most, strings[i].size());
		return most;
	}
	bool append(const std::string &text, size_t limit)
	{
		if (longest() + text.size() > limit)
			return false;
		for (size_t i = 0; i < strings.size(); ++i)
			if (known[i])
				strings[i] += text;
		return true;
	}
	bool prepend(const std::string &text, size_t limit)
	{
		if (longest() + text.size() > limit)
			return false;
		for (size_t i = 0; i < strings.size(); ++i)
			if (known[i])
				strings[i] = text + strings[i];
		return true;
	}
};
typedef std::vector<Token> Tokens;

/// A member of cs_detail, or two neighbors, that follow from a field.
struct Patch {
	uint16_t offset = 0;
	uint8_t low = 0, length = 0;
	uint32_t kind = X86_PATCH_PAIR;
	std::vector<uint32_t> values;
	std::vector<uint8_t> known;
	NumberRule rule;
};

bool fail(Program &program, const char *reason)
{
	program.failed = reason;
	return false;
}

/// A number of one byte as strings by its value.
Token tabulate(const NumberRule &rule, bool comma)
{
	Token t;
	t.low = immediateField.low;
	t.length = immediateField.length;
	t.strings.resize(256);
	t.known.assign(256, 1);
	for (unsigned i = 0; i < 256; ++i)
		t.strings[i] = (comma ? ", " : "") +
			       writeNumber(rule(i, 0), rule.isSigned);
	return t;
}

/// The operand text of a program. Literals join the string next to them.
Tokens tokensOf(const Program &program, const Reading &r)
{
	Tokens tokens;
	std::string literal;
	auto flush = [&](bool number) {
		if (!tokens.empty() && tokens.back().kind == Token::Text &&
		    !number && tokens.back().append(literal, textLimit))
			literal.clear();
	};
	auto literals = [&] {
		for (size_t at = 0; at < literal.size(); at += textLimit) {
			Token t;
			t.strings = { literal.substr(at, textLimit) };
			tokens.push_back(t);
		}
		literal.clear();
	};
	for (size_t v = 0; v < r.variables.size(); ++v) {
		const Variable &variable = r.variables[v];
		const Source &source = program.sources[v];
		if (variable.kind != Variable::String &&
		    variable.kind != Variable::Number)
			break;
		literal += variable.literal;
		if (r.address >= 0 &&
		    (int(v) == r.address || int(v) == r.address + 1)) {
			flush(false);
			if (!literal.empty())
				literals();
			Token t;
			t.kind = int(v) == r.address ? Token::Base :
						       Token::Index;
			if (source.how == Source::Table) {
				t.low = source.field.low;
				t.length = source.field.length;
			}
			t.strings = source.strings;
			t.known = source.known;
			tokens.push_back(t);
			if (int(v) == r.address + 1) {
				Token disp;
				disp.kind = Token::Disp;
				tokens.push_back(disp);
			}
			continue;
		}
		if (source.how == Source::Constant) {
			literal += variable.text;
			continue;
		}
		Token t;
		if (source.how == Source::Number) {
			t.kind = Token::Number;
			t.rule = source.rule;
			if (literal.size() >= 2 &&
			    !literal.compare(literal.size() - 2, 2, ", ")) {
				literal.resize(literal.size() - 2);
				t.comma = true;
			}
			flush(false);
			if (!literal.empty())
				literals();
			tokens.push_back(t);
			continue;
		}
		t.low = source.field.low;
		t.length = source.field.length;
		t.strings = source.strings;
		t.known = source.known;
		flush(false);
		if (!t.prepend(literal, textLimit))
			literals();
		literal.clear();
		tokens.push_back(t);
	}
	literal += r.tail;
	flush(false);
	if (!literal.empty())
		literals();
	return tokens;
}

/// A row whose tables are not shared yet.
struct Layout {
	x86_word_row row;
	Token slots[4];
	Patch patches[4];
	bool patched[4] = { false, false, false, false };
	Tokens special; /* the whole text, if the slots do not hold it */
};

uint64_t controlOf(const NumberRule &rule)
{
	return X86_CONTROL(64 - 8 * rule.size, 64 - rule.width,
			   X86_CONTROL_IMMEDIATE) |
	       (rule.target ? X86_CONTROL_TARGET : 0) |
	       uint64_t(X86_STYLE_ZERO | (rule.isSigned ? X86_STYLE_SIGNED : 0))
		       << X86_CONTROL_STYLE;
}

/// Put the text into the four slots and the number between the last two.
bool arrange(const Tokens &tokens, Layout &layout)
{
	size_t at = 0;
	auto take = [&](unsigned slot) { layout.slots[slot] = tokens[at++]; };
	auto is = [&](Token::Kind kind) {
		return at < tokens.size() && tokens[at].kind == kind;
	};
	bool memory = false;
	for (const Token &t : tokens)
		memory |= t.kind == Token::Base;
	if (memory) {
		if (is(Token::Text))
			take(0);
		if (!is(Token::Base))
			return false;
		take(1);
		if (!is(Token::Index))
			return false;
		take(2);
		++at; /* the displacement */
		layout.row.control |= X86_CONTROL_DISP |
				      uint64_t(X86_STYLE_SUM | X86_STYLE_SIGNED)
					      << X86_CONTROL_STYLE;
	} else {
		for (unsigned slot = 0; slot < 3 && is(Token::Text); ++slot)
			take(slot);
		if (is(Token::Number)) {
			layout.row.control |= controlOf(tokens[at].rule);
			if (tokens[at].comma)
				layout.row.control |= uint64_t(X86_STYLE_COMMA)
						      << X86_CONTROL_STYLE;
			++at;
		}
	}
	if (is(Token::Text))
		take(3);
	if (is(Token::Number) && !layout.slots[3].length &&
	    tokens[at].rule.size == 1 && !tokens[at].rule.target) {
		Token number = tabulate(tokens[at].rule, tokens[at].comma);
		if (!number.prepend(layout.slots[3].strings[0], textLimit))
			return false;
		layout.slots[3] = number;
		++at;
	}
	return at == tokens.size();
}

/// The number of the slots' row, if it has one.
bool isRowNumber(const Layout &layout, const NumberRule &rule)
{
	const uint64_t mask =
		X86_CONTROL(63, 63, X86_CONTROL_IMMEDIATE | X86_CONTROL_TARGET);
	return !((layout.row.control ^ controlOf(rule)) & mask);
}

bool joinPatch(Layout &layout, unsigned slot, const Patch &patch,
	       unsigned limit)
{
	Token &text = layout.slots[slot];
	if (layout.patched[slot] ||
	    (slot == 3) != (patch.kind == X86_PATCH_SIGNED))
		return false;
	unsigned low = patch.low, end = patch.low + patch.length;
	if (text.length) {
		low = std::min<unsigned>(low, text.low);
		end = std::max<unsigned>(end, text.low + text.length);
	}
	if (end - low > limit)
		return false;
	layout.patched[slot] = true;
	Patch &mine = layout.patches[slot];
	mine = patch;
	widen(mine.values, mine.known, mine.low, mine.length, low, end - low);
	widen(text.strings, text.known, text.low, text.length, low, end - low);
	return true;
}

bool hostPatch(Layout &layout, Patch patch)
{
	/* The last slot stores a signed value of 64 bits, which does for a
	 * register too. */
	bool single = patch.kind == X86_PATCH_PAIR;
	for (size_t i = 0; single && i < patch.values.size(); ++i)
		single &= !patch.known[i] || patch.values[i] < 0x8000;
	for (unsigned pass = 0; pass < 3; ++pass)
		for (unsigned slot = 0; slot < 4; ++slot) {
			const Token &text = layout.slots[slot];
			Patch mine = patch;
			if (slot == 3 && single)
				mine.kind = X86_PATCH_SIGNED;
			if (pass == 0 && (text.low != patch.low ||
					  text.length != patch.length))
				continue;
			if (pass == 1 && text.length)
				continue;
			if (joinPatch(layout, slot, mine, pass == 2 ? 8 : 63))
				return true;
		}
	return false;
}

bool lowerDetail(Program &program, const Reading &r, Layout &layout)
{
	const cs_detail *detail = &r.detail;
	const cs_x86 &x = detail->x86;
	cs_word_detail record;
	memset(&record, 0, sizeof(record));
	if (detail->groups_count > 7)
		return fail(program, "many groups");
	if (x.op_count > 6)
		return fail(program, "many operands");
	std::vector<cs_word_more_patch> more;
	/* The first registers of a list are in the record. */
	auto list = [&](const uint16_t *registers, unsigned count,
			size_t offset, uint16_t *to) {
		for (unsigned i = 0; i < count && i < 4; ++i)
			to[i] = registers[i];
		if (count <= 4)
			return;
		const std::vector<uint32_t> rest(registers + 4,
						 registers + count);
		cs_word_more_patch further;
		memset(&further, 0, sizeof(further));
		further.value.base =
			values.add(rest, std::vector<uint8_t>(rest.size(), 1));
		further.value.mask = uint8_t(rest.size());
		further.offset = uint16_t(offset + 8);
		further.kind = X86_PATCH_REGISTERS;
		more.push_back(further);
	};
	list(detail->regs_read,
	     initializedRegisters(detail->regs_read, detail->regs_read_count),
	     offsetof(cs_detail, regs_read), record.regs_read);
	list(detail->regs_write,
	     initializedRegisters(detail->regs_write, detail->regs_write_count),
	     offsetof(cs_detail, regs_write), record.regs_write);
	record.regs_read_count = detail->regs_read_count;
	record.regs_write_count = detail->regs_write_count;
	memcpy(record.groups, detail->groups, detail->groups_count);
	record.groups_count = detail->groups_count;
	record.writeback = detail->writeback;
	record.op_count = x.op_count;

	const size_t start = offsetof(cs_detail, x86),
		     operands = start + offsetof(cs_x86, operands),
		     end = operands + x.op_count * sizeof(cs_x86_op);
	cs_x86 copy = x;
	copy.sib_base = X86_REG_INVALID;
	/* The writer copies three operands unconditionally, then clears the
	 * unused tail in one fixed-size store sequence. Put discard patches
	 * in that tail, never over live data or another record's image. */
	const size_t copied =
		operands + CS_WORD_COPIED_OPERANDS * sizeof(cs_x86_op);
	const uint16_t spare = uint16_t(std::max(copied, end));
	std::vector<uint64_t> image((spare - start - X86_IMAGE_START + 7) / 8);
	record.number = record.number32 = spare;
	bool taken = false;
	std::vector<Patch> patches;
	std::vector<Patch> numbers;
	char *bytes = (char *)&copy;
	/* Segment and base, and index and scale, are neighbors. */
	std::map<uint16_t, size_t> variable;
	for (size_t v = 0; v < r.variables.size(); ++v)
		if (r.variables[v].offset)
			variable[r.variables[v].offset] = v;
	for (auto &entry : variable) {
		const uint16_t offset = entry.first;
		const Source &source = program.sources[entry.second];
		const size_t in = (offset - operands) % sizeof(cs_x86_op);
		const bool memory =
			x.operands[(offset - operands) / sizeof(cs_x86_op)]
				.type == X86_OP_MEM;
		if (memory && (in == offsetof(cs_x86_op, mem.base) ||
			       in == offsetof(cs_x86_op, mem.scale)))
			continue;
		Patch patch;
		patch.offset = offset;
		if (memory && (in == offsetof(cs_x86_op, mem.segment) ||
			       in == offsetof(cs_x86_op, mem.index))) {
			const Source &other = program.sources[variable.at(
				uint16_t(offset + 4))];
			if (source.how == Source::Constant &&
			    other.how == Source::Constant)
				continue;
			/* Both as functions of the wider field. */
			const Source &wide =
				source.field.length > other.field.length ?
					source :
					other;
			patch.low = wide.field.low;
			patch.length = wide.field.length;
			patch.values.resize(size_t(1) << patch.length);
			patch.known.resize(patch.values.size());
			for (size_t i = 0; i < patch.values.size(); ++i) {
				const Word word = Word(i) << patch.low;
				uint32_t parts[2];
				bool known = true;
				for (unsigned k = 0; k < 2; ++k) {
					const Source &one = k ? other : source;
					if (one.how != Source::Constant &&
					    (one.how != Source::Table ||
					     (one.field.mask() &
					      ~wide.field.mask())))
						return fail(program,
							    "address members");
					const uint32_t at = one.field.of(word);
					known &= one.known[at] != 0;
					parts[k] = uint32_t(one.values[at]);
				}
				if (known &&
				    (parts[0] > 0xffff || parts[1] > 0xffff))
					return fail(program, "wide member");
				patch.values[i] =
					known ? parts[0] | parts[1] << 16 : 0;
				patch.known[i] = known;
			}
			memset(bytes + (offset - start), 0, 8);
			patches.push_back(patch);
			continue;
		}
		if (source.how == Source::Constant)
			continue;
		const bool wide = r.variables[entry.second].kind ==
				  Variable::Member64;
		memset(bytes + (offset - start), 0, wide ? 8 : 4);
		if (source.how == Source::Table) {
			patch.kind = wide ? X86_PATCH_SIGNED : X86_PATCH_PAIR;
			patch.low = source.field.low;
			patch.length = source.field.length;
			patch.known = source.known;
			for (size_t i = 0; i < source.values.size(); ++i) {
				const int64_t value = source.values[i];
				if (source.known[i] &&
				    (wide ? value != int32_t(value) :
					    value < 0 || value > 0xffff))
					return fail(program, "wide member");
				patch.values.push_back(uint32_t(value));
			}
			patches.push_back(patch);
			continue;
		}
		const bool disp = source.how == Source::Disp;
		if (!taken &&
		    (disp ? (layout.row.control & X86_CONTROL_DISP) != 0 :
			    isRowNumber(layout, source.rule))) {
			taken = true;
			record.number = offset;
			continue;
		}
		if (!disp && source.rule.size == 1 && !source.rule.target) {
			patch.kind = X86_PATCH_SIGNED;
			patch.low = immediateField.low;
			patch.length = immediateField.length;
			patch.known.assign(256, 1);
			for (unsigned i = 0; i < 256; ++i)
				patch.values.push_back(
					uint32_t(source.rule(i, 0)));
			bool fits = true;
			for (unsigned i = 0; i < 256; ++i)
				fits &= int64_t(source.rule(i, 0)) ==
					int32_t(patch.values[i]);
			if (fits) {
				patches.push_back(patch);
				continue;
			}
		}
		patch.kind = X86_PATCH_NUMBER;
		patch.rule = source.rule;
		if (disp)
			patch.rule.size = 0; /* the displacement */
		numbers.push_back(patch);
	}
	for (const Patch &patch : patches) {
		if (hostPatch(layout, patch))
			continue;
		cs_word_more_patch further;
		memset(&further, 0, sizeof(further));
		further.value = fieldOf(values.add(patch.values, patch.known),
					patch.low, patch.length);
		further.offset = patch.offset;
		further.kind = uint16_t(patch.kind);
		more.push_back(further);
	}
	for (const Patch &patch : numbers) {
		cs_word_more_patch further;
		memset(&further, 0, sizeof(further));
		const uint64_t control = patch.rule.size ?
						 controlOf(patch.rule) :
						 X86_CONTROL_DISP;
		size_t at = 0;
		while (at < controls.size() && controls[at] != control)
			++at;
		if (at == controls.size())
			controls.push_back(control);
		further.value.base = uint16_t(at);
		further.offset = patch.offset;
		further.kind = X86_PATCH_NUMBER;
		more.push_back(further);
	}
	for (unsigned i = 0; i < 4; ++i) {
		record.value[i].offset =
			layout.patched[i] ? layout.patches[i].offset : spare;
		if (layout.patched[i])
			record.value[i].base =
				values.add(layout.patches[i].values,
					   layout.patches[i].known);
	}
	memcpy(image.data(), (const char *)&copy + X86_IMAGE_START,
	       end - start - X86_IMAGE_START);
	layout.row.image =
		share16(knownImages, images, image.data(), image.size());
	if (!more.empty()) {
		record.more_count = uint8_t(more.size());
		record.more = share16(knownMorePatches, morePatches,
				      more.data(), more.size());
	}
	if (!more.empty() || x.op_count > CS_WORD_COPIED_OPERANDS || r.offset)
		layout.row.control |= X86_CONTROL_SPECIAL_DETAIL;
	if (r.offset)
		layout.row.control |= X86_CONTROL_OFFSET;
	layout.row.detail = share16(knownDetails, details, &record, 1);
	return true;
}

/// True if every copy of the library stays within the text.
bool textFits(const Tokens &tokens)
{
	size_t end = 0;
	bool fits = true;
	for (const Token &t : tokens) {
		const size_t space = sizeof(cs_insn::op_str) -
				     (t.kind == Token::Base ?
					      sizeof(x86_word_wide) :
					      sizeof(cs_word_text));
		if (t.kind == Token::Disp || t.kind == Token::Number) {
			fits &= end + 6 <= space;
			end += 6 + 16;
		} else {
			fits &= end <= space;
			end += t.longest();
		}
	}
	return fits;
}

uint16_t addWide(const std::vector<std::string> &strings,
		 const std::vector<uint8_t> &known)
{
	return wides.add(strings, known);
}

bool lower(Program &program)
{
	static thread_local Reading r;
	const Encoded e = encode(program.root, program.example, program.seed);
	if (!decoder().read(program.root, e, program.seed, r))
		die("example of %s", program.text.c_str());
	Layout layout;
	x86_word_row &row = layout.row;
	memset(&row, 0, sizeof(row));
	if (r.mnemonic.size() >= sizeof(row.mnemonic))
		return fail(program, "long mnemonic");
	strcpy(row.mnemonic, r.mnemonic.c_str());
	const Tokens tokens = tokensOf(program, r);
	bool special = false;
	for (const Token &t : tokens)
		if (t.longest() >
		    (t.kind == Token::Base ? wideLimit : textLimit))
			return fail(program, "long string");
	if (!textFits(tokens))
		return fail(program, "long text");
	if (!arrange(tokens, layout) || r.parts.word >> X86_WORD_ADSIZE & 1) {
		special = true;
		layout = Layout();
		memset(&row, 0, sizeof(row));
		strcpy(row.mnemonic, r.mnemonic.c_str());
		row.control |= X86_CONTROL_SPECIAL;
	}
	row.id = uint16_t(r.id);
	if (r.detail.x86.prefix[0])
		row.control |= X86_CONTROL_REPEAT;
	if (!lowerDetail(program, r, layout))
		return false;
	for (unsigned i = 0; i < 4; ++i) {
		const Token &t = layout.slots[i];
		const uint16_t base = i == 1 ? addWide(t.strings, t.known) :
					       texts.add(t.strings, t.known);
		row.slot[i] = fieldOf(base, t.low, t.length);
	}
	if (special) {
		std::vector<x86_word_piece> mine;
		for (const Token &t : tokens) {
			x86_word_piece piece;
			memset(&piece, 0, sizeof(piece));
			switch (t.kind) {
			case Token::Disp:
				piece.kind = X86_PIECE_DISP;
				break;
			case Token::Number: {
				const uint64_t control =
					controlOf(t.rule) |
					(t.comma ?
						 uint64_t(X86_STYLE_COMMA)
							 << X86_CONTROL_STYLE :
						 0);
				size_t at = 0;
				while (at < controls.size() &&
				       controls[at] != control)
					++at;
				if (at == controls.size())
					controls.push_back(control);
				piece.kind = X86_PIECE_NUMBER;
				piece.value.base = uint16_t(at);
				break;
			}
			case Token::Base:
				piece.kind = X86_PIECE_WIDE;
				piece.value =
					fieldOf(addWide(t.strings, t.known),
						t.low, t.length);
				break;
			default:
				piece.kind = X86_PIECE_TEXT;
				piece.value =
					fieldOf(texts.add(t.strings, t.known),
						t.low, t.length);
				break;
			}
			mine.push_back(piece);
		}
		mine.push_back(x86_word_piece());
		row.more =
			share16(knownPieces, pieces, mine.data(), mine.size());
	}
	row.check_mask = program.ones | program.zeros;
	row.check_value = program.ones;
	program.row = int(share(knownRows, rows, &row, 1));
	return true;
}

void lowerAll(const std::vector<uint32_t> &selected)
{
	/* Row zero, detail zero and string zero are the empty ones. No word
	 * passes the check of row zero. */
	texts.add({ "" }, { 1 });
	wides.add({ "" }, { 1 });
	values.add({ 0 }, { 1 });
	memset(&rows[0], 0, sizeof(rows[0]));
	rows[0].check_value = 1;
	memset(&details[0], 0, sizeof(details[0]));
	memset(&morePatches[0], 0, sizeof(morePatches[0]));
	memset(&pieces[0], 0, sizeof(pieces[0]));
	size_t special = 0, specialDetail = 0, count = 0;
	std::map<std::string, size_t> reasons;
	for (uint32_t root : selected)
		for (auto &program : opcodes[root].programs) {
			if (!program)
				continue;
			++count;
			if (program->failed || !lower(*program)) {
				++reasons[program->failed];
				if (verbose)
					fprintf(stderr, "  %u %02x: %s: %s\n",
						root >> 8, root & 0xff,
						program->failed,
						program->text.c_str());
				continue;
			}
			const x86_word_row &row = rows[size_t(program->row)];
			if (row.control & X86_CONTROL_SPECIAL)
				++special;
			else if (row.control & X86_CONTROL_SPECIAL_DETAIL)
				++specialDetail;
			if (verbose &&
			    row.control & (X86_CONTROL_SPECIAL |
					   X86_CONTROL_SPECIAL_DETAIL))
				fprintf(stderr, "  %u %02x:%s special%s: %s\n",
					root >> 8, root & 0xff,
					program->example >> X86_WORD_ADSIZE &
							1 ?
						" narrow" :
						"",
					row.control & X86_CONTROL_SPECIAL ?
						"" :
						" detail",
					program->text.c_str());
		}
	fprintf(stderr,
		"%zu programs; %zu rows (%zu special, %zu more in detail), "
		"%zu details, %zu images (%zu), %zu strings, %zu starts, %zu "
		"values, %zu numbers\n",
		count, rows.size(), special, specialDetail, details.size(),
		knownImages.size(), images.size(), texts.entries.size(),
		wides.entries.size(), values.entries.size(), controls.size());
	for (auto &reason : reasons)
		fprintf(stderr, "  %6zu %s\n", reason.second,
			reason.first.c_str());
}

//===----------------------------------------------------------------------===//
// Trees and output
//===----------------------------------------------------------------------===//

Tree rowTree, scanTree;

void buildTrees(const std::vector<uint32_t> &selected)
{
	std::vector<Cube> rowCubes(rootCount), scanCubes(rootCount);
	parallel(selected.size(), [&](size_t which) {
		const uint32_t root = selected[which];
		const Opcode &o = opcodes[root];
		Cube &mine = rowCubes[root], &scan = scanCubes[root];
		mine = scan = o.cube;
		std::set<uint32_t> present;
		for (uint32_t &value : mine.values) {
			if (value == anyRow)
				continue;
			const int row = value ? o.programs[value]->row : 0;
			value = row > 0 ? uint32_t(row) : 0;
			if (value)
				present.insert(value);
		}
		/* A form without a row may end at any row that rejects it. */
		for (uint32_t i = 0; i < mine.values.size(); ++i) {
			if (mine.values[i])
				continue;
			const Word word = deposit(i, mine.bits);
			bool rejected = true;
			for (uint32_t number : present)
				rejected &= ((word ^ rows[number].check_value) &
					     rows[number].check_mask &
					     ~segmentBits) != 0;
			if (rejected)
				mine.values[i] = anyRow;
		}
		reduce(mine);
		/* The library has no check for an ID alone. */
		for (uint32_t &value : scan.values)
			if (value != anyRow)
				value = value ? o.programs[value]->scanId : 0;
		reduce(scan);
		// X86_FUNCTION(parse) does not load immediate data for ID-only
		// lookups. Other maps use the full prefix parser.
		if ((root >> 8) <= X86_MAP_0F)
			for (uint8_t bit : scan.bits)
				if ((Word(1) << bit) & immediateBits)
					die("scan opcode %#x requires an immediate byte",
					    root);
	});
	rowTree.name = "rows";
	scanTree.name = "scan";
	auto describe = [&](uint32_t root) {
		return std::to_string(opcodes[root].programs.size()) + " forms";
	};
	rowTree.plant(mode->name, rootCount, selected, rowCubes, describe);
	scanTree.plant(mode->name, rootCount, selected, scanCubes, describe);
}

std::string generate()
{
	Writer out;
	out.integers("uint32_t", "rex",
		     std::vector<uint32_t>(layout.rex, layout.rex + 32));
	out.integers("uint64_t", "modrm",
		     std::vector<uint64_t>(layout.modrm, layout.modrm + 256));
	out.integers("uint32_t", "opcodes",
		     std::vector<uint32_t>(layout.opcodes,
					   layout.opcodes + rootCount));
	out.integers("uint64_t", "sib",
		     std::vector<uint64_t>(layout.sib, layout.sib + 1024));
	/* The registers of an address of 32 or 64 bits, as base and index. */
	std::vector<uint16_t> names(64);
	for (unsigned i = 0; i < 64; ++i)
		if ((i & 31) < 16)
			names[i] = uint16_t(i & 32 && mode->wide ?
						    wideIds[i & 15] :
						    narrowIds[i & 15]);
	out.integers("uint16_t", "address_names", names);
	out.directive("#ifndef CAPSTONE_DIET");
	writeTree(out, rowTree);
	out.open("cs_word_text", "word_texts", texts.entries.size());
	for (const std::string &s : texts.entries)
		out.item("{" + quote(s) + "," + std::to_string(s.size()) +
			 "},");
	out.close(texts.entries.size());
	out.open("x86_word_wide", "word_wides", wides.entries.size());
	for (const std::string &s : wides.entries)
		out.item("{" + quote(s) + "," + std::to_string(s.size()) +
			 "},");
	out.close(wides.entries.size());
	std::vector<uint32_t> members = values.entries;
	members.resize(std::max<size_t>(256, members.size()));
	out.integers("uint32_t", "word_values", members);
	out.integers("uint64_t", "word_controls", controls);
	out.open("x86_word_row", "word_rows", rows.size());
	for (const x86_word_row &r : rows) {
		char buffer[256];
		snprintf(buffer, sizeof(buffer),
			 "0x%" PRIx64 ",0x%" PRIx64 ",0x%" PRIx64
			 ",%u,%u,%u,%u",
			 r.check_mask, r.check_value, r.control, r.id, r.detail,
			 r.image, r.more);
		out.line("{" + quote(r.mnemonic) + ",{" + fieldText(r.slot[0]) +
			 "," + fieldText(r.slot[1]) + "," +
			 fieldText(r.slot[2]) + "," + fieldText(r.slot[3]) +
			 "}," + buffer + "},");
	}
	out.close(rows.size());
	out.open("x86_word_piece", "word_pieces", pieces.size());
	for (const x86_word_piece &p : pieces)
		out.item("{" + fieldText(p.value) + "," +
			 std::to_string(p.kind) + "},");
	out.close(pieces.size());
	writeDetails(out, details, morePatches);
	out.integers("uint64_t", "word_images", images);
	out.directive("#endif");
	writeTree(out, scanTree);
	return out.structure(std::string(mode->prefix) + "_word_tables",
			     "x86_templates.cpp");
}

} // namespace

int main(int argc, char **argv)
{
	int map = -1, opcode = -1;
	const char *output = nullptr;
	bool check = false;
	verbose = getenv("X86_TEMPLATES_VERBOSE") != nullptr;
	std::vector<const char *> programs;
	for (int i = 1; i < argc; ++i) {
		const std::string arg = argv[i];
		if (arg.compare(0, 10, "--threads=") == 0)
			threadCount = std::max(1, atoi(argv[i] + 10));
		else if (arg.compare(0, 6, "--map=") == 0)
			map = int(strtol(argv[i] + 6, nullptr, 0));
		else if (arg.compare(0, 9, "--opcode=") == 0)
			opcode = int(strtol(argv[i] + 9, nullptr, 0));
		else if (arg == "--check")
			check = true;
		else if (!mode) {
			for (const Mode &m : modes)
				if (arg == m.name)
					mode = &m;
			if (!mode)
				die("unknown mode %s", argv[i]);
		} else
			output = argv[i];
	}
	if (!mode || !output)
		die("usage: x86_templates 64|32 FILE [--check] [--threads=N]");
	phase("probe");
	probe();
	std::vector<uint32_t> selected;
	for (uint32_t root = 0; root < rootCount; ++root)
		if ((map < 0 || int(root >> 8) == map) &&
		    (opcode < 0 || int(root & 0xff) == opcode))
			selected.push_back(root);
	phase("enumerate");
	std::atomic<size_t> done{ 0 };
	parallel(selected.size(), [&](size_t i) {
		enumerate(selected[i]);
		if ((++done & 127) == 0)
			fprintf(stderr, "  %zu of %zu opcodes\n", size_t(done),
				selected.size());
	});
	size_t valid = 0, covered = 0;
	for (uint32_t root : selected) {
		const Opcode &o = opcodes[root];
		valid += o.valid;
		for (auto &program : o.programs)
			if (program && !program->failed)
				covered += program->words;
		if (verbose)
			for (auto &entry : o.strange)
				fprintf(stderr, "  %u %02x: %s (%zu)\n",
					root >> 8, root & 0xff,
					entry.first.c_str(), entry.second);
	}
	fprintf(stderr, "%zu forms, %.2f%% covered\n", valid,
		100.0 * double(covered) / double(std::max<size_t>(1, valid)));
	phase("share");
	lowerAll(selected);
	phase("tree");
	buildTrees(selected);
	phase("write");
	return save(output, generate(), check);
}
