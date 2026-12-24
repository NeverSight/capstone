/// Capstone Disassembly Engine
/// SPDX-License-Identifier: BSD-3-Clause
///
/// Compare the compiled x86 decoder with the ordinary decoder.
///
///   x86_verify 64|32|16 [--threads=N] [--seed=N] [--rounds=N] [FILE...]
///
/// See docs/ARCHITECTURE.md for the build commands. Compare the public
/// iterator with text off, with text, and with text and detail. Without
/// files it goes through every opcode of every map with every ModRM byte and
/// every REX or VEX prefix, and draws the other prefixes, the SIB byte, the
/// displacement, the immediate, the address and the length of the buffer. With
/// files it decodes the code in them from every byte. A difference in any field
/// a caller may read or in the cursor is an error.

#include "../../cs_priv.h"

#include <algorithm>
#include <atomic>
#include <cinttypes>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iterator>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace
{

cs_mode mode;

struct Random {
	uint64_t state;
	explicit Random(uint64_t seed)
		: state(seed * 0x9e3779b97f4a7c15ull + 1)
	{
	}
	uint64_t next()
	{
		uint64_t x = state += 0x9e3779b97f4a7c15ull;
		x = (x ^ x >> 30) * 0xbf58476d1ce4e5b9ull;
		x = (x ^ x >> 27) * 0x94d049bb133111ebull;
		return x ^ x >> 31;
	}
	unsigned below(unsigned n)
	{
		return unsigned(next() >> 33) % n;
	}
	uint64_t number()
	{
		static const uint64_t edges[] = { 0,
						  1,
						  9,
						  10,
						  0x7f,
						  0x80,
						  0xff,
						  0x7fff,
						  0x8000,
						  0xffff,
						  0x7fffffff,
						  0x80000000,
						  0xffffffff,
						  ~0ull,
						  ~0ull - 8,
						  ~0ull - 9,
						  0x7fffffffffffffffull,
						  0x8000000000000000ull };
		switch (below(4)) {
		case 0:
			return edges[below(std::size(edges))];
		case 1:
			return next() & 0x7f;
		case 2:
			return 0 - (next() & 0x7f);
		}
		return next();
	}
};

struct Handle {
	csh handle;
	cs_struct *engine;
	cs_insn *insn;

	Handle(int output, bool ordinary)
	{
		if (cs_open(CS_ARCH_X86, mode, &handle) ||
		    cs_option(handle, CS_OPT_TEXT,
			      output ? CS_OPT_ON : CS_OPT_OFF) ||
		    cs_option(handle, CS_OPT_DETAIL,
			      output == 2 ? CS_OPT_ON : CS_OPT_OFF))
			exit(2);
		engine = (cs_struct *)(uintptr_t)handle;
		if (ordinary) {
			engine->word_iter = NULL;
		} else if (!engine->word_iter) {
			fprintf(stderr, "no compiled decoder\n");
			exit(2);
		}
		insn = cs_malloc(handle);
		if (!insn || (output == 2 && !insn->detail))
			exit(2);
		memset(insn->bytes, 0xa5, sizeof(insn->bytes));
		if (insn->detail)
			memset(insn->detail, 0xa5, sizeof(cs_detail));
	}
	~Handle()
	{
		cs_free(insn, 1);
		cs_close(&handle);
	}
	/// Returns the bytes used, or -1.
	int next(const uint8_t *code, size_t size, uint64_t address)
	{
		const uint8_t *at = code;
		size_t left = size;
		uint64_t to = address;
		if (!cs_disasm_iter(handle, &at, &left, &to, insn))
			return at == code && left == size && to == address ?
				       -1 :
				       -2;
		return to - address == uint64_t(at - code) &&
				       size - left == size_t(at - code) ?
			       int(at - code) :
			       -3;
	}
};

const char *difference(const cs_insn *a, const cs_insn *b, int output)
{
	if (a->id != b->id)
		return "id";
	if (a->address != b->address)
		return "address";
	if (a->size != b->size ||
	    memcmp(a->bytes, b->bytes, sizeof(a->bytes)))
		return "bytes";
	if (strcmp(a->mnemonic, b->mnemonic))
		return "mnemonic";
	if (strcmp(a->op_str, b->op_str))
		return "op_str";
	if (output && (memcmp(a->mnemonic, b->mnemonic, sizeof(a->mnemonic)) ||
		       memcmp(a->op_str, b->op_str, sizeof(a->op_str))))
		return "string initialization";
	if (a->illegal != b->illegal)
		return "illegal";
	if (a->alias_id != b->alias_id || a->is_alias != b->is_alias ||
	    a->usesAliasDetails != b->usesAliasDetails)
		return "alias";
	if (output != 2)
		return nullptr;
	const cs_detail *x = a->detail, *y = b->detail;
	if (x->regs_read_count != y->regs_read_count ||
	    memcmp(x->regs_read, y->regs_read, 2 * x->regs_read_count))
		return "regs_read";
	if (x->regs_write_count != y->regs_write_count ||
	    memcmp(x->regs_write, y->regs_write, 2 * x->regs_write_count))
		return "regs_write";
	if (x->groups_count != y->groups_count ||
	    memcmp(x->groups, y->groups, x->groups_count))
		return "groups";
	if (x->writeback != y->writeback)
		return "writeback";
	const cs_x86 &p = x->x86, &q = y->x86;
	if (memcmp(p.prefix, q.prefix, 4))
		return "prefix";
	if (memcmp(p.opcode, q.opcode, 4))
		return "opcode";
	if (p.rex != q.rex || p.rex2 != q.rex2 || p.addr_size != q.addr_size)
		return "rex";
	if (p.modrm != q.modrm || p.sib != q.sib || p.disp != q.disp)
		return "modrm";
	if (p.sib_index != q.sib_index || p.sib_scale != q.sib_scale ||
	    p.sib_base != q.sib_base)
		return "sib";
	if (p.xop_cc != q.xop_cc || p.sse_cc != q.sse_cc ||
	    p.avx_cc != q.avx_cc || p.avx_sae != q.avx_sae ||
	    p.avx_rm != q.avx_rm || p.eflags != q.eflags)
		return "flags";
	if (memcmp(&p.encoding, &q.encoding, sizeof(p.encoding)))
		return "encoding";
	if (p.op_count != q.op_count)
		return "op_count";
	for (unsigned i = 0; i < p.op_count; ++i) {
		const cs_x86_op &o = p.operands[i], &r = q.operands[i];
		if (o.type != r.type || o.size != r.size ||
		    o.access != r.access || o.avx_bcast != r.avx_bcast ||
		    o.avx_zero_opmask != r.avx_zero_opmask)
			return "operand";
		if (memcmp(&o.mem, &r.mem, sizeof(o.mem)))
			return "operand value";
	}
	if (memcmp(x, y, offsetof(cs_detail, x86) + sizeof(cs_x86)))
		return "detail initialization";
	return nullptr;
}

struct Worker {
	Handle *fast[3], *slow[3];
	uint64_t count = 0, valid = 0;
	static std::atomic<uint64_t> errors;
	static std::mutex mutex;

	Worker()
	{
		for (int output = 0; output < 3; ++output) {
			fast[output] = new Handle(output, false);
			slow[output] = new Handle(output, true);
		}
	}
	~Worker()
	{
		for (int output = 0; output < 3; ++output) {
			delete fast[output];
			delete slow[output];
		}
	}
	int check(const uint8_t *code, size_t size, uint64_t address)
	{
		++count;
		int used = -1;
		for (int output = 2; output >= 0; --output) {
			Handle &a = *fast[output], &b = *slow[output];
			const int mine = a.next(code, size, address),
				  other = b.next(code, size, address);
			const char *what =
				mine != other || mine < -1 ? "result" :
				cs_errno(a.handle) != cs_errno(b.handle) ?
							     "error" :
				mine > 0 ? difference(a.insn, b.insn, output) :
					   nullptr;
			if (output == 2 && other > 0) {
				used = other;
				++valid;
			}
			if (!what || errors++ >= 40)
				continue;
			std::lock_guard<std::mutex> lock(mutex);
			for (size_t i = 0; i < std::min<size_t>(size, 16); ++i)
				printf("%02x", code[i]);
			printf(" (%zu) at %" PRIx64
			       " output %d %s: %d %s %s | %d "
			       "%s %s\n",
			       size, address, output, what, mine,
			       mine > 0 ? a.insn->mnemonic : "",
			       mine > 0 ? a.insn->op_str : "", other,
			       other > 0 ? b.insn->mnemonic : "",
			       other > 0 ? b.insn->op_str : "");
		}
		return used;
	}
	uint64_t address(Random &random) const
	{
		const uint64_t any = random.next();
		return mode == CS_MODE_32 ? any & 0xffffffff :
		       any & 1		  ? any :
					    any & 0x0000ffffffffffffull;
	}
	// Exercise the prefix limit and the transition to the direct window.
	// Compare both incomplete buffers and input with bytes beyond the limit.
	void boundaries()
	{
		static const uint8_t suffixes[][6] = {
			{ 0x90 },
			{ 0x0f, 0xc2, 0xc1, 0x07 },
			{ 0x0f, 0xc2, 0x44, 0x24, 0x10, 0xff },
			{ 0x83, 0x44, 0x24, 0x08, 0x81 },
			{ 0x2e, 0x0f, 0x1f, 0x84, 0x00 },
			{ 0x64, 0x0f, 0x70, 0x84, 0x25 },
			{ 0x65, 0x0f, 0x70, 0xc0, 0x7f },
			{ 0x36, 0x2e, 0x0f, 0x1f, 0x00 },
			{ 0x48, 0xd9, 0x30 },
			{ 0x0f, 0x38, 0xf1, 0x04, 0x25 },
			{ 0x0f, 0x3a, 0x0f, 0xc1, 0x80 },
			{ 0xc4, 0xe1, 0x78, 0x77 },
			{ 0xc5, 0xfc, 0x77 },
			// VEX: reserved vvvv, register vs. memory, and extended SIB.
			{ 0xc5, 0x84, 0x10, 0x00 },
			{ 0xc5, 0xfc, 0x10, 0x00 },
			{ 0xc5, 0xf4, 0x58, 0xc2 },
			{ 0xc4, 0x02, 0x75, 0x98, 0x04, 0x54 },
			{ 0xc4, 0xe3, 0x7d, 0x06, 0xc1, 0xff },
			{ 0x62, 0xf1, 0x7c, 0x48, 0x58, 0xc0 }
		};
		uint8_t code[32];
		for (const auto &suffix : suffixes)
			for (size_t prefix = 0; prefix <= 24; ++prefix) {
				memset(code, 0x66, sizeof(code));
				memcpy(code + prefix, suffix, sizeof(suffix));
				for (size_t n = 0; n <= sizeof(code); ++n)
					check(code, n, UINT64_MAX - n);
			}
	}
	/// Exercise bare EVEX scan admission and rejection against ordinary
	/// decoding. Include memory, register, masked and truncated inputs.
	void evex(unsigned map, unsigned opcode, Random &random)
	{
		uint8_t code[32] = { 0x62 };
		code[4] = uint8_t(opcode);
		for (unsigned flags = 0; flags < 256; ++flags) {
			code[1] = uint8_t((random.next() & 0xf0) | map);
			code[2] = uint8_t((flags & 0x83) | 4 |
					  (flags & 4 ? 0x78 : random.next() & 0x78));
			code[3] = uint8_t(((flags & 0x18) << 2) |
					  (flags & 4 ? 8 : random.next() & 8));
			for (unsigned i = 6; i < sizeof(code); ++i)
				code[i] = uint8_t(random.next());
			code[5] = uint8_t(0xc0 | (flags >> 5 & 3) << 3 |
					  (random.next() & 0x27));
			check(code, sizeof(code), address(random));
			code[5] = uint8_t(random.below(0xc0));
			check(code, sizeof(code), address(random));
			code[3] |= uint8_t(random.next() & 0x97);
			code[5] = uint8_t(random.next());
			check(code, sizeof(code), address(random));
			check(code, random.below(25), address(random));
		}
	}
	/// Every ModRM byte behind one opcode and one REX or VEX prefix.
	void opcode(unsigned map, unsigned opcode, unsigned prefix,
		    Random &random)
	{
		static const uint8_t legacy[] = { 0x66, 0x67, 0xf0, 0xf2,
						  0xf3, 0x2e, 0x36, 0x3e,
						  0x26, 0x64, 0x65 };
		for (unsigned modrm = 0; modrm < 256; ++modrm) {
			uint8_t code[48];
			size_t at = 0;
			auto put = [&](uint64_t byte) {
				code[at++] = uint8_t(byte);
			};
			/* None, one, or a few of them. */
			unsigned count = random.below(8);
			count = count < 3 ? 0 : count < 7 ? 1 : random.below(4);
			if (map >= 4)
				count = random.below(16) ? 0 : 1;
			while (count--)
				put(legacy[random.below(std::size(legacy))]);
			if (map < 4) {
				if (prefix)
					put(0x40 | (prefix - 1));
				if (map)
					put(0x0f);
				if (map > 1)
					put(map == 2 ? 0x38 : 0x3a);
			} else if (map == 4 && random.below(2)) {
				put(0xc5);
				put((prefix & 0x80) | (random.next() & 0x7f));
			} else {
				put(0xc4);
				put((prefix & 0xe0) | (map - 3));
				put(random.next());
			}
			put(opcode);
			put(modrm);
			if ((modrm & 0xc7) != 0xc0 && random.below(4))
				put(random.next()); /* SIB */
			uint64_t number = random.number();
			for (unsigned i = 0; i < (random.below(2) ? 4 : 1); ++i)
				put(number >> 8 * i);
			number = random.number();
			for (unsigned i = 0; i < 8; ++i)
				put(number >> 8 * i);
			while (at < sizeof(code))
				put(random.next());
			check(code,
			      random.below(4) ? sizeof(code) :
						1 + random.below(30),
			      address(random));
		}
	}
};
std::atomic<uint64_t> Worker::errors{ 0 };
std::mutex Worker::mutex;

} // namespace

int main(int argc, char **argv)
{
	unsigned threads = std::max(1u, std::thread::hardware_concurrency());
	unsigned rounds = 1;
	uint64_t seed = 1;
	std::vector<std::string> files;
	for (int i = 1; i < argc; ++i) {
		const std::string arg = argv[i];
		if (arg.compare(0, 10, "--threads=") == 0)
			threads = unsigned(std::max(1, atoi(argv[i] + 10)));
		else if (arg.compare(0, 7, "--seed=") == 0)
			seed = strtoull(argv[i] + 7, nullptr, 0);
		else if (arg.compare(0, 9, "--rounds=") == 0)
			rounds = unsigned(std::max(1, atoi(argv[i] + 9)));
		else if (!mode) {
			if (arg != "64" && arg != "32" && arg != "16")
				return 2;
			mode = arg == "64" ? CS_MODE_64 :
			       arg == "32" ? CS_MODE_32 :
					     CS_MODE_16;
		} else
			files.push_back(arg);
	}
	if (!mode) {
		fprintf(stderr, "usage: x86_verify 64|32|16 [--threads=N] "
				"[--seed=N] [--rounds=N] [FILE...]\n");
		return 2;
	}
	std::vector<std::vector<uint8_t> > codes;
	for (const std::string &path : files) {
		std::ifstream file(path, std::ios::binary);
		codes.emplace_back(std::istreambuf_iterator<char>(file),
				   std::istreambuf_iterator<char>());
		if (!file || codes.back().empty()) {
			fprintf(stderr, "unreadable or empty file: %s\n",
				path.c_str());
			return 2;
		}
	}
	std::atomic<uint64_t> next{ 0 }, count{ 0 }, valid{ 0 };
	const size_t piece = 1 << 14;
	if (codes.empty()) {
		Worker worker;
		worker.boundaries();
		count += worker.count;
		valid += worker.valid;
	}
	std::vector<std::thread> pool;
	for (unsigned t = 0; t < threads; ++t)
		pool.emplace_back([&] {
			Worker worker;
			for (uint64_t job;
			     codes.empty() &&
			     (job = next.fetch_add(1)) <
				     uint64_t(rounds) * 7 * 256;) {
				const unsigned map = unsigned(job % 7),
					       opcode = unsigned(job / 7 % 256);
				Random random(seed * 1000003 + job);
				const unsigned prefixes = map >= 4 ? 8 :
							  mode == CS_MODE_64 ?
								     17 :
								     1;
				for (unsigned p = 0; p < prefixes; ++p)
					worker.opcode(map, opcode,
						      map >= 4 ? p << 5 : p,
						      random);
				if (mode == CS_MODE_64 && map >= 4)
					worker.evex(map - 3, opcode, random);
			}
			for (uint64_t job; !codes.empty();) {
				job = next.fetch_add(1);
				size_t file = 0, at = size_t(job) * piece;
				while (file < codes.size() &&
				       at >= (codes[file].size() + piece - 1) /
						       piece * piece) {
					at -= (codes[file].size() + piece - 1) /
					      piece * piece;
					++file;
				}
				if (file == codes.size())
					break;
				const std::vector<uint8_t> &code = codes[file];
				Random random(seed * 1000003 + job);
				for (size_t i = at;
				     i < std::min(at + piece, code.size()); ++i)
					worker.check(code.data() + i,
						     code.size() - i,
						     worker.address(random));
			}
			count += worker.count;
			valid += worker.valid;
		});
	for (auto &thread : pool)
		thread.join();
	printf("x86-%s: %" PRIu64 " places, %" PRIu64 " instructions, %" PRIu64
	       " differences\n",
	       mode == CS_MODE_64 ? "64" :
	       mode == CS_MODE_32 ? "32" :
				    "16",
	       uint64_t(count), uint64_t(valid), uint64_t(Worker::errors));
	return Worker::errors ? 1 : 0;
}
