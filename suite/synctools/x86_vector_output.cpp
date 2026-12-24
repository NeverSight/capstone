/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

// Build against full x86 Capstone and redirect stdout to X86GenVectorOutput.inc.
#include <capstone/capstone.h>
#include "../../arch/X86/X86EvexAdmission.h"
#include "x86_packed_float.h"
#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <map>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace
{
struct Form {
	unsigned map, opcode;
	bool immediate;
	bool extract = false;
};

// Three ordinary vector registers, with an optional imm8. Each admitted
// W/LL combination is rebuilt from the output of the canonical decoder.
constexpr Form forms[] = {
	{ 3, 0x19, true, true }, { 3, 0x1b, true, true },
	{ 3, 0x39, true, true }, { 3, 0x3b, true, true },
	{ 1, 0xef, false },	 { 2, 0xdc, false },
	{ 2, 0xdd, false },	 { 2, 0xde, false },
	{ 2, 0xdf, false },	 { 3, 0x44, true },
	{ 3, 0x25, true },	 { 2, 0x00, false },
	{ 1, 0xfe, false },
};

struct Decoder {
	csh handle = 0;
	cs_insn *insn = nullptr;
	uint64_t probes = 0;
	explicit Decoder(cs_mode mode = CS_MODE_64)
	{
		// Text, detail and a custom name make regeneration independent of
		// both the compact scan reader and the optimized output records.
		cs_opt_mnem name = { X86_INS_UD2, "ud2" };
		if (cs_open(CS_ARCH_X86, mode, &handle) ||
		    cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON) ||
		    cs_option(handle, CS_OPT_MNEMONIC,
			      reinterpret_cast<size_t>(&name)) ||
		    !(insn = cs_malloc(handle)))
			throw std::runtime_error(
				"cannot initialize the full x86 decoder");
	}
	~Decoder()
	{
		cs_free(insn, 1);
		cs_close(&handle);
	}
	unsigned decode(const uint8_t *bytes, unsigned length)
	{
		insn->is_alias = false;
		insn->usesAliasDetails = false;
		insn->illegal = false;
		const uint8_t *cursor = bytes;
		uint64_t ip = 0x100000012;
		size_t left = length;
		++probes;
		if (!cs_disasm_iter(handle, &cursor, &left, &ip, insn) ||
		    left || cursor != bytes + length)
			return 0;
		return insn->id;
	}
	std::string symbol(unsigned id) const
	{
		if (!id)
			return "0";
		const char *name = cs_insn_name(handle, id);
		if (!name)
			throw std::runtime_error("missing instruction name");
		std::string result(name);
		for (char &c : result) {
			if (c >= 'a' && c <= 'z')
				c = char(c - 'a' + 'A');
		}
		return "X86_INS_" + result;
	}
};

using Bytes4 = std::array<unsigned, 4>;
using WidthRows = std::array<std::array<unsigned, 3>, 2>;
std::string fields(const Bytes4 &array)
{
	return "{ " + std::to_string(array[0]) + ", " +
	       std::to_string(array[1]) + ", " + std::to_string(array[2]) +
	       ", " + std::to_string(array[3]) + " }";
}

// Reconstruct both explicit registers and the immediate from the canonical
// decoder. Extracts take their destination from r/m. Immediate shifts take
// it from vvvv/V' and use the ModR/M reg field as an opcode extension.
std::string pair_immediate_record(Decoder &decoder, const Form &form,
				  unsigned w, unsigned ll, unsigned group = 0)
{
	const unsigned dst_width = form.extract ? ((form.opcode & 2) ? 1 : 0) :
						  ll;
	const char *names[] = { "xmm", "ymm", "zmm" };
	const x86_reg bases[] = { X86_REG_XMM0, X86_REG_YMM0, X86_REG_ZMM0 };
	std::string row;
	for (unsigned i = 0; i < 1024; ++i) {
		unsigned dst = i & 31, src = i >> 5, value = (i * 37) & 255;
		unsigned ext = ((src & 8) << 4) | ((dst & 16) << 2) |
			       ((dst & 8) << 2) | (src & 16);
		uint8_t bytes[] = { 0x62,
				    uint8_t((0xf0 ^ ext) | 3),
				    uint8_t(w << 7 | 0x7d),
				    uint8_t(ll << 5 | 8),
				    uint8_t(form.opcode),
				    uint8_t(0xc0 | (src & 7) << 3 | (dst & 7)),
				    uint8_t(value) };
		if (!form.extract) {
			ext = (src & 24) << 2;
			bytes[1] = uint8_t((0xf0 ^ ext) | form.map);
			bytes[2] = uint8_t(w << 7 | ((~dst & 15) << 3) | 5);
			bytes[3] = uint8_t(ll << 5 | ((~dst & 16) >> 1));
			bytes[5] = uint8_t(0xc0 | (group << 3) | (src & 7));
		}
		unsigned id = decoder.decode(bytes, sizeof(bytes));
		if (!id)
			return {};
		const auto &insn = *decoder.insn;
		const auto &d = *insn.detail;
		if (insn.is_alias || insn.usesAliasDetails || insn.illegal ||
		    std::strlen(insn.mnemonic) >= 16 || d.regs_read_count ||
		    d.regs_write_count || d.groups_count > 4)
			return {};
		cs_x86 x{};
		std::memcpy(x.opcode, bytes, 4);
		x.rex = uint8_t(0x40 | (w << 3) | (ext >> 5));
		x.addr_size = 8;
		x.modrm = bytes[5];
		x.encoding.modrm_offset = 5;
		x.encoding.imm_offset = 6;
		x.encoding.imm_size = 1;
		x.op_count = 3;
		Bytes4 access{}, groups{};
		std::copy_n(d.groups, d.groups_count, groups.begin());
		for (unsigned n = 0; n < 3; ++n) {
			x.operands[n].access = d.x86.operands[n].access;
			access[n] = unsigned(x.operands[n].access);
		}
		x.operands[0].type = X86_OP_REG;
		x.operands[0].reg = x86_reg(bases[dst_width] + dst);
		x.operands[0].size = uint8_t(16 << dst_width);
		x.operands[1].type = X86_OP_REG;
		x.operands[1].reg = x86_reg(bases[ll] + src);
		x.operands[1].size = uint8_t(16 << ll);
		x.operands[2].type = X86_OP_IMM;
		x.operands[2].size = 1;
		x.operands[2].imm = value;
		char text[64];
		std::snprintf(text, sizeof(text),
			      value <= 9 ? "%s%u, %s%u, %u" :
					   "%s%u, %s%u, 0x%x",
			      names[dst_width], dst, names[ll], src, value);
		if (std::strcmp(text, insn.op_str) ||
		    std::memcmp(&x, &d.x86, sizeof(x)))
			return {};
		std::string record =
			"{ " + decoder.symbol(id) + ", \"" + insn.mnemonic +
			"\", " + std::to_string(d.groups_count) + ", " +
			fields(groups) + ", " + fields(access) + ", 1 }";
		if (i && record != row)
			return {};
		row = record;
	}
	return row;
}

std::string output_record(Decoder &decoder, const Form &form, unsigned w,
			  unsigned ll)
{
	if (form.extract)
		return pair_immediate_record(decoder, form, w, ll);
	uint8_t bytes[] = { 0x62,
			    uint8_t(0xf0 | form.map),
			    uint8_t(w << 7 | 0x6d),
			    uint8_t(ll << 5 | 8),
			    uint8_t(form.opcode),
			    0xd9,
			    0x80 };
	const unsigned size = 6 + form.immediate;
	const unsigned id = decoder.decode(bytes, size);
	if (!id)
		return {};
	const cs_insn &insn = *decoder.insn;
	const auto &detail = *insn.detail;
	const auto &x = detail.x86;
	const x86_reg bases[] = { X86_REG_XMM0, X86_REG_YMM0, X86_REG_ZMM0 };
	const std::string prefix[] = { "xmm", "ymm", "zmm" };
	const std::string &vec = prefix[ll];
	const std::string rendered = vec + "3, " + vec + "2, " + vec + "1" +
				     (form.immediate ? ", 0x80" : "");
	if (rendered != insn.op_str || std::strlen(insn.mnemonic) >= 16 ||
	    std::strcmp(cs_insn_name(decoder.handle, id), insn.mnemonic) ||
	    detail.regs_read_count || detail.regs_write_count ||
	    detail.groups_count > 4 || x.op_count != 3 + form.immediate ||
	    x.eflags || x.addr_size != 8 || std::memcmp(x.opcode, bytes, 4) ||
	    x.rex != (0x40 | w << 3) || x.modrm != bytes[5] ||
	    x.encoding.modrm_offset != 5)
		throw std::runtime_error("unexpected EVEX register output");
	Bytes4 groups{}, access{};
	for (unsigned i = 0; i < detail.groups_count; ++i)
		groups[i] = detail.groups[i];
	for (unsigned i = 0; i < 3; ++i) {
		const auto &op = x.operands[i];
		if (op.type != X86_OP_REG ||
		    unsigned(op.reg) != unsigned(bases[ll]) + 3 - i ||
		    op.size != (16u << ll))
			throw std::runtime_error(
				"unexpected EVEX register operand");
		access[i] = op.access;
	}
	if (form.immediate) {
		const auto &op = x.operands[3];
		if (op.type != X86_OP_IMM || op.imm != 0x80 || op.size != 1 ||
		    x.encoding.imm_offset != 6 || x.encoding.imm_size != 1)
			throw std::runtime_error("unexpected EVEX immediate");
		access[3] = op.access;
	}
	return "{ " + decoder.symbol(id) + ", \"" + insn.mnemonic + "\", " +
	       std::to_string(detail.groups_count) + ", " + fields(groups) +
	       ", " + fields(access) + ", " + std::to_string(form.immediate) +
	       " }";
}

void emit_vex_indexed(Decoder &decoder, bool aligned_loads = false)
{
	std::printf("static const struct VectorOutputRow %s[2][2] = {\n",
		    aligned_loads ? "vex_aligned_load_rows" : "vex_indexed_rows");
	for (unsigned form = 0; form < 2; ++form) {
		const bool fma = !aligned_loads && form;
		std::puts("\t{");
		for (unsigned ll = 0; ll < 2; ++ll) {
			const uint8_t move[] = { 0xc5, uint8_t(0xf8 | ll << 2),
						 0x28, 0x44,
						 0x17, 0xa0 };
			const uint8_t add[] = {
				0xc4, 0xe2, uint8_t(0x71 | ll << 2), 0xa8, 0x44,
				0x17, 0xa0
			};
			const uint8_t aligned[] = {
				0xc4, 0xe1, uint8_t(0x78 | ll << 2 | form),
				0x28, 0x44, 0x17, 0xa0
			};
			const auto id = aligned_loads ? decoder.decode(aligned, sizeof(aligned)) :
					fma ? decoder.decode(add, sizeof(add)) :
					      decoder.decode(move, sizeof(move));
			if (!id)
				throw std::runtime_error(
					"missing VEX indexed operand");
			const auto &insn = *decoder.insn;
			const auto &d = *insn.detail;
			const auto &x = d.x86;
			const std::string vec = ll ? "ymm" : "xmm";
			const auto text = vec + "0, " +
					  (fma ? vec + "1, " : "") + vec +
					  "word ptr [rdi + rdx - 0x60]";
			if (insn.op_str != text ||
			    std::strlen(insn.mnemonic) >= 16 ||
			    d.regs_read_count || d.regs_write_count ||
			    d.groups_count > 4 || x.eflags ||
			    x.op_count != 2 + fma)
				throw std::runtime_error(
					"unexpected VEX indexed output");
			Bytes4 groups{}, access{};
			std::copy_n(d.groups, d.groups_count, groups.begin());
			for (unsigned i = 0; i < x.op_count; ++i) {
				const auto &op = x.operands[i];
				if (op.size != (16u << ll) ||
				    op.type != (i + 1 == x.op_count ?
							X86_OP_MEM :
							X86_OP_REG))
					throw std::runtime_error(
						"unexpected VEX indexed operand");
				access[i] = unsigned(op.access);
			}
			std::printf("\t\t{ %s, \"%s\", %u, %s, %s, 0 },\n",
				    decoder.symbol(id).c_str(), insn.mnemonic,
				    unsigned(d.groups_count),
				    fields(groups).c_str(),
				    fields(access).c_str());
		}
		std::puts("\t},");
	}
	std::puts("};");
}

// Describe only legacy 66 0F register operations whose entire public x86 detail
// can be recovered from the prefix, opcode and ModR/M. Generate against
// the ordinary decoder so special encodings and aliases retain its behavior.
std::string legacy_register_row(Decoder &decoder, bool wide, unsigned rex,
				unsigned opcode, unsigned modrm, bool reverse,
				int immediate = -1, bool map38 = false)
{
	uint8_t bytes[7];
	unsigned length = 0;
	bytes[length++] = 0x66;
	if (rex)
		bytes[length++] = uint8_t(rex);
	bytes[length++] = 0x0f;
	if (map38)
		bytes[length++] = 0x38;
	bytes[length++] = uint8_t(opcode);
	bytes[length++] = uint8_t(modrm);
	const unsigned header = length;
	const bool has_imm = immediate >= 0;
	if (has_imm)
		bytes[length++] = uint8_t(immediate);
	const unsigned size = length;
	const unsigned registers = has_imm && opcode != 0x70 ? 1 : 2;
	const unsigned id = decoder.decode(bytes, size);
	if (!id)
		return {};
	const cs_insn &insn = *decoder.insn;
	const auto &d = *insn.detail;
	const auto &x = d.x86;
	if (insn.is_alias || insn.usesAliasDetails || insn.illegal ||
	    std::strlen(insn.mnemonic) >= 16 || d.regs_read_count ||
	    d.regs_write_count || d.groups_count > 4 ||
	    x.op_count != registers + has_imm)
		return {};
	const unsigned reg = ((modrm >> 3) & 7) + ((rex & 4) << 1);
	const unsigned rm = (modrm & 7) + ((rex & 1) << 3);
	const unsigned nums[] = { reverse ? rm : reg, reverse ? reg : rm };
	cs_x86 expected{};
	expected.prefix[2] = 0x66;
	expected.opcode[0] = 0x0f;
	expected.opcode[1] = map38 ? 0x38 : uint8_t(opcode);
	if (map38)
		expected.opcode[2] = uint8_t(opcode);
	expected.rex = uint8_t(rex);
	expected.addr_size = wide ? 8 : 4;
	expected.modrm = uint8_t(modrm);
	expected.encoding.modrm_offset = uint8_t(header - 1);
	expected.op_count = uint8_t(registers + has_imm);
	Bytes4 access{}, groups{};
	std::copy_n(d.groups, d.groups_count, groups.begin());
	for (unsigned i = 0; i < registers; ++i) {
		auto &op = expected.operands[i];
		op.type = X86_OP_REG;
		op.reg = x86_reg(X86_REG_XMM0 + nums[i]);
		op.size = 16;
		op.access = x.operands[i].access;
		access[i] = unsigned(op.access);
	}
	std::string text = "xmm" + std::to_string(nums[0]);
	if (registers == 2)
		text += ", xmm" + std::to_string(nums[1]);
	if (has_imm) {
		auto &op = expected.operands[registers];
		op.type = X86_OP_IMM;
		op.size = 1;
		op.imm = immediate;
		op.access = x.operands[registers].access;
		access[registers] = unsigned(op.access);
		expected.encoding.imm_offset = uint8_t(header);
		expected.encoding.imm_size = 1;
		char digits[12];
		std::snprintf(digits, sizeof(digits),
			      immediate <= 9 ? ", %u" : ", 0x%x",
			      unsigned(immediate));
		text += digits;
	}
	if (text != insn.op_str || std::memcmp(&expected, &x, sizeof(x)))
		return {};
	return "{ " + decoder.symbol(id) + ", \"" + insn.mnemonic + "\", " +
	       std::to_string(d.groups_count) + ", " + fields(groups) + ", " +
	       fields(access) + (has_imm ? ", 1 }" : ", 0 }");
}

void emit_legacy_immediates(Decoder &decoder)
{
	std::vector<std::string> rows;
	std::array<std::array<unsigned, 8>, 4> plans{};
	for (unsigned opcode = 0x70; opcode <= 0x73; ++opcode) {
		// PSHUFD selects its destination with ModR/M.reg. The shift groups
		// use the same field as the opcode extension and update ModR/M.r/m.
		const bool group_opcode = opcode != 0x70;
		for (unsigned group = 0; group < 8; ++group) {
			const unsigned mr = 0xc0 | (group << 3);
			const auto row = legacy_register_row(
				decoder, true, 0, opcode, mr, group_opcode, 0);
			if (row.empty())
				continue;
			for (unsigned p = 0; p <= 16; ++p) {
				const unsigned rex = p ? 0x3f + p : 0;
				for (unsigned value = 0; value <= 255; ++value)
					if (legacy_register_row(
						    decoder, true, rex, opcode,
						    mr | (value & 7),
						    group_opcode, value) != row)
						throw std::runtime_error(
							"nonuniform legacy immediate operands");
			}
			auto i = std::find(rows.begin(), rows.end(), row);
			plans[opcode - 0x70][group] =
				unsigned(i - rows.begin()) + 1;
			if (i == rows.end())
				rows.push_back(row);
		}
	}
	if (rows.size() != 11)
		throw std::runtime_error(
			"missing legacy shuffle or packed shift rows");
	std::puts(
		"/* Generated by suite/synctools/x86_vector_output.cpp --legacy-register-immediates. */");
	std::puts(
		"static const struct VectorOutputRow legacy_immediate_rows[] = {");
	for (const auto &row : rows)
		std::printf("\t%s,\n", row.c_str());
	std::puts("};\n#ifdef X86_VECTOR_SELECTOR_DATA\nX86_VECTOR_SELECTOR_DATA\n#endif\nstatic const uint8_t legacy_immediate_plans[4][8] = {");
	for (const auto &plan : plans) {
		std::cout << "\t";
		std::cout << "{ ";
		for (auto n : plan)
			std::cout << n << ", ";
		std::cout << "}";
		std::cout << ",\n";
	}
	std::puts("};");
}

void emit_legacy_registers(Decoder &wide, bool map38 = false)
{
	Decoder narrow(CS_MODE_32);
	std::vector<std::string> rows;
	std::array<unsigned, 256> plans{};
	for (unsigned opcode = 0; opcode < plans.size(); ++opcode) {
		bool reverse = false;
		auto row = legacy_register_row(narrow, false, 0, opcode, 0xd9,
					       reverse, -1, map38);
		if (row.empty()) {
			reverse = true;
			row = legacy_register_row(narrow, false, 0, opcode,
						  0xd9, reverse, -1, map38);
		}
		if (row.empty())
			continue;
		bool uniform = true;
		for (unsigned prefix = 0; prefix < 18 && uniform; ++prefix) {
			const bool mode64 = prefix != 0;
			const unsigned rex = prefix >= 2 ? 0x40 + prefix - 2 :
							   0;
			for (unsigned mr = 0xc0; mr <= 0xff; ++mr) {
				if (legacy_register_row(mode64 ? wide : narrow,
							mode64, rex, opcode, mr,
							reverse, -1,
							map38) != row) {
					uniform = false;
					break;
				}
			}
		}
		if (!uniform)
			continue;
		const auto it = std::find(rows.begin(), rows.end(), row);
		const unsigned index = unsigned(it - rows.begin()) + 1;
		if (index >= 128)
			throw std::runtime_error(
				"too many legacy register output rows");
		if (it == rows.end())
			rows.push_back(row);
		plans[opcode] = index | (reverse ? 128 : 0);
	}
	if (map38 && (!plans[0] || !plans[0xdc] || !plans[0xde]))
		throw std::runtime_error("missing AES or SSSE3 register forms");
	if (!map38 &&
	    (!plans[0x6f] || !plans[0x7f] || !plans[0x61] || !plans[0xfe]))
		throw std::runtime_error("missing SSE2 register forms");
	const char *table = map38 ? "legacy_map38" : "legacy_register";
	std::printf(
		"static const struct VectorOutputRow %s_rows[] = {\n\t{ 0 },\n",
		table);
	for (const auto &row : rows)
		std::printf("\t%s,\n", row.c_str());
	std::printf(
		"};\n/* Low seven bits index %s_rows; bit 7 reverses the operands. */\nstatic const uint8_t %s_plans[256] = {\n",
		table, table);
	for (unsigned i = 0; i < plans.size(); i += 16) {
		std::putchar('\t');
		for (unsigned j = 0; j < 16; ++j)
			std::printf("%s%u,", j ? " " : "", plans[i + j]);
		std::putchar('\n');
	}
	std::puts("};");
	std::fprintf(stderr, "%zu legacy register rows, %llu 32-bit probes\n",
		     rows.size(),
		     static_cast<unsigned long long>(narrow.probes));
	if (map38)
		std::fprintf(stderr, "%zu register rows from %llu canonical map 0F 38 probes\n",
			     rows.size(), static_cast<unsigned long long>(wide.probes + narrow.probes));
}

/* The EVEX.66.0F38 1A and 5A memory forms use the same 16-byte tuple.
 * Derive their validity and all metadata from the canonical decoder. */
void emit_broadcast_rows(Decoder &decoder, bool integer)
{
	const unsigned opcode = integer ? 0x5a : 0x1a;
	const char *const mnemonics[2][2] = {
		{ "vbroadcastf32x4", "vbroadcastf64x2" },
		{ "vbroadcasti32x4", "vbroadcasti64x2" },
	};
	if (integer) {
		std::puts("#ifdef X86_EVEX_INT_BROADCAST");
		std::puts("static const struct VectorOutputRow integer_broadcast_rows[2][3]");
		std::puts("\t__attribute__((section(\".cs_x86_amd64_simd_miss_rodata\"))) = {");
	} else {
		std::puts("static const struct VectorOutputRow broadcast_rows[2][3] = {");
	}
	for (unsigned w = 0; w != 2; ++w) {
		std::puts("\t{");
		for (unsigned ll = 0; ll != 3; ++ll) {
			uint8_t bytes[] = { 0x62,
					    0xf2,
					    uint8_t(0x7d | w << 7),
					    uint8_t(8 | ll << 5),
					    uint8_t(opcode),
					    0x58,
					    1 };
			unsigned id = decoder.decode(bytes, sizeof(bytes));
			if (!id) {
				std::puts("\t\t{ 0 },");
				continue;
			}
			const cs_insn &insn = *decoder.insn;
			const cs_detail &detail = *insn.detail;
			const cs_x86 &x = detail.x86;
			const char *mnemonic = mnemonics[integer][w];
			const std::string dest = std::string(ll == 2 ? "zmm" :
							     ll == 1 ? "ymm" :
								       "xmm") +
						 "3";
			x86_reg vec[] = { X86_REG_XMM0, X86_REG_YMM0,
					  X86_REG_ZMM0 };
			cs_x86 expect{};
			std::copy_n(bytes, 4, expect.opcode);
			expect.rex = uint8_t(0x40 | w << 3);
			expect.addr_size = 8;
			expect.modrm = bytes[5];
			expect.disp = 16;
			expect.encoding.modrm_offset = 5;
			expect.encoding.disp_offset = 6;
			expect.encoding.disp_size = 1;
			expect.op_count = 2;
			auto &reg = expect.operands[0];
			reg.type = X86_OP_REG;
			reg.reg = x86_reg(vec[ll] + 3);
			reg.size = uint8_t(16 << ll);
			reg.access = CS_AC_WRITE;
			auto &mem = expect.operands[1];
			mem.type = X86_OP_MEM;
			mem.size = 16;
			mem.mem.base = X86_REG_RAX;
			mem.mem.scale = 1;
			mem.mem.disp = 16;
			mem.access = CS_AC_READ;
			if (insn.illegal || insn.is_alias ||
			    insn.usesAliasDetails ||
			    std::strcmp(insn.mnemonic, mnemonic) ||
			    insn.op_str !=
				    dest + ", xmmword ptr [rax + 0x10]" ||
			    detail.regs_read_count || detail.regs_write_count ||
			    detail.groups_count > 4 ||
			    std::memcmp(&x, &expect, sizeof(x))) {
				std::puts("\t\t{ 0 },");
				continue;
			}
			Bytes4 groups{}, access{ unsigned(reg.access),
						 unsigned(mem.access), 0, 0 };
			std::copy_n(detail.groups, detail.groups_count,
				    groups.begin());
			const std::string symbol = decoder.symbol(id);
			std::printf("\t\t{ %s, \"%s\", %u, %s, %s, 0 },\n",
				    symbol.c_str(), mnemonic,
				    unsigned(detail.groups_count),
				    fields(groups).c_str(),
				    fields(access).c_str());
		}
		std::puts("\t},");
	}
	std::puts("};");
	if (integer)
		std::puts("#endif");
}

template <class T, size_t N> void emit_array(std::ostream &out, const T (&v)[N])
{
	out << "{ ";
	for (unsigned i = 0; i < N; ++i)
		out << (i ? ", " : "") << unsigned(v[i]);
	out << " }";
}
// These literal byte sequences occur as function-entry markers or assembler
// alignment. Emit their length, spelling and operand detail from the decoder.
void emit_padding_rows(Decoder &decoder32, Decoder &decoder64)
{
	const std::vector<std::vector<uint8_t> > forms = {
		{ 0x0f, 0x1f, 0x00 },
		{ 0x0f, 0x1f, 0x40, 0x00 },
		{ 0x0f, 0x1f, 0x44, 0x00, 0x00 },
		{ 0x0f, 0x1f, 0x80, 0, 0, 0, 0 },
		{ 0x0f, 0x1f, 0x84, 0, 0, 0, 0, 0 },
		{ 0x66, 0x90 },
		{ 0x66, 0x0f, 0x1f, 0x44, 0, 0 },
		{ 0x66, 0x0f, 0x1f, 0x84, 0, 0, 0, 0, 0 },
		{ 0xf3, 0x0f, 0x1e, 0xfa },
		{ 0xf3, 0x0f, 0x1e, 0xfb }
	};
	std::cout
		<< "static const struct PaddingOutput padding_rows[2][10] = {\n";
	for (unsigned wide = 0; wide < 2; ++wide) {
		Decoder &d = wide ? decoder64 : decoder32;
		std::cout << "\t{\n";
		for (const auto &bytes : forms) {
			if (!d.decode(bytes.data(), unsigned(bytes.size())))
				throw std::runtime_error(
					"unexpected padding boundary");
			const cs_insn &insn = *d.insn;
			const auto &detail = *insn.detail;
			const auto &x = detail.x86;
			cs_x86 expected{};
			std::copy_n(x.prefix, 4, expected.prefix);
			std::copy_n(x.opcode, 4, expected.opcode);
			expected.modrm = x.modrm;
			expected.addr_size = x.addr_size;
			expected.encoding = x.encoding;
			expected.sib = x.sib;
			expected.sib_index = x.sib_index;
			expected.sib_base = x.sib_base;
			expected.sib_scale = x.sib_scale;
			expected.op_count = x.op_count;
			cs_x86_op op{};
			if (x.op_count == 1) {
				op = x.operands[0];
				expected.operands[0].type = op.type;
				expected.operands[0].size = op.size;
				expected.operands[0].access = op.access;
				expected.operands[0].mem.base = op.mem.base;
				expected.operands[0].mem.index = op.mem.index;
				expected.operands[0].mem.scale = op.mem.scale;
			}
			if ((insn.id != X86_INS_NOP &&
			     insn.id != X86_INS_ENDBR32 &&
			     insn.id != X86_INS_ENDBR64) ||
			    insn.illegal || insn.is_alias ||
			    insn.usesAliasDetails ||
			    std::strlen(insn.mnemonic) >= 8 ||
			    std::strlen(insn.op_str) >= 48 || x.op_count > 1 ||
			    (x.op_count && op.type != X86_OP_MEM) ||
			    detail.regs_read_count || detail.regs_write_count ||
			    detail.groups_count > 4 ||
			    std::memcmp(&x, &expected, sizeof(x)))
				throw std::runtime_error(
					"unrepresentable alignment or entry record");
			uint8_t groups[4]{};
			std::copy_n(detail.groups, detail.groups_count, groups);
			std::cout << "\t\t{ " << insn.id << ", " << bytes.size()
				  << ", \"" << insn.mnemonic << "\", \""
				  << insn.op_str << "\", ";
			emit_array(std::cout, expected.prefix);
			std::cout << ", ";
			emit_array(std::cout, expected.opcode);
			std::cout << ", ";
			emit_array(std::cout, groups);
			for (unsigned v :
			     { unsigned(detail.groups_count),
			       unsigned(x.addr_size), unsigned(x.modrm),
			       unsigned(x.sib), unsigned(x.sib_base),
			       unsigned(x.sib_index), unsigned(x.sib_scale),
			       unsigned(x.encoding.modrm_offset),
			       unsigned(x.encoding.disp_offset),
			       unsigned(x.encoding.disp_size),
			       unsigned(op.size), unsigned(op.access),
			       unsigned(op.mem.base), unsigned(op.mem.index),
			       unsigned(op.mem.scale) })
				std::cout << ", " << v;
			std::cout << " },\n";
		}
		std::cout << "\t},\n";
	}
	std::cout << "};\n";
}

// RIP-relative loads from VEX.0F maps 10, 28 and 6F. Verify the complete
// Intel record before assigning a table entry for a prefix and vector length.
void emit_vex_rip_loads(Decoder &decoder)
{
	std::puts(
		"struct VexRipLoad {\n\tunsigned id; char mnemonic[12], address[20];\n\tuint8_t address_length, length_code, reg_size, mem_size, reg_access, mem_access, group_count, groups[4];\n};");
	std::puts("static const struct VexRipLoad vex_rip_loads[3][8] = {");
	for (unsigned opcode : { 0x10u, 0x28u, 0x6fu }) {
		std::puts("\t{");
		for (unsigned bits = 0; bits < 8; ++bits) {
			uint8_t bytes[] = { 0xc5,
					    uint8_t(0xf8 | bits),
					    uint8_t(opcode),
					    0x1d,
					    0x99,
					    0xba,
					    0xdc,
					    0xfe };
			unsigned id = decoder.decode(bytes, sizeof(bytes));
			if (!id) {
				std::puts("\t\t{ 0 },");
				continue;
			}
			const auto &insn = *decoder.insn;
			const auto &d = *insn.detail;
			const auto &x = d.x86;
			const auto &dest = x.operands[0],
				   &source = x.operands[1];
			const char *ptr = source.size == 4  ? "dword" :
					  source.size == 8  ? "qword" :
					  source.size == 16 ? "xmmword" :
					  source.size == 32 ? "ymmword" :
							      nullptr;
			const bool ymm = dest.reg == X86_REG_YMM3;
			if (!ptr || (!ymm && dest.reg != X86_REG_XMM3)) {
				std::puts("\t\t{ 0 },");
				continue;
			}
			cs_x86 expected{};
			std::copy_n(bytes, 2, expected.opcode);
			expected.addr_size = 8;
			expected.rex = 0x40;
			expected.modrm = bytes[3];
			expected.disp = -0x1234567;
			expected.op_count = 2;
			expected.encoding.modrm_offset = 3;
			expected.encoding.disp_offset = 4;
			expected.encoding.disp_size = 4;
			auto &reg = expected.operands[0];
			reg.type = X86_OP_REG;
			reg.reg = dest.reg;
			reg.size = dest.size;
			reg.access = CS_AC_WRITE;
			auto &mem = expected.operands[1];
			mem.type = X86_OP_MEM;
			mem.size = source.size;
			mem.access = CS_AC_READ;
			mem.mem.scale = 1;
			mem.mem.base = X86_REG_RIP;
			mem.mem.disp = expected.disp;
			std::string address =
				std::string(", ") + ptr + " ptr [rip";
			if (std::strlen(insn.mnemonic) >= 12 ||
			    std::strcmp(insn.mnemonic,
					cs_insn_name(decoder.handle, id)) ||
			    insn.illegal || insn.is_alias ||
			    insn.usesAliasDetails || d.groups_count > 4 ||
			    d.regs_read_count || d.regs_write_count ||
			    std::memcmp(&expected, &x, sizeof(x)) ||
			    insn.op_str != std::string(ymm ? "ymm3" : "xmm3") +
						   address + " - 0x1234567]") {
				std::puts("\t\t{ 0 },");
				continue;
			}
			Bytes4 groups{};
			std::copy_n(d.groups, d.groups_count, groups.begin());
			std::printf(
				"\t\t{ %s, \"%s\", \"%s\", %u, %u, %u, %u, %u, %u, %u, %s },\n",
				decoder.symbol(id).c_str(), insn.mnemonic,
				address.c_str(), unsigned(address.size()),
				unsigned(ymm), unsigned(dest.size),
				unsigned(source.size), unsigned(dest.access),
				unsigned(source.access),
				unsigned(d.groups_count),
				fields(groups).c_str());
		}
		std::puts("\t},");
	}
	std::puts("};");
}

struct VexRegisterOperand {
	x86_reg reg;
	uint8_t size;
};

std::string checked_vex_registers(Decoder &decoder, const uint8_t *bytes,
				  unsigned prefix, bool mode32,
				  unsigned rex_bits, unsigned ll,
				  const unsigned *numbers, unsigned reg_count,
				  bool immediate,
				  const VexRegisterOperand *selected = nullptr,
				  x86_reg implicit_read = X86_REG_INVALID,
				  bool trailing_register = false)
{
	unsigned id = decoder.decode(bytes, prefix + 2 + (immediate || trailing_register));
	if (!id)
		return {};
	const cs_insn &insn = *decoder.insn;
	const cs_detail &detail = *insn.detail;
	const cs_x86 &x = detail.x86;
	if (insn.illegal || insn.is_alias || insn.usesAliasDetails ||
	    std::strlen(insn.mnemonic) >= 16 ||
	    detail.regs_read_count != (implicit_read != X86_REG_INVALID) ||
	    (implicit_read != X86_REG_INVALID && detail.regs_read[0] != implicit_read) ||
	    detail.regs_write_count || detail.groups_count > 4 ||
	    x.op_count != reg_count + immediate)
		return {};
	cs_x86 expected{};
	std::memcpy(expected.opcode, bytes, prefix);
	expected.addr_size = mode32 ? 4 : 8;
	expected.rex = mode32 ? 0 : uint8_t(0x40 | rex_bits);
	expected.modrm = bytes[prefix + 1];
	expected.encoding.modrm_offset = uint8_t(prefix + 1);
	expected.op_count = uint8_t(reg_count + immediate);
	Bytes4 access{}, groups{};
	std::copy_n(detail.groups, detail.groups_count, groups.begin());
	std::string text;
	for (unsigned i = 0; i < reg_count; ++i) {
		auto &op = expected.operands[i];
		op.type = X86_OP_REG;
		if (selected) {
			op.reg = selected[i].reg;
			op.size = selected[i].size;
		} else {
			op.reg = x86_reg((ll ? X86_REG_YMM0 : X86_REG_XMM0) +
					 numbers[i]);
			op.size = uint8_t(16 << ll);
		}
		op.access = x.operands[i].access;
		access[i] = unsigned(op.access);
		if (i)
			text += ", ";
		if (selected) {
			text += cs_reg_name(decoder.handle, op.reg);
		} else {
			text += ll ? "ymm" : "xmm";
			text += std::to_string(numbers[i]);
		}
	}
	if (immediate || trailing_register) {
		expected.encoding.imm_offset = uint8_t(prefix + 2);
		expected.encoding.imm_size = 1;
	}
	if (immediate) {
		const unsigned value = bytes[prefix + 2];
		auto &op = expected.operands[reg_count];
		op.type = X86_OP_IMM;
		op.imm = value;
		op.size = 1;
		op.access = x.operands[reg_count].access;
		access[reg_count] = unsigned(op.access);
		char digits[8];
		std::snprintf(digits, sizeof(digits),
			      value <= 9 ? "%u" : "0x%x", value);
		text += ", ";
		text += digits;
	}
	if (text != insn.op_str || std::memcmp(&expected, &x, sizeof(x)))
		return {};
	return "{ " + decoder.symbol(id) + ", \"" + insn.mnemonic + "\", " +
	       std::to_string(detail.groups_count) + ", " + fields(groups) +
	       ", " + fields(access) + ", " + std::to_string(immediate) + " }";
}

using VexRegisterBanks = std::array<std::array<x86_reg, 16>, 4>;

VexRegisterBanks vex_register_banks(Decoder &decoder)
{
	VexRegisterBanks banks{};
	for (unsigned reg = 0; reg < 16; ++reg) {
		banks[0][reg] = x86_reg(X86_REG_XMM0 + reg);
		banks[1][reg] = x86_reg(X86_REG_YMM0 + reg);
		for (unsigned wide = 0; wide < 2; ++wide) {
			uint8_t mov[10] = { uint8_t(0x40 | (wide << 3) |
						    (reg >> 3)),
					    uint8_t(0xb8 | (reg & 7)) };
			if (!decoder.decode(mov, wide ? 10 : 6) ||
			    decoder.insn->detail->x86.operands[0].type !=
				    X86_OP_REG)
				throw std::runtime_error(
					"missing immediate MOV register");
			banks[2 + wide][reg] =
				decoder.insn->detail->x86.operands[0].reg;
		}
	}
	return banks;
}

using VexImmediateBytes = std::array<uint8_t, 6>;

VexImmediateBytes vex_register_bytes(unsigned map, unsigned opcode, unsigned wlpp,
				      unsigned reg, unsigned src, unsigned rm,
				      unsigned x, unsigned imm = 0)
{
	const unsigned rxb = ((reg >> 3) << 2) | x | (rm >> 3);
	return { 0xc4,
		 uint8_t(((7 ^ rxb) << 5) | map),
		 uint8_t(((wlpp & 8) << 4) | ((15 ^ src) << 3) | (wlpp & 7)),
		 uint8_t(opcode),
		 uint8_t(0xc0 | ((reg & 7) << 3) | (rm & 7)),
		 uint8_t(imm) };
}

// A row describes two or three registers plus an unsigned imm8. The source
// fields (ModR/M.reg, vvvv, ModR/M.r/m) and register classes are independent.
std::string vex_mixed_immediate_row(Decoder &decoder,
				    const VexRegisterBanks &banks, bool mode32,
				    unsigned opcode, unsigned wlpp)
{
	constexpr unsigned widths[] = { 16, 32, 4, 8 };
	unsigned sample_src = 2;
	auto sample =
		vex_register_bytes(3, opcode, wlpp, 3, sample_src, 1, 0, 0x80);
	if (!decoder.decode(sample.data(), sample.size())) {
		sample_src = 0;
		sample = vex_register_bytes(3, opcode, wlpp, 3, 0, 1, 0, 0x80);
		if (!decoder.decode(sample.data(), sample.size()))
			return {};
	}
	const cs_x86 &x = decoder.insn->detail->x86;
	const bool trailing_register = !mode32 && x.op_count == 4 &&
				       x.operands[3].type == X86_OP_REG;
	if (x.op_count < 3 || x.op_count > 4 ||
	    (!trailing_register && x.operands[x.op_count - 1].type != X86_OP_IMM))
		return {};
	const unsigned reg_count = x.op_count - 1;
	const std::array<unsigned, 3> numbers = { 3, sample_src, 1 };
	std::array<unsigned, 3> operands{};
	bool uses_vvvv = false;
	for (unsigned i = 0; i < reg_count; ++i) {
		const cs_x86_op &op = x.operands[i];
		if (op.type != X86_OP_REG)
			return {};
		bool found = false;
		for (unsigned source = 0; source < numbers.size(); ++source) {
			for (unsigned bank = 0; bank < banks.size(); ++bank) {
				if (banks[bank][numbers[source]] == op.reg &&
				    widths[bank] == op.size) {
					operands[i] = source * 4 + bank;
					uses_vvvv |= source == 1;
					found = true;
				}
			}
		}
		if (!found)
			return {};
	}
	const auto probe = [&](unsigned reg, unsigned src, unsigned rm,
			       unsigned xbit, unsigned imm) {
		const auto bytes = vex_register_bytes(3, opcode, wlpp, reg, src,
						       rm, xbit, imm);
		const unsigned rxb = ((reg >> 3) << 2) | xbit | (rm >> 3);
		const unsigned ids[] = { reg, src, rm };
		VexRegisterOperand selected[4]{};
		for (unsigned i = 0; i < reg_count; ++i) {
			const unsigned bank = operands[i] & 3;
			selected[i] = { banks[bank][ids[operands[i] >> 2]],
					uint8_t(widths[bank]) };
		}
		if (trailing_register) {
			const unsigned bank = (wlpp >> 2) & 1;
			selected[3] = { banks[bank][imm >> 4], uint8_t(widths[bank]) };
		}
		return checked_vex_registers(decoder, bytes.data(), 3, mode32,
					     (wlpp & 8) | rxb, 0, nullptr,
					     reg_count + trailing_register, !trailing_register,
					     selected, X86_REG_INVALID, trailing_register);
	};
	const auto row = probe(3, uses_vvvv ? 2 : 0, 1, 0, 0x80);
	if (row.empty())
		return {};
	const unsigned limit = mode32 ? 8 : 16;
	for (unsigned value = 0; value < 256; ++value)
		if (probe(limit - 1, uses_vvvv ? limit - 2 : 0, 0, 0, value) !=
		    row)
			return {};
	for (unsigned reg = 0; reg < limit; ++reg)
		for (unsigned src = 0; src < (uses_vvvv ? limit : 1); ++src)
			for (unsigned rm = 0; rm < limit; ++rm)
				for (unsigned xb = 0; xb < (mode32 ? 1 : 3);
				     xb += 2)
					if (probe(reg, src, rm, xb,
						  (31 * reg + 13 * src + rm) &
							  255) != row)
						return {};
	return "{ " + row + ", { " + std::to_string(operands[0]) + ", " +
	       std::to_string(operands[1]) + ", " +
	       std::to_string(operands[2]) + " }, " +
	       std::to_string(reg_count) + ", " +
	       (uses_vvvv ? "true" : "false") + " }";
}

// VMOVMSKPS/PD and VPMOVMSKB use ModR/M.reg for a dword destination.
// The general decoder determines the complete public record for every W/L/pp.
std::string vex_sign_mask_row(Decoder &decoder, const VexRegisterBanks &banks,
			      unsigned opcode, unsigned key)
{
	const unsigned pp = key & 3, ll = (key >> 2) & 1;
	const unsigned w = key >> 3;
	const auto probe = [&](unsigned dst, unsigned rm, unsigned x) {
		const unsigned rxb = ((dst >> 3) << 2) | (x << 1) | (rm >> 3);
		const uint8_t bytes[] = {
			0xc4, uint8_t(((7 ^ rxb) << 5) | 1),
			uint8_t((w << 7) | 0x78 | (ll << 2) | pp),
			uint8_t(opcode), uint8_t(0xc0 | ((dst & 7) << 3) | (rm & 7))
		};
		const VexRegisterOperand operands[] = {
			{ banks[2][dst], 4 }, { banks[ll][rm], uint8_t(16 << ll) }
		};
		return checked_vex_registers(decoder, bytes, 3, false,
					     (w << 3) | rxb, ll, nullptr, 2,
					     false, operands);
	};
	const auto row = probe(3, 2, 0);
	for (unsigned dst = 0; dst < 16; ++dst)
		for (unsigned rm = 0; rm < 16; ++rm)
			for (unsigned x = 0; x < 2; ++x)
				if (probe(dst, rm, x) != row)
					throw std::runtime_error("inconsistent sign-mask operands");
	if (row.empty())
		return {};
	return "{ " + row + ", { 2, " + std::to_string(8 + ll) + " }, 2, false }";
}


// Select register classes and operand order at generation time. Both the text
// and the full x86 detail record must agree for every pair of registers.
std::string vex_register_copy_row(Decoder &decoder, const VexRegisterBanks &banks,
				  unsigned opcode, unsigned key)
{
	const unsigned pp = key & 3, ll = (key >> 2) & 1, w = key >> 3;
	const bool gpr = opcode == 0x6e || opcode == 0x7e;
	if (gpr) {
		if (pp != 1)
			return {};
	} else if (opcode == 0x6f || opcode == 0x7f) {
		if (pp != 1 && pp != 2)
			return {};
	} else if (pp > 1) {
		return {};
	}
	const bool reverse = opcode == 0x11 || opcode == 0x29 ||
			     opcode == 0x7e || opcode == 0x7f;
	const unsigned reg_bank = gpr ? 0 : ll;
	const unsigned rm_bank = gpr ? 2 + w : ll;
	constexpr uint8_t sizes[] = { 16, 32, 4, 8 };
	std::string row;
	for (unsigned reg = 0; reg < 16; ++reg) {
		for (unsigned rm = 0; rm < 16; ++rm) {
			const VexRegisterOperand r{ banks[reg_bank][reg], sizes[reg_bank] };
			const VexRegisterOperand m{ banks[rm_bank][rm], sizes[rm_bank] };
			const VexRegisterOperand ops[] = { reverse ? m : r, reverse ? r : m };
			const uint8_t mr = uint8_t(0xc0 | ((reg & 7) << 3) | (rm & 7));
			for (unsigned x = 0; x < 2; ++x) {
				const unsigned rxb = ((reg >> 3) << 2) | (x << 1) | (rm >> 3);
				const uint8_t bytes[] = { 0xc4, uint8_t(((7 ^ rxb) << 5) | 1),
					uint8_t((w << 7) | 0x78 | (ll << 2) | pp),
					uint8_t(opcode), mr };
				const auto value = checked_vex_registers(decoder, bytes, 3, false,
						(w << 3) | rxb, ll, nullptr, 2, false, ops);
				if (value.empty() || (!row.empty() && row != value))
					return {};
				row = value;
			}
			if (!w && rm < 8) {
				const uint8_t bytes[] = { 0xc5, uint8_t(((reg < 8) << 7) | 0x78 |
					(ll << 2) | pp), uint8_t(opcode), mr };
				if (checked_vex_registers(decoder, bytes, 2, false, (reg >> 3) << 2,
						ll, nullptr, 2, false, ops) != row)
					return {};
			}
		}
	}
	const unsigned first = reverse ? 8 + rm_bank : reg_bank;
	const unsigned second = reverse ? reg_bank : 8 + rm_bank;
	return "{ " + row + ", { " + std::to_string(first) + ", " +
	       std::to_string(second) + " }, 2, false }";
}


// The BMI2 three-register forms use L=0 and one GPR width throughout.
// Distinct sample registers reveal whether vvvv is operand 1 or operand 2.
std::string vex_integer_register_row(Decoder &decoder, const VexRegisterBanks &banks,
				     unsigned opcode, unsigned key)
{
	if (key & 4)
		return {};
	const unsigned bank = 2 + (key >> 3);
	const uint8_t width = bank == 2 ? 4 : 8;
	const unsigned sample_regs[] = { 3, 2, 1 };
	const auto sample = vex_register_bytes(2, opcode, key, 3, 2, 1, 0);
	const unsigned id = decoder.decode(sample.data(), 5);
	if (id != X86_INS_MULX && id != X86_INS_PDEP && id != X86_INS_PEXT &&
	    id != X86_INS_SARX && id != X86_INS_SHLX && id != X86_INS_SHRX)
		return {};
	const cs_detail &detail = *decoder.insn->detail;
	const cs_x86 &x = detail.x86;
	if (x.op_count != 3 || detail.regs_read_count > 1)
		return {};
	const auto implicit_read = detail.regs_read_count ?
		x86_reg(detail.regs_read[0]) : X86_REG_INVALID;
	if (implicit_read > UINT8_MAX)
		return {};
	std::array<unsigned, 3> selectors{};
	for (unsigned i = 0; i < selectors.size(); ++i) {
		const auto &op = x.operands[i];
		if (op.type != X86_OP_REG || op.size != width)
			return {};
		unsigned field = 0;
		while (field < 3 && banks[bank][sample_regs[field]] != op.reg)
			++field;
		if (field == 3)
			return {};
		selectors[i] = field;
	}
	const auto probe = [&](unsigned reg, unsigned src, unsigned rm, unsigned xb) {
		const unsigned numbers[] = { reg, src, rm };
		const auto bytes = vex_register_bytes(2, opcode, key, reg, src, rm, xb);
		const unsigned rex = (key & 8) | ((reg >> 3) << 2) | xb | (rm >> 3);
		VexRegisterOperand operands[3];
		for (unsigned i = 0; i < 3; ++i)
			operands[i] = { banks[bank][numbers[selectors[i]]], width };
		return checked_vex_registers(decoder, bytes.data(), 3, false, rex, 0,
					     nullptr, 3, false, operands, implicit_read);
	};
	const auto row = probe(3, 2, 1, 0);
	if (row.empty())
		return {};
	for (unsigned reg = 0; reg < 16; ++reg)
		for (unsigned src = 0; src < 16; ++src)
			for (unsigned rm = 0; rm < 16; ++rm)
				for (unsigned xb : { 0u, 2u })
					if (probe(reg, src, rm, xb) != row)
						return {};
	return "{ " + row + ", { " + std::to_string(4 * selectors[0] + bank) + ", " +
	       std::to_string(4 * selectors[1] + bank) + ", " +
	       std::to_string(4 * selectors[2] + bank) + " }, 3, true, " +
	       std::to_string(unsigned(implicit_read)) + " }";
}


std::string vex_register_row(Decoder &decoder, unsigned map, unsigned opcode,
			     unsigned w, unsigned ll, unsigned rxb,
			     unsigned dst, unsigned src, unsigned rm,
			     bool short_prefix, bool immediate, unsigned value,
			     bool group_shift = false, bool mode32 = false, unsigned pp = 1);

// PP=0 packed single precision uses ModR/M.reg, vvvv and ModR/M.r/m
// in the same register bank. Verify both prefix lengths before adding the row.
std::string vex_packed_single_register_row(Decoder &decoder, unsigned opcode,
					    unsigned key)
{
	if (key & 3)
		return {};
	const unsigned bank = (key >> 2) & 1;
	const unsigned w = key >> 3;
	const auto generate = [&](unsigned rex, unsigned dst, unsigned src,
				  unsigned rm, bool short_prefix) {
		return vex_register_row(decoder, 1, opcode, w, bank, rex,
					dst, src, rm, short_prefix, false, 0,
					false, false, 0);
	};
	const auto row = generate(0, 0, 1, 2, false);
	if (row.empty())
		return {};
	for (unsigned rex = 0; rex < 8; ++rex) {
		for (unsigned n = 0; n < 1024; ++n) {
			const unsigned dst = (n >> 4) & 7, src = n & 15;
			const unsigned rm = (n >> 7) & 7;
			if (generate(rex, dst, src, rm, false) != row ||
			    (!w && !(rex & 3) && generate(rex, dst, src, rm, true) != row))
				return {};
		}
	}
	return "{ " + row + ", { " + std::to_string(bank) + ", " +
	       std::to_string(4 + bank) + ", " + std::to_string(8 + bank) +
	       " }, 3, true }";
}

void emit_vex_mixed_immediates(Decoder &decoder64)
{
	Decoder decoder32(CS_MODE_32);
	const auto banks = vex_register_banks(decoder64);
	constexpr unsigned opcodes[] = { 0x00, 0x01, 0x14, 0x15, 0x16, 0x17,
					 0x18, 0x19, 0x38, 0x39, 0xf0 };
	using PrefixRows = std::array<unsigned, 16>;
	std::vector<std::string> rows;
	std::vector<PrefixRows> prefixes(1);
	std::array<std::array<unsigned, 256>, 2> plans{};
	std::array<unsigned, 256> opcode_maps{};
	const auto add_plan = [&](unsigned wide, unsigned map, unsigned opcode, auto select) {
		PrefixRows p{};
		for (unsigned key = 0; key < p.size(); ++key) {
			const auto row = select(key);
			if (row.empty())
				continue;
			const auto it = std::find(rows.begin(), rows.end(), row);
			p[key] = unsigned(it - rows.begin()) + 1;
			if (it == rows.end())
				rows.push_back(row);
		}
		const auto it = std::find(prefixes.begin(), prefixes.end(), p);
		if (opcode_maps[opcode] && opcode_maps[opcode] != map)
			throw std::runtime_error("overlapping VEX register opcode maps");
		opcode_maps[opcode] = map;
		plans[wide][opcode] = unsigned(it - prefixes.begin());
		if (it == prefixes.end())
			prefixes.push_back(p);
	};
	for (unsigned wide = 0; wide < 2; ++wide)
		for (auto opcode : opcodes)
			add_plan(wide, 3, opcode, [&](unsigned key) {
				return vex_mixed_immediate_row(
					wide ? decoder64 : decoder32, banks,
					!wide, opcode, key);
			});
	const auto immediate_rows = rows.size(), immediate_plans = prefixes.size();
	for (unsigned opcode : { 0x50, 0xd7 }) {
		if (plans[1][opcode])
			throw std::runtime_error("overlapping VEX register maps");
		add_plan(1, 1, opcode, [&](unsigned key) {
			return vex_sign_mask_row(decoder64, banks, opcode, key);
		});
	}
	for (unsigned opcode : { 0x10, 0x11, 0x28, 0x29, 0x6f, 0x7f, 0x6e, 0x7e }) {
		if (plans[1][opcode])
			throw std::runtime_error("overlapping VEX register copy opcode");
		add_plan(1, 1, opcode, [&](unsigned key) {
			return vex_register_copy_row(decoder64, banks, opcode, key);
		});
		if (!plans[1][opcode])
			throw std::runtime_error("missing VEX register copy row");
	}
	for (unsigned opcode : { 0xf5, 0xf6, 0xf7 }) {
		add_plan(1, 2, opcode, [&](unsigned key) {
			return vex_integer_register_row(decoder64, banks, opcode, key);
		});
		if (!plans[1][opcode])
			throw std::runtime_error("missing BMI2 register operands");
	}
	// VEX.0F3A register blends encode their fourth vector register in /is4.
	for (unsigned opcode : { 0x4a, 0x4b, 0x4c }) {
		add_plan(1, 3, opcode, [&](unsigned key) {
			return vex_mixed_immediate_row(decoder64, banks, false, opcode, key);
		});
		if (!plans[1][opcode])
			throw std::runtime_error("missing VEX blend register row");
	}
	for (unsigned opcode : { 0x54, 0x55, 0x56, 0x57, 0x58, 0x59,
				 0x5c, 0x5d, 0x5e, 0x5f }) {
		if (plans[1][opcode])
			throw std::runtime_error("overlapping packed single VEX register opcode");
		add_plan(1, 1, opcode, [&](unsigned key) {
			const auto row = vex_packed_single_register_row(decoder64, opcode, key);
			if (!(key & 3) && row.empty())
				throw std::runtime_error("missing packed single VEX register operands");
			return row;
		});
	}
	if (!plans[1][0x50] || !plans[1][0xd7] || rows.size() == immediate_rows ||
	    prefixes.size() == immediate_plans || !plans[0][0x38] || !plans[1][0x18] || !plans[1][0xf0] ||
	    rows.size() > UINT8_MAX || prefixes.size() > 64)
		throw std::runtime_error(
			"unrepresentable VEX register-immediate plans");
	std::puts(
		"/* Generated by x86_vector_output.cpp --vex-register-immediates. */");
	std::puts(
		"static const struct VexRegisterImmediateRow vex_immediate_rows[] = {");
	for (size_t i = 0; i < rows.size(); ++i) {
		if (i == immediate_rows)
			std::puts("#ifdef X86_VEX3_SIGN_MASK_RECORD");
		std::printf("\t%s,\n", rows[i].c_str());
	}
	std::puts("#endif");
	std::puts("};\nstatic const uint8_t vex_immediate_prefixes[][16] = {");
	for (size_t i = 0; i < prefixes.size(); ++i) {
		if (i == immediate_plans)
			std::puts("#ifdef X86_VEX3_SIGN_MASK_RECORD");
		const auto &p = prefixes[i];
		std::printf("\t{");
		for (auto x : p)
			std::printf(" %u,", x);
		std::puts(" },");
	}
	std::puts("#endif");
	std::printf("};\n#ifdef X86_VEX3_SIGN_MASK_RECORD\n"
		  "#define VEX_REGISTER_PLAN(map, index) (((map) << 6) | (index))\n#else\n"
		  "#define VEX_REGISTER_PLAN(map, index) ((map) == 3 && (index) < %zu ? (index) : 0)\n#endif\n"
		  "static const uint8_t vex_immediate_opcodes[2][256] = {\n", immediate_plans);
	for (const auto &map : plans) {
		std::puts("\t{");
		for (unsigned i = 0; i < map.size(); i += 16) {
			std::printf("\t\t");
			for (unsigned j = 0; j < 16; ++j) {
				const unsigned n = map[i + j];
				if (j)
					std::putchar(' ');
				if (n)
					std::printf("VEX_REGISTER_PLAN(%u, %u),", opcode_maps[i+j], n);
				else
					std::printf("0,");
			}
			std::putchar('\n');
		}
		std::puts("\t},");
	}
	std::puts("};\n#undef VEX_REGISTER_PLAN");
	std::puts("#ifdef X86_VEX3_SIGN_MASK_RECORD\n"
		  "/* Register spellings include the operand separator. */\n"
		  "static const struct X86SimpleRegister vex_register_names[4][16] = {");
	for (const auto &bank : banks) {
		std::puts("\t{");
		for (auto reg : bank) {
			const char *name = cs_reg_name(decoder64.handle, reg);
			if (!name || !*name || std::strlen(name) + 2 >= 8)
				throw std::runtime_error("unrepresentable VEX register spelling");
			std::printf("\t\t{ %u, %zu, \"%s, \" },\n",
				    unsigned(reg), std::strlen(name) + 2, name);
		}
		std::puts("\t},");
	}
	std::puts("};\n#endif");
	std::fprintf(stderr,
		     "%zu VEX register-immediate rows, %zu prefix plans\n",
		     rows.size(), prefixes.size() - 1);
}

// Match ordinary NDS register operands against the complete canonical record.
// Opcodes with aliases, exceptional register sizes or immediate-dependent text
// keep using the general decoder.
std::string vex_register_row(Decoder &decoder, unsigned map, unsigned opcode,
			     unsigned w, unsigned ll, unsigned rxb,
			     unsigned dst, unsigned src, unsigned rm,
			     bool short_prefix, bool immediate, unsigned value,
			     bool group_shift, bool mode32, unsigned pp)
{
	const unsigned prefix = short_prefix ? 2 : 3;
	uint8_t bytes[6] = {};
	bytes[0] = short_prefix ? 0xc5 : 0xc4;
	bytes[1] = uint8_t((~rxb & 7) << 5 | map);
	bytes[prefix - 1] = uint8_t((short_prefix ? (~rxb & 4) << 5 : w << 7) |
				    (~src & 15) << 3 | ll << 2 | pp);
	bytes[prefix] = uint8_t(opcode);
	bytes[prefix + 1] = uint8_t(0xc0 | dst << 3 | rm);
	bytes[prefix + 2] = uint8_t(value);
	const unsigned reg_count = group_shift ? 2 : 3;
	const unsigned numbers[] = { group_shift ? src : dst | ((rxb & 4) << 1),
				     group_shift ? rm | ((rxb & 1) << 3) : src,
				     rm | ((rxb & 1) << 3) };
	return checked_vex_registers(decoder, bytes, prefix, mode32,
				     (w << 3) | rxb, ll, numbers, reg_count,
				     immediate);
}

// VEX groups 12-14 encode the operation in ModR/M.reg, the destination
// in vvvv and the only source register in ModR/M.r/m.
void emit_vex_shifts(Decoder &decoder)
{
	Decoder decoder32(CS_MODE_32);
	unsigned plans[3][8][4] = {};
	std::vector<std::string> rows;
	for (unsigned op = 0x71; op <= 0x73; ++op) {
		for (unsigned group = 0; group < 8; ++group) {
			for (unsigned wl = 0; wl < 4; ++wl) {
				auto probe = [&](unsigned k,
						 bool short_prefix) {
					return vex_register_row(
						decoder, 1, op, wl >> 1, wl & 1,
						short_prefix ? ((k >> 3) & 4) :
							       ((k >> 2) & 7),
						group, k & 15, (k >> 1) & 7,
						short_prefix, true, k, true);
				};
				const std::string value = probe(0, false);
				if (value.empty())
					continue;
				bool valid = true;
				for (unsigned k = 0; k < 256 && valid; ++k)
					valid = probe(k, false) == value &&
						(wl >= 2 ||
						 probe(k, true) == value);
				if (valid && wl < 2) {
					for (unsigned k = 0; k < 512; ++k)
						if (vex_register_row(
							    decoder32, 1, op, 0,
							    wl, 0, group,
							    (k >> 3) & 7, k & 7,
							    true, true, k & 255,
							    true,
							    true) != value)
							throw std::runtime_error(
								"32-bit VEX shift row differs");
				}
				if (!valid)
					continue;
				auto index = static_cast<unsigned>(
					std::find(rows.begin(), rows.end(),
						  value) -
					rows.begin());
				if (index == rows.size())
					rows.push_back(value);
				plans[op - 0x71][group][wl] = index + 1;
			}
		}
	}
	if (!plans[2][7][0] || !plans[2][3][1] || rows.size() > UINT8_MAX)
		throw std::runtime_error(
			"missing VEX byte-shift register rows");
	std::puts(
		"static const struct VectorOutputRow vex_shift_rows[] = { { 0 },");
	for (const auto &row : rows)
		std::printf("\t%s,\n", row.c_str());
	std::puts("};\nstatic const uint8_t vex_shift_plans[3][8][4] = {");
	for (const auto &op : plans) {
		std::puts("\t{");
		for (const auto &group : op)
			std::printf("\t\t{ %u, %u, %u, %u },\n", group[0],
				    group[1], group[2], group[3]);
		std::puts("\t},");
	}
	std::puts("};");
	std::fprintf(stderr, "%zu VEX immediate shift rows\n", rows.size());
}

void print_vex_tables(const char *name, const std::vector<std::string> &rows,
		      const std::vector<Bytes4> &widths,
		      const std::array<std::array<unsigned, 256>, 3> &plans)
{
	std::printf("static const struct VectorOutputRow %s_rows[] = {\n\t{ 0 },\n", name);
	for (const auto &row : rows)
		std::printf("\t%s,\n", row.c_str());
	std::printf("};\nstatic const %s %s_widths[][4] = {\n",
		    rows.size() <= UINT8_MAX ? "uint8_t" : "uint16_t", name);
	for (const auto &row : widths)
		std::printf("\t%s,\n", fields(row).c_str());
	std::printf("};\nstatic const uint8_t %s_plans[3][256] = {\n", name);
	for (const auto &map : plans) {
		std::puts("\t{");
		for (unsigned i = 0; i < map.size(); i += 16) {
			std::printf("\t\t");
			for (unsigned j = 0; j < 16; ++j)
				std::printf("%s%u,", j ? " " : "", map[i + j]);
			std::putchar('\n');
		}
		std::puts("\t},");
	}
	std::puts("};");
}

void emit_vex_registers(Decoder &decoder)
{
	Decoder decoder32(CS_MODE_32);
	std::vector<std::string> rows;
	std::vector<Bytes4> widths(1);
	std::array<std::array<unsigned, 256>, 3> plans{};
	for (unsigned map = 1; map <= 3; ++map) {
		for (unsigned opcode = 0; opcode < 256; ++opcode) {
			Bytes4 by_width{};
			for (unsigned wl = 0; wl < 4; ++wl) {
				const unsigned w = wl >> 1, ll = wl & 1;
				auto probe = [&](unsigned rxb, unsigned dst,
						 unsigned src, unsigned rm,
						 bool short_prefix, bool imm,
						 unsigned value) {
					return vex_register_row(
						decoder, map, opcode, w, ll,
						rxb, dst, src, rm, short_prefix,
						imm, value);
				};
				bool imm = false;
				auto row = probe(0, 3, 2, 1, false, false, 0);
				if (row.empty()) {
					imm = true;
					row = probe(0, 3, 2, 1, false, true,
						    0x80);
				}
				if (row.empty())
					continue;
				bool uniform = true;
				for (unsigned n = 0; n < 256 && uniform; ++n) {
					const unsigned rxb = (n >> 3) & 7,
						       dst = (n >> 1) & 7;
					const unsigned src = n & 15,
						       rm = n >> 5;
					uniform = probe(rxb, dst, src, rm,
							false, imm, n) == row;
					if (uniform && map == 1 && !w)
						uniform = probe(rxb & 4, dst,
								src, rm, true,
								imm, n) == row;
				}
				if (uniform && map == 1 && !w) {
					for (unsigned k = 0; k < 512; ++k)
						if (vex_register_row(
							    decoder32, 1,
							    opcode, 0, ll, 0,
							    (k >> 6) & 7,
							    (k >> 3) & 7, k & 7,
							    true, imm, k & 255,
							    false, true) != row)
							throw std::runtime_error(
								"32-bit VEX register row differs");
				}
				if (!uniform)
					continue;
				const auto it = std::find(rows.begin(),
							  rows.end(), row);
				const unsigned index =
					unsigned(it - rows.begin()) + 1;
				if (index > UINT16_MAX)
					throw std::runtime_error(
						"too many VEX register rows");
				if (it == rows.end())
					rows.push_back(row);
				by_width[wl] = index;
			}
			const auto it = std::find(widths.begin(), widths.end(),
						  by_width);
			const unsigned plan = unsigned(it - widths.begin());
			if (plan > UINT8_MAX)
				throw std::runtime_error(
					"too many VEX register plans");
			if (it == widths.end())
				widths.push_back(by_width);
			plans[map - 1][opcode] = plan;
		}
	}
	if (!plans[0][0xef] || !plans[1][0xdc] || !plans[2][0x44])
		throw std::runtime_error(
			"missing the common VEX xor, AES or carry-less multiply form");
	print_vex_tables("vex_register", rows, widths, plans);
	std::fprintf(stderr, "%zu VEX register rows, %zu opcode plans\n",
		     rows.size(), widths.size() - 1);
}
void emit_evex_transfer_scan(Decoder &decoder)
{
	// The pair of directions must have the same public ID for every
	// admitted register, ModR/M and SIB combination.
	struct TransferForm {
		uint8_t map, pp, load, store;
	};
	constexpr TransferForm transfers[] = {
		{ 2, 1, 0x1a, 0 },       // Broadcast from memory only
		{ 1, 1, 0x6f, 0x7f }, { 1, 2, 0x6f, 0x7f },
		{ 1, 3, 0x6f, 0x7f },
		{ 1, 0, 0x10, 0x11 }, { 1, 1, 0x10, 0x11 },
		{ 1, 0, 0x28, 0x29 }, { 1, 1, 0x28, 0x29 },
	};
	std::puts("static const uint16_t evex_transfer_scan_ids[][2][3]\n\tX86_EVEX_SECTION(X86_EVEX_TRANSFER_RODATA) = {");
	for (const auto &form : transfers) {
		if (form.load == 0x10 && !form.pp)
			std::puts("#ifdef X86_EVEX_BATCH_PACKED");
		std::puts("\t{");
		for (unsigned w = 0; w < 2; ++w) {
			std::printf("\t\t{ ");
			for (unsigned ll = 0; ll < 3; ++ll) {
				const unsigned pp = form.pp, map = form.map;
				uint8_t bytes[11] = {
					0x62, uint8_t(0xf0 | map),
					uint8_t(0x7c | pp | w << 7),
					uint8_t(8 | ll << 5),
					form.load, 0x58, 0x80
				};
				unsigned id = decoder.decode(bytes, 7);
				if (id > UINT16_MAX)
					throw std::runtime_error("EVEX transfer ID exceeds uint16_t");
				if (id) {
					for (auto opcode : { form.load, form.store }) {
						if (!opcode)
							continue;
						bytes[4] = opcode;
						for (unsigned ext = 0; ext < 16; ++ext) {
							bytes[1] = uint8_t(ext << 4 | map);
							for (unsigned modrm = 0; modrm < (form.store ? 256u : 192u); ++modrm) {
								bytes[5] = uint8_t(modrm);
								const unsigned mod = modrm >> 6, rm = modrm & 7;
								const bool sib = mod < 3 && rm == 4;
								for (unsigned address = 0; address < (sib ? 256u : 1u); ++address) {
									unsigned length = 6;
									if (sib)
										bytes[length++] = uint8_t(address);
									unsigned displacement = 0;
									if (mod == 1)
										displacement = 1;
									else if (mod == 2 || (mod == 0 && (sib ? (address & 7) == 5 : rm == 5)))
										displacement = 4;
									for (unsigned j = 0; j < displacement; ++j)
										bytes[length++] = uint8_t(0x81 + j * 37);
									if (decoder.decode(bytes, length) != id)
										throw std::runtime_error("EVEX transfer ID depends on address or register fields");
								}
							}
						}
					}
				}
				std::printf("%s%s", ll ? ", " : "", decoder.symbol(id).c_str());
			}
			std::puts(" },");
		}
		std::puts("\t},");
	}
	std::puts("#endif\n};");
	std::fprintf(stderr, "%llu canonical EVEX transfer probes\n", static_cast<unsigned long long>(decoder.probes));
}

void emit_evex_scan(Decoder &decoder, const std::map<unsigned, WidthRows> &ids)
{
	std::array<unsigned, 256> index{};
	std::map<unsigned, Form> descriptions;
	for (const auto &form : forms) {
		const unsigned key = form.map << 8 | form.opcode;
		if (form.map < 1 || form.map > 3 ||
		    form.extract != X86_EVEX_REGISTER_EXTRACT(key))
			throw std::runtime_error("unsupported EVEX scan form");
		descriptions.emplace(key, form);
	}
	unsigned plan = 0;
	for (const auto &[key, widths] : ids) {
		(void)widths;
		if (index[key & 255] || ++plan > UINT8_MAX)
			throw std::runtime_error("EVEX scan opcode plan collision");
		index[key & 255] = plan;
	}
	if (index[0x6f] || index[0x7f] || index[0x1a] || index[0x10] ||
	    index[0x11] || index[0x28] || index[0x29] || plan >= 128)
		throw std::runtime_error("EVEX transfer opcode plan collision");
	index[0x6f] = index[0x7f] = 128;
	index[0x1a] = 129;
	index[0x10] = index[0x11] = 130;
	index[0x28] = index[0x29] = 131;
	std::puts("enum { EVEX_SCAN_RESERVED_SOURCE = 128 };\nenum { EVEX_SCAN_MOVE = 128, EVEX_SCAN_BROADCAST = 129 };\n#ifdef X86_EVEX_BATCH_PACKED\nenum { EVEX_SCAN_PACKED = 130, EVEX_SCAN_ALIGNED = 131 };\n#else\nenum { EVEX_SCAN_PACKED = 0, EVEX_SCAN_ALIGNED = 0 };\n#endif");
	std::puts("struct EvexScanPlan {\n\tuint8_t map, length_flags;\n\tuint16_t ids[2][3];\n};");
	std::puts("static const struct EvexScanPlan evex_scan_plans[]\n\tX86_EVEX_SECTION(X86_EVEX_SCAN_RODATA) = {\n\t{ 0 },");
	for (const auto &[key, widths] : ids) {
		const auto &form = descriptions.at(key);
		std::printf("\t{ %u, %u%s, { ", form.map, 6 + form.immediate, form.extract ? " | EVEX_SCAN_RESERVED_SOURCE" : "");
		for (unsigned w = 0; w < 2; ++w) {
			std::printf("%s{ ", w ? ", " : "");
			for (unsigned ll = 0; ll < 3; ++ll) {
				if (widths[w][ll] > UINT16_MAX)
					throw std::runtime_error("EVEX scan ID exceeds uint16_t");
				std::printf("%s%s", ll ? ", " : "",
					    decoder.symbol(widths[w][ll]).c_str());
			}
			std::printf(" }");
		}
		std::puts(" } },");
	}
	std::puts("};\nstatic const uint8_t evex_scan_index[256]\n\tX86_EVEX_SECTION(X86_EVEX_SCAN_RODATA) = {");
	for (unsigned i = 0; i < index.size(); i += 16) {
		std::printf("\t");
		for (unsigned j = 0; j < 16; ++j)
			if (index[i+j] == 130 || index[i+j] == 131)
				std::printf("%s%s,", j ? " " : "", index[i+j] == 130 ? "EVEX_SCAN_PACKED" : "EVEX_SCAN_ALIGNED");
			else
				std::printf("%s%u,", j ? " " : "", index[i + j]);
		std::putchar('\n');
	}
	std::puts("};");
	emit_evex_transfer_scan(decoder);
	std::puts("static const uint8_t evex_transfer_lengths[32]\n\tX86_EVEX_SECTION(X86_EVEX_TRANSFER_RODATA) = {\n\t6, 6, 6, 6, 0, 10, 6, 6,\n\t7, 7, 7, 7, 8, 7, 7, 7,\n\t10, 10, 10, 10, 11, 10, 10, 10,\n\t6, 6, 6, 6, 6, 6, 6, 6,\n};");
}

void emit_att_vex_broadcast_memory(Decoder &decoder)
{
	if (cs_option(decoder.handle, CS_OPT_SYNTAX, CS_OPT_SYNTAX_ATT))
		throw std::runtime_error("cannot select AT&T syntax");
	constexpr unsigned maps[] = { 2, 2, 1 };
	constexpr unsigned pp[] = { 1, 1, 3 };
	constexpr unsigned opcodes[] = { 0x18, 0x19, 0x12 };
	constexpr unsigned mem_width[][2] = { { 4, 4 }, { 0, 8 }, { 8, 32 } };
	std::puts("static const struct VectorOutputRow att_vex_broadcast_memory[][2] X86_ATT_BROADCAST_DATA = {");
	for (unsigned form = 0; form < 3; ++form) {
		std::puts("\t{");
		for (unsigned ll = 0; ll < 2; ++ll) {
			if (!mem_width[form][ll]) {
				std::puts("\t\t{ 0 },");
				continue;
			}
			std::string row;
			for (unsigned ext = 0; ext < 8; ++ext) {
				for (unsigned reg = 0; reg < 8; ++reg) {
					const uint8_t bytes[] = { 0xc4, uint8_t((0xe0 | maps[form]) ^ (ext << 5)),
						uint8_t(0x78 | (ll << 2) | pp[form]), uint8_t(opcodes[form]),
						uint8_t((reg << 3) | 3) };
					const unsigned id = decoder.decode(bytes, sizeof(bytes));
					const auto &insn = *decoder.insn;
					const auto &d = *insn.detail;
					const auto &x = d.x86;
					const unsigned vector = (ll ? X86_REG_YMM0 : X86_REG_XMM0) + reg + ((ext & 4) << 1);
					if (!id || x.op_count != 2 || x.operands[0].type != X86_OP_MEM ||
					    x.operands[0].size != mem_width[form][ll] || x.operands[1].type != X86_OP_REG ||
					    x.operands[1].size != (16u << ll) || x.operands[1].reg != vector ||
					    d.groups_count > 4 || d.regs_read_count || d.regs_write_count || x.eflags ||
					    insn.illegal || insn.is_alias || insn.usesAliasDetails)
						throw std::runtime_error("unexpected VEX broadcast memory record");
					Bytes4 groups{}, access{};
					std::copy_n(d.groups, d.groups_count, groups.begin());
					access[0] = x.operands[0].access;
					access[1] = x.operands[1].access;
					const std::string shape = "{ " + decoder.symbol(id) + ", \"" + insn.mnemonic +
						"\", " + std::to_string(d.groups_count) + ", " + fields(groups) +
						", " + fields(access) + ", 0 }";
					if (!row.empty() && row != shape)
						throw std::runtime_error("inconsistent VEX broadcast operand effects");
					row = shape;
				}
			}
			std::printf("\t\t%s,\n", row.c_str());
		}
		std::puts("\t},");
	}
	std::puts("};");
}

void emit_i386_movd_register()
{
	Decoder intel(CS_MODE_32), att(CS_MODE_32);
	if (cs_option(att.handle, CS_OPT_SYNTAX, CS_OPT_SYNTAX_ATT))
		throw std::runtime_error("cannot initialize AT&T syntax");
	std::puts("/* Generated by x86_vector_output.cpp --i386-movd-register. */");
	std::puts("static const struct X86I386MovdRegisterRow movd_register[2] X86_MOVD_REGISTER_DATA = {");
	for (bool vex : { false, true }) {
		std::string row;
		for (bool store : { false, true }) {
			for (bool is_att : { false, true }) {
				auto &decoder = is_att ? att : intel;
				for (unsigned modrm = 0xc0; modrm < 256; ++modrm) {
					const uint8_t bytes[] = { uint8_t(vex ? 0xc5 : 0x66), uint8_t(vex ? 0xf9 : 0x0f),
							  uint8_t(store ? 0x7e : 0x6e), uint8_t(modrm) };
					const unsigned id = decoder.decode(bytes, sizeof(bytes));
					const auto &insn = *decoder.insn;
					const auto &detail = *insn.detail;
					const auto &x = detail.x86;
					const unsigned xmm_pos = unsigned(store != is_att), gpr_pos = 1 - xmm_pos;
					const auto &vec = x.operands[xmm_pos];
					const auto &gpr = x.operands[gpr_pos];
					static const x86_reg gprs[] = {
						X86_REG_EAX, X86_REG_ECX, X86_REG_EDX, X86_REG_EBX,
						X86_REG_ESP, X86_REG_EBP, X86_REG_ESI, X86_REG_EDI,
					};
					if (id != (vex ? X86_INS_VMOVD : X86_INS_MOVD) || x.op_count != 2 || x.eflags ||
					    insn.illegal || insn.is_alias || insn.usesAliasDetails ||
					    detail.regs_read_count || detail.regs_write_count || detail.groups_count > 4 ||
					    x.addr_size != 4 || x.rex || x.modrm != modrm ||
					    x.encoding.modrm_offset != 3 || x.prefix[2] != (vex ? 0 : 0x66) ||
					    x.opcode[0] != bytes[!vex] || x.opcode[1] != bytes[2 - vex] ||
					    vec.type != X86_OP_REG || unsigned(vec.reg) != X86_REG_XMM0 + ((modrm >> 3) & 7) ||
					    gpr.type != X86_OP_REG || gpr.reg != gprs[modrm & 7] ||
					    std::strlen(cs_reg_name(decoder.handle, gpr.reg)) != 3 ||
					    vec.access != (store ? CS_AC_READ : CS_AC_WRITE) ||
					    gpr.access != (store ? CS_AC_WRITE : CS_AC_READ))
						throw std::runtime_error("non-uniform PE32 MOVD register record");
					Bytes4 groups{};
					std::copy_n(detail.groups, detail.groups_count, groups.begin());
					char record[192];
					std::snprintf(record, sizeof(record), "{ %s, \"%s\", %u, %s, %u, %u }",
						      decoder.symbol(id).c_str(), insn.mnemonic, detail.groups_count,
						      fields(groups).c_str(), vec.size, gpr.size);
					if (!row.empty() && row != record)
						throw std::runtime_error("MOVD metadata differs by register or syntax");
					row = record;
				}
			}
		}
		std::printf("\t%s,\n", row.c_str());
	}
	std::puts("};");
}

enum class ATT32LegacyFamily { Packed, Unprefixed, Scalar, MMX, WordShuffle };

void emit_att32_legacy(Decoder &decoder, ATT32LegacyFamily family = ATT32LegacyFamily::Packed,
		       bool intel = false, bool extra_memory = false)
{
	if (cs_option(decoder.handle, CS_OPT_SYNTAX, intel ? CS_OPT_SYNTAX_INTEL : CS_OPT_SYNTAX_ATT))
		throw std::runtime_error("cannot select x86 syntax");
	const bool mmx = family == ATT32LegacyFamily::MMX;
	const bool plain = mmx || family == ATT32LegacyFamily::Unprefixed;
	const bool word_shuffle = family == ATT32LegacyFamily::WordShuffle;
	const bool scalar = family == ATT32LegacyFamily::Scalar || word_shuffle;
	const bool compact_att = !intel && !extra_memory && family == ATT32LegacyFamily::Packed;
	const uint8_t prefixes[] = { uint8_t(scalar ? 0xf2 : 0x66), 0xf3 };
	uint8_t plans[2][256] = {};
	unsigned plan = 0;
	const char *name = mmx ? "mmx" : extra_memory ? (plain ? "plain_memory" : "legacy_memory") :
			   word_shuffle ? "word_shuffle" :
			   scalar ? "scalar" : plain ? "plain" : "legacy";
	const char *command = word_shuffle ? "word-shuffle" :
			      extra_memory ? (plain ? "plain-memory" : "legacy-memory") : name;
	const char *dialect = intel ? "intel" : "att";
	const char *section = word_shuffle ? (intel ? "X86_INTEL32_WORD_SHUFFLE_ROWS" :
					      "X86_ATT32_WORD_SHUFFLE_ROWS") :
			      mmx || extra_memory ? "X86_SSE32_EXTRA_ROWS" :
			      intel ? "X86_INTEL32_VECTOR_ROWS" :
			      scalar ? "X86_ATT32_SCALAR_ROWS" :
			      plain ? "X86_ATT32_PLAIN_ROWS" : "X86_ATT32_LEGACY_ROWS";
	const unsigned family_count = plain || extra_memory ? 1 : std::size(prefixes);
	std::printf("/* Generated by x86_vector_output.cpp --%s32-%s. */\n", dialect, command);
	const char *row_type = intel ? "X86LegacyVectorRow32" : "X86ATT32LegacyRow";
	std::printf("static const struct %s %s32_%s_rows[][2] %s = {\n\t{ { 0 } },\n",
		    row_type, dialect, name, section);
	for (unsigned family = 0; family < family_count; ++family) {
		const unsigned prefix = plain ? 0 : prefixes[family];
		const unsigned header = 3 + (prefix != 0);
		unsigned memory_plan = 0;
		for (unsigned op = 0; op < 256; ++op) {
			const bool packed_att = compact_att && prefix == 0x66;
			const bool immediate =
				((prefix == 0x66 || word_shuffle) &&
				 op == 0x70) ||
				((!prefix || packed_att) && op == 0xc6);
			// Both register and memory forms already have direct plans in
			// X86ATT32Record. A register plan alone does not cover a load.
			if (packed_att &&
			    (op == 0xe5 || op == 0xeb || op == 0xf5 ||
			     op == 0xfd || op == 0xfe))
				continue;
			const bool packed_extra = packed_att &&
						  (op == 0x74 || op == 0x75 ||
						   op == 0x7c || op == 0xd0);
			constexpr unsigned packed_integer[] = {
				0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67,
				0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d,
				0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf,
				0xe0, 0xe3, 0xe4, 0xe5, 0xe8, 0xe9, 0xea, 0xeb,
				0xec, 0xed, 0xee, 0xef, 0xf4, 0xf5, 0xf6,
				0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe,
			};
			const bool integer = prefix == 0x66 &&
				std::find(std::begin(packed_integer), std::end(packed_integer), op) !=
					std::end(packed_integer);
			const bool packed_float = !scalar && prefix != 0xf3 &&
						  x86_packed_float(op);
			const bool scalar_float = scalar &&
				(op == 0x10 || op == 0x11 || (prefix == 0xf2 && op == 0x12) ||
				 op == 0x58 || op == 0x59 || (op >= 0x5c && op <= 0x5f));
			const bool move_quad = !scalar && ((prefix == 0x66 && op == 0xd6) ||
							  (prefix == 0xf3 && op == 0x7e));
			const bool move_full = intel && !scalar && !plain &&
					       (op == 0x6f || op == 0x7f);
			const bool xmm_half = !scalar && prefix != 0xf3 && (op & 0xfa) == 0x12;
			const bool xmm_dword = prefix == 0x66 && (op & 0xef) == 0x6e;
			const bool memory_only = xmm_half || xmm_dword;
			const bool existing = immediate || packed_extra || integer ||
					      packed_float || scalar_float || move_quad || move_full;
			if (compact_att && memory_only) {
				plans[family][op] = uint8_t(0x80 | ++memory_plan);
				continue;
			}
			const bool mmx_row = (op >= 0x60 && op <= 0x6b) || op == 0x6f || op == 0x7f ||
					     (intel && ((op >= 0xf8 && op <= 0xfa) ||
						       (op >= 0xfc && op <= 0xfe)));
			if (!(word_shuffle ? immediate : mmx ? mmx_row :
			      extra_memory ? memory_only : existing))
				continue;
			plans[family][op] = uint8_t(++plan);
			const bool store = op == 0x11 || op == 0x29 || op == 0xd6 ||
					   ((move_full || mmx) && op == 0x7f) ||
					   (xmm_half && (op & 1)) || (xmm_dword && op == 0x7e);
			std::puts("\t{");
			for (unsigned mem = 0; mem < 2; ++mem) {
				// Unprefixed 0F 12/16 select MOVHLPS/MOVLHPS for
				// register sources. The 66 forms are memory only.
				const bool half_move = intel && !prefix && xmm_half && !(op & 1);
				if (memory_only && !mem && !half_move) {
					std::puts("\t\t{ 0 },");
					continue;
				}
				std::string row;
				for (unsigned src = 0; src < 8; ++src) {
					for (unsigned dst = 0; dst < 8; ++dst) {
						const uint8_t bytes[] = { prefixes[family], 0x0f, uint8_t(op),
							uint8_t((mem ? 0 : 0xc0) | (dst << 3) | (mem ? 3 : src)),
							0x5a };
						const unsigned id = decoder.decode(bytes + !prefix, header + immediate);
						const auto &insn = *decoder.insn;
						const auto &d = *insn.detail;
						const auto &x = d.x86;
						const unsigned count = 2 + immediate;
						if (!id || x.op_count != count || x.eflags ||
						    insn.illegal || insn.is_alias || insn.usesAliasDetails ||
						    d.regs_read_count || d.regs_write_count || d.groups_count > 4 ||
						    x.addr_size != 4 || x.encoding.modrm_offset != header - 1 ||
						    x.prefix[2] != (prefix == 0x66 ? 0x66 : 0))
							throw std::runtime_error("unsupported i386 legacy output effects");
						const unsigned immediate_pos = intel ? 2 : 0;
						if (immediate && (x.operands[immediate_pos].type != X86_OP_IMM ||
								  x.operands[immediate_pos].imm != 0x5a))
							throw std::runtime_error("unexpected shuffle immediate");
						for (unsigned i = 0; i < 2; ++i) {
							const auto &operand = x.operands[i + (!intel && immediate)];
							const bool modrm_operand = i == (intel ? !store : store);
							const unsigned bank = mmx ? X86_REG_MM0 : X86_REG_XMM0;
							const unsigned reg = bank + (modrm_operand ? src : dst);
							if (mem && modrm_operand ?
							    operand.type != X86_OP_MEM || operand.mem.base != X86_REG_EBX :
							    operand.type != X86_OP_REG || operand.reg != reg)
								throw std::runtime_error("unexpected i386 operand order");
						}
						Bytes4 groups{};
						std::copy_n(d.groups, d.groups_count, groups.begin());
						char buf[256];
						std::snprintf(buf,sizeof(buf),"{ %s, \"%s\", %u, %s, { %u, %u, %u }, { %u, %u, %u }, %s, %s }",
						              decoder.symbol(id).c_str(),insn.mnemonic,d.groups_count,fields(groups).c_str(),
						              x.operands[0].size,x.operands[1].size,immediate ? x.operands[2].size : 0,
						              x.operands[0].access,x.operands[1].access,immediate ? x.operands[2].access : 0,
						              immediate ? "true" : "false",store ? "true" : "false");
						if (!row.empty() && row != buf)
							throw std::runtime_error("inconsistent i386 legacy output effects");
						row = buf;
					}
				}
				std::printf("\t\t%s,\n",row.c_str());
			}
			std::puts("\t},");
		}
	}
	if (word_shuffle) {
		if (plan != 2)
			throw std::runtime_error("expected both PE32 word shuffle forms");
		std::puts("};");
		return;
	}
	if (compact_att) {
		if (std::count_if(std::begin(plans[1]), std::end(plans[1]),
				  [](unsigned n) { return n != 0; }) != 1 || !plans[1][0x7e])
			throw std::runtime_error("the PE32 F3 plan must have exactly one opcode");
		std::printf("};\n\nenum { X86_ATT32_F3_MOVQ_PLAN = %u };\n", unsigned(plans[1][0x7e]));
		std::puts("static const uint8_t att32_legacy_plans[256] X86_ATT32_LEGACY_ROWS = {");
		for (unsigned op = 0; op < 256; ++op)
			if (plans[0][op])
				std::printf("\t[0x%02x] = %u,\n", op, unsigned(plans[0][op]));
		std::puts("};");
		return;
	}
	std::printf("};\n\nstatic const uint8_t %s32_%s_plans[%u][256] %s = {\n",
		    dialect, name, family_count, section);
	for (unsigned family = 0; family < family_count; ++family) {
		const auto &table = plans[family];
		std::puts("\t{");
		for (unsigned op = 0; op < 256; ++op)
			if (table[op])
				std::printf("\t\t[0x%02x] = %u,\n", op, table[op]);
		std::puts("\t},");
	}
	std::puts("};");
}

void emit_att_vex_permute(Decoder &decoder)
{
	if (cs_option(decoder.handle, CS_OPT_SYNTAX, CS_OPT_SYNTAX_ATT))
		throw std::runtime_error("cannot select AT&T syntax");
	std::puts("/* Generated by x86_vector_output.cpp --att-vex-permute. */");
	std::puts("static const struct VectorOutputRow att_vex_permute_rows[2] = {");
	for (unsigned opcode : { 0x04u, 0x05u }) {
		std::string row;
		for (unsigned ll = 0; ll < 2; ++ll) {
			const unsigned bank = ll ? X86_REG_YMM0 : X86_REG_XMM0;
			const unsigned width = ll ? 32 : 16;
			for (unsigned ext = 0; ext < 8; ++ext) {
				for (unsigned modrm = 0xc0; modrm < 0x100; ++modrm) {
					const unsigned dst = ((modrm >> 3) & 7) | ((ext & 4) << 1);
					const unsigned src = (modrm & 7) | ((ext & 1) << 3);
					const uint8_t bytes[] = {
						0xc4, uint8_t(0xe3 ^ (ext << 5)),
						uint8_t(0x79 | (ll << 2)), uint8_t(opcode),
						uint8_t(modrm), uint8_t(modrm * 37)
					};
					const unsigned id = decoder.decode(bytes, sizeof(bytes));
					const cs_insn &insn = *decoder.insn;
					const cs_detail &detail = *insn.detail;
					const cs_x86 &x86 = detail.x86;
					if (!id || insn.is_alias || insn.usesAliasDetails || insn.illegal ||
					    detail.regs_read_count || detail.regs_write_count ||
					    detail.groups_count > 4 || x86.op_count != 3 ||
					    x86.operands[0].type != X86_OP_IMM ||
					    x86.operands[0].imm != bytes[5] || x86.operands[0].size != 1 ||
					    x86.operands[1].type != X86_OP_REG ||
					    x86.operands[1].reg != bank + src || x86.operands[1].size != width ||
					    x86.operands[2].type != X86_OP_REG ||
					    x86.operands[2].reg != bank + dst || x86.operands[2].size != width)
						throw std::runtime_error("unexpected canonical AT&T VPERMIL operands");
					cs_x86 expected{};
					std::memcpy(expected.opcode, bytes, 3);
					expected.addr_size = 8;
					expected.rex = uint8_t(0x40 | ext);
					expected.modrm = uint8_t(modrm);
					expected.encoding.modrm_offset = 4;
					expected.encoding.imm_offset = 5;
					expected.encoding.imm_size = 1;
					expected.op_count = 3;
					expected.operands[0].type = X86_OP_IMM;
					expected.operands[0].imm = bytes[5];
					expected.operands[0].size = 1;
					expected.operands[0].access = x86.operands[0].access;
					expected.operands[1].type = X86_OP_REG;
					expected.operands[1].reg = x86_reg(bank + src);
					expected.operands[1].size = uint8_t(width);
					expected.operands[1].access = x86.operands[1].access;
					expected.operands[2].type = X86_OP_REG;
					expected.operands[2].reg = x86_reg(bank + dst);
					expected.operands[2].size = uint8_t(width);
					expected.operands[2].access = x86.operands[2].access;
					if (std::memcmp(&expected, &x86, sizeof(x86)))
						throw std::runtime_error("unexpected canonical AT&T VPERMIL detail");
					Bytes4 groups{};
					std::copy_n(detail.groups, detail.groups_count, groups.begin());
					const Bytes4 access = { unsigned(x86.operands[2].access),
					                        unsigned(x86.operands[1].access),
					                        unsigned(x86.operands[0].access), 0 };
					const std::string current = std::string("{ ") + decoder.symbol(id) +
						", \"" + insn.mnemonic + "\", " + std::to_string(detail.groups_count) +
						", " + fields(groups) + ", " + fields(access) + ", 1 },";
					if (row.empty())
						row = current;
					else if (row != current)
						throw std::runtime_error("AT&T VPERMIL metadata changes with registers");
				}
			}
		}
		std::printf("\t%s\n", row.c_str());
	}
	std::puts("};");
}

void emit_att_vex_transfers(Decoder &decoder)
{
	struct Transfer {
		uint8_t load, store, prefix, scalar_width;
	};
	constexpr Transfer transfers[] = {
		{ 0x10, 0x11, 0, 0 }, { 0x10, 0x11, 1, 0 }, { 0x28, 0x29, 0, 0 },
		{ 0x28, 0x29, 1, 0 }, { 0x6f, 0x7f, 1, 0 }, { 0x6f, 0x7f, 2, 0 },
		{ 0x10, 0x11, 2, 4 }, { 0x10, 0x11, 3, 8 },
	};
	if (cs_option(decoder.handle, CS_OPT_SYNTAX, CS_OPT_SYNTAX_ATT))
		throw std::runtime_error("cannot select AT&T syntax");
	uint8_t plans[256][4] = {};
	std::puts(
		"/* Generated by x86_vector_output.cpp --att-vex-transfers. */");
	std::puts(
		"static const struct VectorOutputRow att_vex_transfer_rows[][2][2] = {\n\t{ { { 0 } } },");
	for (unsigned form = 0; form < sizeof(transfers) / sizeof(transfers[0]);
	     ++form) {
		const Transfer spec = transfers[form];
		std::puts("\t{");
		for (unsigned store = 0; store < 2; ++store) {
			const unsigned opcode = store ? spec.store : spec.load;
			plans[opcode][spec.prefix] =
				// Bit 0 selects store. Bits 1–4 hold the record and the
				// remaining bits encode the scalar width in units of four.
				uint8_t(((spec.scalar_width / 4) << 5) | ((form + 1) << 1) | store);
			std::puts("\t\t{");
			for (unsigned ll = 0; ll < 2; ++ll) {
				if (ll && spec.scalar_width) {
					std::puts("\t\t\t{ 0 },");
					continue;
				}
				std::string row;
				for (unsigned ext = 0; ext < 8; ++ext) {
					for (unsigned field = 0; field < 8;
					     ++field) {
						const uint8_t bytes[] = {
							0xc4,
							uint8_t(0xe1 ^
								(ext << 5)),
							uint8_t(0x78 |
								(ll << 2) |
								spec.prefix),
							uint8_t(opcode),
							uint8_t((field << 3) |
								3),
						};
						const unsigned id =
							decoder.decode(
								bytes,
								sizeof(bytes));
						const cs_insn &insn =
							*decoder.insn;
						const cs_detail &detail =
							*insn.detail;
						const cs_x86 &x86 = detail.x86;
						const cs_x86_op &reg =
							x86.operands[!store];
						const cs_x86_op &mem =
							x86.operands[store];
						const unsigned bank =
							ll ? X86_REG_YMM0 :
							     X86_REG_XMM0;
						const unsigned number =
							field |
							((ext & 4) << 1);
						if (!id || x86.op_count != 2 ||
						    reg.type != X86_OP_REG ||
						    reg.reg != bank + number ||
						    mem.type != X86_OP_MEM ||
						    reg.size != (16u << ll) ||
						    mem.size != (spec.scalar_width ? spec.scalar_width : reg.size) ||
						    detail.groups_count > 4 ||
						    detail.regs_read_count ||
						    detail.regs_write_count ||
						    x86.eflags ||
						    insn.illegal ||
						    insn.is_alias ||
						    insn.usesAliasDetails)
							throw std::runtime_error(
								"unexpected AT&T VEX transfer record");
						Bytes4 groups{}, access{};
						std::copy_n(detail.groups,
							    detail.groups_count,
							    groups.begin());
						access[0] = unsigned(
							x86.operands[0].access);
						access[1] = unsigned(
							x86.operands[1].access);
						const std::string current =
							"{ " +
							decoder.symbol(id) +
							", \"" + insn.mnemonic +
							"\", " +
							std::to_string(
								detail.groups_count) +
							", " + fields(groups) +
							", " + fields(access) +
							", 0 }";
						if (!row.empty() &&
						    row != current)
							throw std::runtime_error(
								"inconsistent AT&T VEX transfer effects");
						row = current;
					}
				}
				std::printf("\t\t\t%s,\n", row.c_str());
			}
			std::puts("\t\t},");
		}
		std::puts("\t},");
	}
	std::puts(
		"};\n\nstatic const uint8_t att_vex_transfer_plans[256][4] = {");
	for (unsigned op = 0; op < 256; ++op) {
		const auto &plan = plans[op];
		if (plan[0] || plan[1] || plan[2] || plan[3])
			std::printf("\t[0x%02x] = { %u, %u, %u, %u },\n", op,
				    unsigned(plan[0]), unsigned(plan[1]),
				    unsigned(plan[2]), unsigned(plan[3]));
	}
	std::puts("};");
}

// Both directions of a two-operand transfer use the same mnemonic, register
// bank and memory width. Keep access in public operand order for each direction.
void emit_vex_sib_transfers(Decoder &decoder)
{
	constexpr uint8_t flags[] = {
		0x78, 0x79, 0xf8, 0xf9, 0x7a, 0x7b, 0x79, 0x7a, 0x78, 0x79,
		0x78, 0x79, 0x78, 0x79,
	};
	constexpr unsigned half_first = 10;
	std::puts("/* Generated by x86_vector_output.cpp --vex-sib-transfers. */");
	std::printf("enum { X86_VEX_SIB_HALF_FIRST = %u };\n", half_first);
	std::puts("static const struct VexSibTransfer vex_sib_transfers[] = {");
	for (unsigned form = 0; form < sizeof(flags); ++form) {
		if (form == 7) {
			std::puts("};");
			std::puts("enum { X86_VEX_SIB_EXTRA_FIRST = 7 };");
			std::puts("static const struct VexSibTransfer vex_extra_sib_transfers[] X86_VEX_EXTRA_TRANSFER_DATA = {");
		}
		const bool mask = form < 4;
		unsigned public_id = 0, reg_size = 0, mem_size = 0, group_count = 0;
		Bytes4 groups{};
		std::array<std::array<unsigned, 2>, 2> accesses{};
		std::string mnemonic, memory;
		for (unsigned store = 0; store < 2; ++store) {
			for (unsigned ext = 0; ext < (mask ? 4u : 8u); ++ext) {
				for (unsigned field = 0; field < 8; ++field) {
					const bool half = form >= half_first;
					const bool merge = half && !store;
					const unsigned src_num = (field << 1) | (ext & 1);
					const uint8_t bytes[] = {
						0xc4, uint8_t(0xe1 ^ (ext << 5)),
						uint8_t(form == 7 && store ? 0x79 :
							flags[form] ^ (merge ? src_num << 3 : 0)),
						uint8_t(half ? (form >= half_first + 2 ? 0x16 : 0x12) | store :
							form == 6 ? 0x6e | (store << 4) :
							form == 7 ? (store ? 0xd6 : 0x7e) :
							(mask ? 0x90 : 0x10) | store),
						uint8_t(4 | (field << 3)), 0x58,
					};
					unsigned id = decoder.decode(bytes, sizeof(bytes));
					const auto &insn = *decoder.insn;
					const cs_detail &detail = *insn.detail;
					const cs_x86 &x = detail.x86;
					const cs_x86_op &reg = x.operands[store], &mem = x.operands[!store + merge];
					const cs_x86_op &src = x.operands[1];
					const unsigned number = field | ((ext & 4) << 1);
					if (!id || x.op_count != 2 + merge || reg.type != X86_OP_REG ||
					    (merge && (src.type != X86_OP_REG ||
					     src.reg != unsigned(X86_REG_XMM0) + src_num ||
					     src.size != reg.size || src.access != mem.access)) ||
					    reg.reg != unsigned(mask ? X86_REG_K0 : X86_REG_XMM0) + number ||
					    mem.type != X86_OP_MEM || detail.groups_count > 4 ||
					    detail.regs_read_count || detail.regs_write_count || x.eflags ||
					    insn.illegal || insn.is_alias || insn.usesAliasDetails)
						throw std::runtime_error("unexpected VEX SIB transfer record");
					const std::string text(insn.op_str);
					auto begin = store ? 0 : text.find(", ") + 2;
					if (merge)
						begin = text.find(", ", begin) + 2;
					const auto bracket = text.find('[', begin);
					if (bracket == std::string::npos || bracket < begin || bracket - begin > 12 ||
					    std::strlen(insn.mnemonic) >= 8)
						throw std::runtime_error("invalid VEX transfer operand prefix");
					const auto prefix = text.substr(begin, bracket - begin + 1);
					Bytes4 current{};
					std::copy_n(detail.groups, detail.groups_count, current.begin());
					if (!public_id) {
						public_id = id;
						reg_size = reg.size;
						mem_size = mem.size;
						mnemonic = insn.mnemonic;
						memory = prefix;
						group_count = detail.groups_count;
						groups = current;
					}
					if (public_id != id || reg_size != reg.size || mem_size != mem.size ||
					    mnemonic != insn.mnemonic || memory != prefix || groups != current ||
					    group_count != detail.groups_count)
						throw std::runtime_error("VEX transfer shape depends on register or direction");
					std::array<unsigned, 2> access{ unsigned(x.operands[0].access), unsigned(x.operands[1].access) };
					if (!ext && !field)
						accesses[store] = access;
					else if (accesses[store] != access)
						throw std::runtime_error("VEX transfer access depends on register");
				}
			}
		}
		std::printf("\t{ %s, \"%s\", \"%s\", %u, %u, %u, %u, %s, { { %u, %u }, { %u, %u } } },\n",
			    decoder.symbol(public_id).c_str(), mnemonic.c_str(),
			    (memory.size() > 12 ? memory.substr(0, 12) : memory).c_str(),
			    unsigned(memory.size()), reg_size, mem_size, group_count, fields(groups).c_str(),
			    accesses[0][0], accesses[0][1], accesses[1][0], accesses[1][1]);
	}
	std::puts("};");
}

void emit_att32_vex2_codecs(Decoder &decoder)
{
	if (cs_option(decoder.handle, CS_OPT_SYNTAX, CS_OPT_SYNTAX_ATT))
		throw std::runtime_error("cannot select AT&T syntax");
	constexpr unsigned opcodes[] = { 0x74, 0x75, 0x76, 0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd,
					 0xde, 0xdf, 0xe8, 0xea, 0xeb, 0xec, 0xed, 0xee, 0xef, 0xf6, 0xe3, 0xf8 };
	std::puts("/* Generated by x86_vector_output.cpp --att32-vex2-codecs. */");
	std::puts("static const struct X86ATT32CodecRow att32_codec_rows[][2] X86_ATT32_CODEC_DATA = {");
	std::puts("\t{ { 0 } },");
	for (unsigned opcode : opcodes) {
		std::puts("\t{");
		for (unsigned wide = 0; wide < 2; ++wide) {
			std::string row;
			for (unsigned memory = 0; memory < 2; ++memory) {
				for (unsigned a = 0; a < 8; ++a) {
					const unsigned b = 7 - a, c = (a + 3) & 7;
					const uint8_t flags = uint8_t((0xf9 | (wide << 2)) ^ (c << 3));
					const uint8_t bytes[] = { 0xc5, flags, uint8_t(opcode),
						uint8_t((memory ? 0 : 0xc0) | (a << 3) | (memory ? 3 : b)) };
					const unsigned id = decoder.decode(bytes, sizeof(bytes));
					if (!id) {
						if (!row.empty() && row != "{ 0 }")
							throw std::runtime_error("inconsistent lane admission");
						row = "{ 0 }";
						continue;
					}
					const auto &insn = *decoder.insn;
					const auto &detail = *insn.detail;
					const auto &x86 = detail.x86;
					const unsigned count = 3;
					const unsigned dst_class = wide ? X86_REG_YMM0 : X86_REG_XMM0;
					const auto &source = x86.operands[0];
					const auto &dest = x86.operands[count - 1];
					if (insn.is_alias || insn.usesAliasDetails || insn.illegal || detail.regs_read_count ||
					    detail.regs_write_count || detail.groups_count > 4 || x86.eflags ||
					    x86.op_count != count || x86.addr_size != 4 || x86.rex || x86.opcode[2] || x86.opcode[3] ||
					    std::memcmp(x86.opcode, bytes, 2) || x86.encoding.modrm_offset != 3 ||
					    (memory ? source.type != X86_OP_MEM || source.mem.base != X86_REG_EBX :
					     source.type != X86_OP_REG || source.reg != dst_class + b) ||
					    dest.type != X86_OP_REG || dest.reg != dst_class + a ||
					    x86.operands[1].type != X86_OP_REG || x86.operands[1].reg != dst_class + c)
						throw std::runtime_error("unexpected canonical PE32 VEX lane record");
					Bytes4 groups{}, sizes{}, access{};
					std::copy_n(detail.groups, detail.groups_count, groups.begin());
					for (unsigned j = 0; j < count; ++j) {
						sizes[j] = x86.operands[j].size;
						access[j] = x86.operands[j].access;
					}
					const std::string entry = "{ " + decoder.symbol(id) + ", \"" + insn.mnemonic +
						"\", " + std::to_string(detail.groups_count) + ", " + fields(groups) +
						", " + fields(sizes) + ", " + fields(access) + " }";
					if (!row.empty() && entry != row)
						throw std::runtime_error("inconsistent PE32 VEX lane record");
					row = entry;
				}
			}
			std::printf("\t\t%s,\n", row.c_str());
		}
		std::puts("\t},");
	}
	std::puts("};\n\nstatic const uint8_t att32_codec_plan[256] X86_ATT32_CODEC_DATA = {");
	for (unsigned i = 0; i < std::size(opcodes); ++i)
		std::printf("\t[0x%02x] = %u,\n", opcodes[i], i + 1);
	std::puts("};");
}

void emit_att32_vex3_lanes(Decoder &decoder, bool intel = false,
			    bool absolute_only = false)
{
	if (cs_option(decoder.handle, CS_OPT_SYNTAX, CS_OPT_SYNTAX_ATT))
		throw std::runtime_error("cannot select AT&T syntax");
	constexpr unsigned opcodes[] = {
		0x38, 0x18, 0x19, 0x58, 0x59, 0x5a, 0x78, 0x79,
		0x20, 0x21, 0x22, 0x23, 0x24, 0x25,
		0x30, 0x31, 0x32, 0x33, 0x34, 0x35,
	};
	constexpr unsigned att_opcodes[] = { 0x38, 0x18, 0x19, 0x58, 0x59, 0x5a, 0x78, 0x79,
					     0x0f, 0x00, 0x3a };
	const unsigned *selected = intel || absolute_only ? opcodes : att_opcodes;
	const unsigned opcode_count = absolute_only ? 3 :
				      intel ? std::size(opcodes) : std::size(att_opcodes);
	if (absolute_only) {
		std::puts("/* Generated by x86_vector_output.cpp --intel32-vex3-absolute. */");
		std::puts("static const struct X86ATT32LaneRow intel32_absolute_rows[3][2] X86_ATT32_LANE_DATA = {");
	} else {
		std::puts(intel ? "/* Generated by x86_vector_output.cpp --intel32-vex3-narrow. */" :
				  "/* Generated by x86_vector_output.cpp --att32-vex3-lanes. */");
		std::puts("static const struct X86ATT32LaneRow att32_lane_rows[][2][2] X86_ATT32_LANE_DATA = {");
		std::puts("\t{ { { 0 } } },");
	}
	for (unsigned row_index = 0; row_index < opcode_count; ++row_index) {
		const unsigned opcode = absolute_only ? 0x1c + row_index : selected[row_index];
		const bool align = !intel && opcode == 0x0f;
		const bool packed = !intel && (opcode == 0x00 || opcode == 0x3a);
		const bool immediate = opcode == 0x38 || align;
		const bool insert = immediate || packed;
		std::puts("\t{");
		for (unsigned wide = 0; wide < 2; ++wide) {
			if (!absolute_only)
				std::puts("\t\t{");
			for (unsigned memory = 0; memory < (absolute_only ? 1u : 2u); ++memory) {
				std::string row;
				for (unsigned a = 0; a < 8; ++a) {
					const unsigned b = 7 - a, c = (a + 3) & 7;
					const unsigned flags = 0x79 | (wide << 2);
					const uint8_t bytes[] = { 0xc4, uint8_t(immediate ? 0xe3 : 0xe2),
						uint8_t(insert ? flags ^ (c << 3) : flags), uint8_t(opcode),
						uint8_t((memory ? 0 : 0xc0) | (a << 3) | (memory ? 3 : b)), 0x80 };
					const unsigned id = decoder.decode(bytes, 5 + immediate);
					if (!id) {
						if (!row.empty() && row != "{ 0 }")
							throw std::runtime_error("inconsistent lane admission");
						row = "{ 0 }";
						continue;
					}
					const auto &insn = *decoder.insn;
					const auto &detail = *insn.detail;
					const auto &x86 = detail.x86;
					const unsigned count = 2 + insert + immediate;
					const unsigned dst_class = wide ? X86_REG_YMM0 : X86_REG_XMM0;
					const auto &source = x86.operands[immediate];
					const auto &dest = x86.operands[count - 1];
					if (insn.is_alias || insn.usesAliasDetails || insn.illegal || detail.regs_read_count ||
					    detail.regs_write_count || detail.groups_count > 4 || x86.eflags ||
					    x86.op_count != count || x86.addr_size != 4 || x86.rex || x86.opcode[3] ||
					    std::memcmp(x86.opcode, bytes, 3) || x86.encoding.modrm_offset != 4 ||
					    (memory ? source.type != X86_OP_MEM || source.mem.base != X86_REG_EBX :
					     source.type != X86_OP_REG || source.reg != (absolute_only || align || packed ? dst_class : X86_REG_XMM0) + b) ||
					    dest.type != X86_OP_REG || dest.reg != dst_class + a ||
					    (immediate && (x86.encoding.imm_offset != 5 || x86.encoding.imm_size != 1 ||
						 x86.operands[0].type != X86_OP_IMM || x86.operands[0].imm != 0x80)) ||
					    (insert && (x86.operands[1 + immediate].type != X86_OP_REG ||
						       x86.operands[1 + immediate].reg != dst_class + c)))
						throw std::runtime_error("unexpected canonical PE32 VEX lane record");
					Bytes4 groups{}, sizes{}, access{};
					std::copy_n(detail.groups, detail.groups_count, groups.begin());
					for (unsigned j = 0; j < count; ++j) {
						sizes[j] = x86.operands[j].size;
						access[j] = x86.operands[j].access;
					}
					const std::string entry = "{ " + decoder.symbol(id) + ", \"" + insn.mnemonic +
						"\", " + std::to_string(detail.groups_count) + ", " + fields(groups) +
						", " + fields(sizes) + ", " + fields(access) + " }";
					if (!row.empty() && entry != row)
						throw std::runtime_error("inconsistent PE32 VEX lane record");
					row = entry;
				}
				std::printf(absolute_only ? "\t\t%s,\n" : "\t\t\t%s,\n", row.c_str());
			}
			if (!absolute_only)
				std::puts("\t\t},");
		}
		std::puts("\t},");
	}
	std::puts("};");
	if (absolute_only)
		return;
	std::puts("\nstatic const uint8_t att32_lane_plan[256] X86_ATT32_LANE_DATA = {");
	for (unsigned i = 1; i < opcode_count; ++i) {
		if (intel || selected[i] != 0x0f)
			std::printf("\t[0x%02x] = %u,\n", selected[i], i + 1);
	}
	std::puts("};");
}

void emit_intel32_vex3_extract(Decoder &decoder)
{
	if (cs_option(decoder.handle, CS_OPT_SYNTAX, CS_OPT_SYNTAX_ATT))
		throw std::runtime_error("cannot select AT&T syntax");
	std::puts("/* Generated by x86_vector_output.cpp --intel32-vex3-extract. */");
	std::puts("static const struct X86ATT32LaneRow intel32_lane_extract[] X86_ATT32_LANE_DATA = {");
	for (unsigned opcode : { 0x19u, 0x39u }) {
		std::string row;
		for (unsigned reg = 0; reg < 8; ++reg) {
			const uint8_t bytes[] = { 0xc4, 0xe3, 0x7d, uint8_t(opcode),
						  uint8_t((reg << 3) | 3), 0x80 };
			const unsigned id = decoder.decode(bytes, sizeof(bytes));
			if (id != (opcode == 0x19 ? X86_INS_VEXTRACTF128 : X86_INS_VEXTRACTI128))
				throw std::runtime_error("unexpected PE32 VEX extract opcode");
			const auto &insn = *decoder.insn;
			const auto &d = *insn.detail;
			const auto &x = d.x86;
			const auto &i = x.operands[0], &src = x.operands[1], &dst = x.operands[2];
			if (insn.is_alias || insn.usesAliasDetails || insn.illegal ||
			    d.regs_read_count || d.regs_write_count || d.groups_count > 4 ||
			    x.eflags || x.op_count != 3 || x.addr_size != 4 || x.rex ||
			    x.opcode[3] || std::memcmp(x.opcode, bytes, 3) ||
			    x.encoding.modrm_offset != 4 || x.encoding.imm_offset != 5 ||
			    x.encoding.imm_size != 1 || i.type != X86_OP_IMM || i.imm != 0x80 ||
			    src.type != X86_OP_REG || src.reg != X86_REG_YMM0 + reg ||
			    dst.type != X86_OP_MEM || dst.mem.base != X86_REG_EBX)
				throw std::runtime_error("unexpected canonical PE32 VEX extract record");
			Bytes4 groups{}, sizes{}, access{};
			std::copy_n(d.groups, d.groups_count, groups.begin());
			for (unsigned j = 0; j < 3; ++j) {
				sizes[j] = x.operands[j].size;
				access[j] = x.operands[j].access;
			}
			const std::string entry = "{ " + decoder.symbol(id) + ", \"" + insn.mnemonic +
				"\", " + std::to_string(d.groups_count) + ", " + fields(groups) +
				", " + fields(sizes) + ", " + fields(access) + " }";
			if (!row.empty() && entry != row)
				throw std::runtime_error("inconsistent PE32 VEX extract record");
			row = entry;
		}
		std::printf("\t%s,\n", row.c_str());
	}
	std::puts("};");
}

// Derive the metadata and verify the complete operand record for the
// unmasked EVEX packed load and store forms with full-vector memory tuples.
void emit_att_evex_broadcast_memory(Decoder &decoder)
{
	if (cs_option(decoder.handle, CS_OPT_SYNTAX, CS_OPT_SYNTAX_ATT))
		throw std::runtime_error("cannot select AT&T syntax");
	constexpr unsigned tuple[] = { 4, 8, 16 };
	std::puts("/* Generated by x86_vector_output.cpp --att-evex-broadcast-memory. */");
	std::puts("static const struct EvexMemoryOutputRow att_evex_broadcast_memory[3][2][3] X86_EVEX_MEMORY_DATA = {");
	for (unsigned op = 0; op < 3; ++op) {
		std::puts("\t{");
		for (unsigned w = 0; w < 2; ++w) {
			std::puts("\t\t{");
			for (unsigned ll = 0; ll < 3; ++ll) {
				std::string row;
				for (unsigned ext = 0; ext < 16; ++ext) {
					for (unsigned reg = 0; reg < 8; ++reg) {
						const uint8_t bytes[] = { 0x62, uint8_t(0xf2 ^ (ext << 4)),
							uint8_t(0x7d | (w << 7)), uint8_t(8 | (ll << 5)),
							uint8_t(0x18 + op), uint8_t(0x43 | (reg << 3)), 1 };
						const unsigned id = decoder.decode(bytes, sizeof(bytes));
						std::string shape = "{ 0 }";
						if (id) {
							const auto &insn = *decoder.insn;
							const auto &d = *insn.detail;
							const auto &x = d.x86;
							constexpr unsigned banks[] = { X86_REG_XMM0, X86_REG_YMM0, X86_REG_ZMM0 };
							const unsigned number = reg | ((ext & 8) != 0 ? 8 : 0) | ((ext & 1) != 0 ? 16 : 0);
							const auto &mem = x.operands[0];
							const auto &dst = x.operands[1];
							if (x.op_count != 2 || mem.type != X86_OP_MEM || mem.size != tuple[op] ||
							    mem.mem.disp != tuple[op] || dst.type != X86_OP_REG ||
							    dst.size != (16u << ll) || dst.reg != banks[ll] + number ||
							    d.groups_count > 4 || d.regs_read_count || d.regs_write_count || x.eflags ||
							    insn.illegal || insn.is_alias || insn.usesAliasDetails)
								throw std::runtime_error("unexpected EVEX broadcast memory record");
							Bytes4 groups{};
							std::copy_n(d.groups, d.groups_count, groups.begin());
							shape = "{ " + decoder.symbol(id) + ", \"" + insn.mnemonic + "\", " +
								std::to_string(d.groups_count) + ", " + fields(groups) +
								", { " + std::to_string(dst.access) + ", " + std::to_string(mem.access) + " } }";
						}
						if (!row.empty() && row != shape)
							throw std::runtime_error("inconsistent EVEX broadcast operand effects");
						row = shape;
					}
				}
				std::printf("\t\t\t%s,\n",row.c_str());
			}
			std::puts("\t\t},");
		}
		std::puts("\t},");
	}
	std::puts("};");
}

// Verify unmasked, unbroadcast full-width three-operand memory forms using the
// canonical decoder. The normal reader remains responsible for indexed forms.
std::string evex_three_memory_row(Decoder &decoder, unsigned opcode, unsigned w,
				unsigned ll, unsigned map)
{
	constexpr unsigned vector_banks[] = { X86_REG_XMM0, X86_REG_YMM0, X86_REG_ZMM0 };
	constexpr x86_reg gpr[] = {
		X86_REG_RAX, X86_REG_RCX, X86_REG_RDX, X86_REG_RBX,
		X86_REG_RSP, X86_REG_RBP, X86_REG_RSI, X86_REG_RDI,
		X86_REG_R8, X86_REG_R9, X86_REG_R10, X86_REG_R11,
		X86_REG_R12, X86_REG_R13, X86_REG_R14, X86_REG_R15,
	};
	std::string row;
	for (unsigned ext = 0; ext < 16; ++ext) {
		for (unsigned number = 0; number < 32; ++number) {
			for (unsigned mod = 0; mod < 3; ++mod) {
				for (unsigned rm = 0; rm < 8; ++rm) {
					if (rm == 4)
						continue;
					const unsigned src = number;
					const unsigned dst = ((number + rm) & 7) |
							     ((ext & 8) ? 8 : 0) |
							     ((ext & 1) ? 16 : 0);
					const bool rip = mod == 0 && rm == 5;
					const unsigned disp_size = rip || mod == 2 ? 4 : mod;
					const unsigned width = 16u << ll;
					const uint8_t raw = uint8_t(number & 1 ? -1 : 3);
					const int32_t displacement = disp_size == 1 ?
					    int(int8_t(raw)) * int(width) : disp_size == 4 ?
					    int(int8_t(raw)) : 0;
					const uint8_t high = raw == 0xff ? 0xff : 0;
					uint8_t bytes[] = {
						0x62, uint8_t((0xf0 | map) ^ (ext << 4)),
						uint8_t((w << 7) | ((~src & 15) << 3) | 4 | (map == 1 ? w : 1)),
						uint8_t((ll << 5) | ((~src & 16) >> 1)), uint8_t(opcode),
						uint8_t((mod << 6) | ((dst & 7) << 3) | rm),
						raw, high, high, high,
					};
					const unsigned id = decoder.decode(bytes, 6 + disp_size);
					if (!id)
						throw std::runtime_error("missing full-width EVEX three-operand memory form");
					const auto &insn = *decoder.insn;
					const auto &detail = *insn.detail;
					const auto &x = detail.x86;
					if (insn.illegal || insn.is_alias || insn.usesAliasDetails ||
					    detail.regs_read_count || detail.regs_write_count ||
					    detail.groups_count > 4 || x.op_count != 3)
						throw std::runtime_error("unexpected EVEX three-operand memory metadata");
					cs_x86 expected{};
					std::memcpy(expected.opcode, bytes, 4);
					expected.rex = uint8_t(0x40 | (w << 3) | (ext >> 1));
					expected.addr_size = 8;
					expected.modrm = bytes[5];
					expected.disp = displacement;
					expected.encoding.modrm_offset = 5;
					if (disp_size) {
						expected.encoding.disp_offset = 6;
						expected.encoding.disp_size = uint8_t(disp_size);
					}
					expected.op_count = 3;
					Bytes4 groups{}, access{};
					std::copy_n(detail.groups, detail.groups_count, groups.begin());
					for (unsigned i = 0; i < 3; ++i) {
						auto &operand = expected.operands[i];
						operand.access = x.operands[i].access;
						operand.size = uint8_t(width);
						access[i] = operand.access;
					}
					auto &out = expected.operands[0];
					out.type = X86_OP_REG;
					out.reg = x86_reg(vector_banks[ll] + dst);
					auto &in = expected.operands[1];
					in.type = X86_OP_REG;
					in.reg = x86_reg(vector_banks[ll] + src);
					auto &mem = expected.operands[2];
					mem.type = X86_OP_MEM;
					mem.mem.base = rip ? X86_REG_RIP : gpr[rm | ((ext & 2) << 2)];
					mem.mem.scale = 1;
					mem.mem.disp = displacement;
					std::string operands = std::string(cs_reg_name(decoder.handle, out.reg)) +
						", " + cs_reg_name(decoder.handle, in.reg) + ", " + "xyz"[ll] +
						"mmword ptr [" + cs_reg_name(decoder.handle, mem.mem.base);
					if (displacement) {
						const unsigned magnitude = displacement < 0 ? -displacement : displacement;
						char amount[16];
						std::snprintf(amount, sizeof(amount), magnitude <= 9 ? "%u" : "0x%x", magnitude);
						operands += displacement < 0 ? " - " : " + ";
						operands += amount;
					}
					operands += ']';
					if (std::memcmp(&expected, &x, sizeof(x)) || operands != insn.op_str)
						throw std::runtime_error("EVEX three-operand memory record differs from the ordinary printer");
					const std::string entry = "{ " + decoder.symbol(id) + ", \"" +
						insn.mnemonic + "\", " + std::to_string(detail.groups_count) +
						", " + fields(groups) + ", " + fields(access) + ", 0 }";
					if (!row.empty() && row != entry)
						throw std::runtime_error("inconsistent EVEX three-operand memory metadata");
					row = entry;
				}
			}
		}
	}
	return row;
}

void emit_evex_fma_memory64(Decoder &decoder)
{
	std::puts("/* Generated by suite/synctools/x86_vector_output.cpp --evex-fma-memory64. */");
	std::puts("static const struct VectorOutputRow evex_fma_memory64[3][4][2][3] = {");
	for (unsigned order = 0; order < 3; ++order) {
		std::puts("\t{");
		for (unsigned op = 0; op < 4; ++op) {
			std::puts("\t\t{");
			for (unsigned w = 0; w < 2; ++w) {
				std::puts("\t\t\t{");
				for (unsigned ll = 0; ll < 3; ++ll) {
					const auto row = evex_three_memory_row(decoder,
						0x98 + 16 * order + 2 * op, w, ll, 2);
					std::printf("\t\t\t\t%s,\n", row.c_str());
				}
				std::puts("\t\t\t},");
			}
			std::puts("\t\t},");
		}
		std::puts("\t},");
	}
	std::puts("};");
}

void emit_evex_packed_fp_memory64(Decoder &decoder)
{
	std::puts("/* Generated by suite/synctools/x86_vector_output.cpp --evex-packed-fp-memory64. */");
	std::puts("static const struct VectorOutputRow evex_packed_fp_memory64[3][2][3] = {");
	for (const auto opcode : { 0x58, 0x59, 0x5c }) {
		std::puts("\t{");
		for (unsigned w = 0; w < 2; ++w) {
			std::puts("\t\t{");
			for (unsigned ll = 0; ll < 3; ++ll) {
				const auto row = evex_three_memory_row(decoder, opcode, w, ll, 1);
				std::printf("\t\t\t%s,\n", row.c_str());
			}
			std::puts("\t\t},");
		}
		std::puts("\t},");
	}
	std::puts("};");
}

void emit_evex_ifma_memory64(Decoder &decoder)
{
	std::puts("/* Generated by suite/synctools/x86_vector_output.cpp --evex-ifma-memory64. */");
	std::puts("static const struct VectorOutputRow evex_ifma_memory64[2] = {");
	for (const unsigned opcode : { 0xb4, 0xb5 }) {
		const auto row = evex_three_memory_row(decoder, opcode, 1, 0, 2);
		for (unsigned ll = 1; ll < 3; ++ll) {
			if (row != evex_three_memory_row(decoder, opcode, 1, ll, 2))
				throw std::runtime_error("IFMA instruction metadata differs by width");
		}
		std::printf("\t%s,\n", row.c_str());
	}
	std::puts("};");
}

/* The scan needs only the canonical public instruction ID and the complete
 * encoding size. This check covers the supported ModR/M and EVEX fields,
 * including SIB addressing and the reserved vvvv/V' on broadcast forms. */
void emit_public_evex_memory(Decoder &decoder)
{
	struct Family {
		unsigned map, opcode, pp, w, min_width;
		bool immediate, reserved_source;
	};
	constexpr Family families[] = {
		{ 1, 0x54, 0, 0, 0, false, false }, { 1, 0x54, 1, 1, 0, false, false },
		{ 1, 0x55, 0, 0, 0, false, false }, { 1, 0x55, 1, 1, 0, false, false },
		{ 1, 0x56, 0, 0, 0, false, false }, { 1, 0x56, 1, 1, 0, false, false },
		{ 1, 0x57, 0, 0, 0, false, false }, { 1, 0x57, 1, 1, 0, false, false },
		{ 1, 0x58, 0, 0, 0, false, false }, { 1, 0x58, 1, 1, 0, false, false },
		{ 1, 0x59, 0, 0, 0, false, false }, { 1, 0x59, 1, 1, 0, false, false },
		{ 1, 0x5c, 0, 0, 0, false, false }, { 1, 0x5c, 1, 1, 0, false, false },
		{ 1, 0xd4, 1, 1, 0, false, false },
		{ 1, 0xdb, 1, 0, 0, false, false }, { 1, 0xdb, 1, 1, 0, false, false },
		{ 1, 0xdf, 1, 0, 0, false, false }, { 1, 0xdf, 1, 1, 0, false, false },
		{ 1, 0xeb, 1, 0, 0, false, false }, { 1, 0xeb, 1, 1, 0, false, false },
		{ 1, 0xef, 1, 0, 0, false, false }, { 1, 0xef, 1, 1, 0, false, false },
		{ 1, 0xfe, 1, 0, 0, false, false },
		{ 2, 0x5a, 1, 0, 1, false, true }, { 2, 0x5a, 1, 1, 1, false, true },
		{ 2, 0x7f, 1, 0, 0, false, false }, { 2, 0x7f, 1, 1, 0, false, false },
		{ 2, 0xb4, 1, 1, 0, false, false }, { 2, 0xb5, 1, 1, 0, false, false },
		{ 3, 0x25, 1, 0, 0, true, false }, { 3, 0x25, 1, 1, 0, true, false },
		{ 3, 0x38, 1, 0, 1, true, false }, { 3, 0x38, 1, 1, 1, true, false },
	};
	using Row = std::array<std::string, 24>;
	std::array<std::array<Row, 256>, 3> plans{};
	for (const auto &form : families) {
		for (unsigned ll = form.min_width; ll < 3; ++ll) {
			unsigned id = 0;
			for (unsigned ext = 0; ext < 16; ++ext) {
				for (unsigned modrm = 0; modrm < 0xc0; ++modrm) {
					const unsigned mod = modrm >> 6, rm = modrm & 7;
					for (const unsigned sib : { 0x00, 0x24, 0x25, 0x9d, 0xfc }) {
						if (rm != 4 && sib != 0)
							continue;
						const bool absolute_tail =
						    !mod && (rm == 5 || (rm == 4 && (sib & 7) == 5));
						const unsigned offset = 6 + (rm == 4);
						const unsigned length = offset +
						    (mod == 2 || absolute_tail ? 4 : mod);
						for (unsigned src = 0; src < (form.reserved_source ? 1u : 32u); ++src) {
							uint8_t bytes[12] = {
								0x62, uint8_t((0xf0 | form.map) ^ (ext << 4)),
								uint8_t((form.w << 7) | ((~src & 15) << 3) | 4 | form.pp),
								uint8_t((ll << 5) | ((~src & 16) >> 1)),
								uint8_t(form.opcode), uint8_t(modrm),
							};
							if (rm == 4)
								bytes[6] = uint8_t(sib);
							bytes[length] = uint8_t(modrm + ext + src + sib);
							const unsigned decoded = decoder.decode(bytes, length + form.immediate);
							if (!id)
								id = decoded;
							if (!decoded || decoded != id || decoder.insn->illegal ||
							    decoder.insn->is_alias || decoder.insn->usesAliasDetails)
								throw std::runtime_error("nonuniform public EVEX memory instruction");
						}
					}
				}
			}
			const unsigned key = (4 * form.w + form.pp) * 3 + ll;
			auto &word = plans[form.map - 1][form.opcode][key];
			word = "(" + decoder.symbol(id) + " << 2) | " +
			       std::to_string(unsigned(form.immediate) | (form.reserved_source << 1));
		}
	}
	std::vector<Row> unique(1);
	std::puts("/* Generated by suite/synctools/x86_vector_output.cpp --public-evex-memory. */");
	std::puts("static const uint8_t public_evex_memory_index[3][256] = {");
	for (const auto &map : plans) {
		std::puts("\t{");
		for (unsigned opcode = 0; opcode < map.size(); ++opcode) {
			auto it = std::find(unique.begin(), unique.end(), map[opcode]);
			const unsigned index = unsigned(it - unique.begin());
			if (index >= 256)
				throw std::runtime_error("EVEX memory index exceeds one byte");
			if (it == unique.end())
				unique.push_back(map[opcode]);
			if (opcode % 16 == 0)
				std::printf("\t\t");
			std::printf("%u,%s", index, opcode % 16 == 15 ? "\n" : " ");
		}
		std::puts("\t},");
	}
	std::puts("};");
	std::puts("static const uint16_t public_evex_memory_rows[][24] = {");
	for (const auto &row : unique) {
		std::puts("\t{");
		for (unsigned i = 0; i < row.size(); ++i) {
			if (i % 4 == 0)
				std::printf("\t\t");
			std::printf("%s,%s", row[i].empty() ? "0" : row[i].c_str(),
				    i % 4 == 3 ? "\n" : " ");
		}
		std::puts("\t},");
	}
	std::puts("};");
}

void emit_evex_memory(Decoder &decoder)
{
	constexpr uint8_t opcodes[][2] = { { 0x6f, 0x7f },
					   { 0x10, 0x11 },
					   { 0x28, 0x29 } };
	// Each form requires the reserved vvvv field and its exact W and pp.
	struct FormPrefix {
		unsigned pair;
		uint8_t prefix;
	};
	constexpr FormPrefix forms[] = {
		{ 0, 0xfd }, { 0, 0xfe }, { 0, 0x7d }, { 0, 0x7e }, { 0, 0x7f },
		{ 0, 0xff }, { 1, 0x7c }, { 1, 0xfd }, { 2, 0x7c }, { 2, 0xfd },
	};
	// Zero in either index denotes an opcode or prefix handled by the general printer.
	std::array<unsigned, 256> opcode_index{};
	std::array<std::array<unsigned, 8>, 4> prefix_index{};
	for (unsigned pair = 0; pair < 3; ++pair)
		for (unsigned store = 0; store < 2; ++store)
			opcode_index[opcodes[pair][store]] =
				2 * (pair + 1) + store;
	for (unsigned i = 0; i < sizeof(forms) / sizeof(forms[0]); ++i) {
		const auto &form = forms[i];
		const auto key = ((form.prefix >> 5) & 4) | (form.prefix & 3);
		prefix_index[form.pair + 1][key] = i + 1;
	}
	std::puts(
		"X86_EVEX_MEMORY_LINKAGE const uint8_t x86_evex_memory_opcodes[256] X86_EVEX_MEMORY_DATA = {");
	for (unsigned i = 0; i < opcode_index.size(); i += 16) {
		std::printf("\t");
		for (unsigned j = 0; j < 16; ++j)
			std::printf("%s%u,", j ? " " : "", opcode_index[i + j]);
		std::putchar('\n');
	}
	std::puts(
		"};\nX86_EVEX_MEMORY_LINKAGE const uint8_t x86_evex_memory_prefixes[][8] X86_EVEX_MEMORY_DATA = {");
	for (const auto &prefixes : prefix_index) {
		std::printf("\t{");
		for (auto plan : prefixes)
			std::printf(" %u,", plan);
		std::puts(" },");
	}
	std::puts("};");
	std::puts(
		"X86_EVEX_MEMORY_LINKAGE const struct EvexMemoryOutputRow x86_evex_memory_rows[][2][3] X86_EVEX_MEMORY_DATA = {");
	for (const auto &form : forms) {
		std::puts("\t{");
		for (unsigned store = 0; store < 2; ++store) {
			std::puts("\t\t{");
			for (unsigned ll = 0; ll < 3; ++ll) {
				uint8_t bytes[] = { 0x62,
						    0xf1,
						    form.prefix,
						    uint8_t(ll << 5 | 8),
						    opcodes[form.pair][store],
						    0x58,
						    1 };
				unsigned id =
					decoder.decode(bytes, sizeof(bytes));
				if (!id)
					throw std::runtime_error(
						"missing EVEX packed move memory form");
				const auto &insn = *decoder.insn;
				const auto &d = *insn.detail;
				if (insn.illegal || insn.is_alias ||
				    insn.usesAliasDetails ||
				    std::strlen(insn.mnemonic) >= 16 ||
				    d.regs_read_count || d.regs_write_count ||
				    d.groups_count > 4)
					throw std::runtime_error(
						"unexpected EVEX packed move metadata");
				cs_x86 x{};
				std::copy_n(bytes, 4, x.opcode);
				x.rex = uint8_t(0x40 | (form.prefix >> 7) << 3);
				x.addr_size = 8;
				x.modrm = bytes[5];
				x.disp = 16 << ll;
				x.encoding.modrm_offset = 5;
				x.encoding.disp_offset = 6;
				x.encoding.disp_size = 1;
				x.op_count = 2;
				const x86_reg bases[] = { X86_REG_XMM0,
							  X86_REG_YMM0,
							  X86_REG_ZMM0 };
				auto &reg = x.operands[store];
				reg.type = X86_OP_REG;
				reg.reg = x86_reg(bases[ll] + 3);
				reg.size = uint8_t(16 << ll);
				reg.access = d.x86.operands[store].access;
				auto &mem = x.operands[!store];
				mem.type = X86_OP_MEM;
				mem.size = reg.size;
				mem.access = d.x86.operands[!store].access;
				mem.mem.base = X86_REG_RAX;
				mem.mem.scale = 1;
				mem.mem.disp = x.disp;
				const std::string name =
					std::string(ll == 2 ? "zmm" :
						    ll == 1 ? "ymm" :
							      "xmm");
				char address[64];
				std::snprintf(address, sizeof(address),
					      "%sword ptr [rax + 0x%x]",
					      name.c_str(), 16 << ll);
				const std::string text =
					store ? std::string(address) + ", " +
							name + "3" :
						name + "3, " + address;
				if (text != insn.op_str ||
				    std::memcmp(&x, &d.x86, sizeof(x)))
					throw std::runtime_error(
						"unexpected EVEX packed move record");
				Bytes4 groups{};
				std::copy_n(d.groups, d.groups_count,
					    groups.begin());
				std::printf(
					"\t\t\t{ %s, \"%s\", %u, %s, { %u, %u } },\n",
					decoder.symbol(id).c_str(),
					insn.mnemonic, unsigned(d.groups_count),
					fields(groups).c_str(),
					unsigned(x.operands[0].access),
					unsigned(x.operands[1].access));
			}
			std::puts("\t\t},");
		}
		std::puts("\t},");
	}
	std::puts("};");
}

// Admit only ordinary 32-bit base-memory records reproduced in full by the
// compact writer. Prefixes, SIB, absolute addresses and exceptional widths keep
// their canonical path.
std::string vex32_memory_record(Decoder &decoder, unsigned opcode, unsigned pp,
				unsigned ll, unsigned dst, unsigned src,
				unsigned base, unsigned mod, int32_t disp)
{
	const unsigned disp_size = mod == 2 ? 4 : mod;
	uint8_t bytes[8] = { 0xc5,
			     uint8_t(0x80 | ((~src & 15) << 3) | ll << 2 | pp),
			     uint8_t(opcode),
			     uint8_t(mod << 6 | dst << 3 | base) };
	for (unsigned i = 0; i < disp_size; ++i)
		bytes[4 + i] = uint8_t(uint32_t(disp) >> (8 * i));
	unsigned id = decoder.decode(bytes, 4 + disp_size);
	if (!id)
		return {};
	const auto &insn = *decoder.insn;
	const auto &d = *insn.detail;
	const auto &actual = d.x86;
	if (insn.illegal || insn.is_alias || insn.usesAliasDetails ||
	    std::strlen(insn.mnemonic) >= 16 || d.regs_read_count ||
	    d.regs_write_count || d.groups_count > 4)
		return {};
	unsigned form;
	if (actual.op_count == 3 && actual.operands[0].type == X86_OP_REG &&
	    actual.operands[1].type == X86_OP_REG &&
	    actual.operands[2].type == X86_OP_MEM)
		form = 0;
	else if (actual.op_count == 2 &&
		 actual.operands[0].type == X86_OP_REG &&
		 actual.operands[1].type == X86_OP_MEM)
		form = 1;
	else if (actual.op_count == 2 &&
		 actual.operands[0].type == X86_OP_MEM &&
		 actual.operands[1].type == X86_OP_REG)
		form = 2;
	else
		return {};
	if (form && src)
		return {};
	const x86_reg gprs[] = { X86_REG_EAX, X86_REG_ECX, X86_REG_EDX,
				 X86_REG_EBX, X86_REG_ESP, X86_REG_EBP,
				 X86_REG_ESI, X86_REG_EDI };
	cs_detail expected{};
	expected.groups_count = d.groups_count;
	std::copy_n(d.groups, d.groups_count, expected.groups);
	auto &x = expected.x86;
	std::memcpy(x.opcode, bytes, 2);
	x.addr_size = 4;
	x.modrm = bytes[3];
	x.encoding.modrm_offset = 3;
	x.disp = disp;
	if (disp_size) {
		x.encoding.disp_offset = 4;
		x.encoding.disp_size = uint8_t(disp_size);
	}
	x.op_count = actual.op_count;
	const unsigned memory = form == 0 ? 2 : form == 1 ? 1 : 0;
	Bytes4 access{}, groups{};
	std::copy_n(d.groups, d.groups_count, groups.begin());
	std::string text;
	for (unsigned i = 0; i < x.op_count; ++i) {
		if (i)
			text += ", ";
		auto &op = x.operands[i];
		op.size = uint8_t(16u << ll);
		op.access = actual.operands[i].access;
		access[i] = unsigned(op.access);
		if (i == memory) {
			op.type = X86_OP_MEM;
			op.mem.base = gprs[base];
			op.mem.scale = 1;
			op.mem.disp = disp;
			text += ll ? "ymmword ptr [" : "xmmword ptr [";
			text += cs_reg_name(decoder.handle, gprs[base]);
			if (disp) {
				const auto magnitude = uint32_t(
					disp < 0 ? -int64_t(disp) : disp);
				char digits[16];
				std::snprintf(digits, sizeof(digits),
					      magnitude <= 9 ? "%u" : "0x%x",
					      magnitude);
				text += disp < 0 ? " - " : " + ";
				text += digits;
			}
			text += ']';
		} else {
			const unsigned number = form == 0 && i == 1 ? src : dst;
			op.type = X86_OP_REG;
			op.reg = x86_reg((ll ? X86_REG_YMM0 : X86_REG_XMM0) +
					 number);
			text += ll ? "ymm" : "xmm";
			text += std::to_string(number);
		}
	}
	if (text != insn.op_str ||
	    std::memcmp(&expected, &d,
			offsetof(cs_detail, x86) + sizeof(cs_x86)))
		return {};
	return "{ " + decoder.symbol(id) + ", \"" + insn.mnemonic + "\", " +
	       std::to_string(d.groups_count) + ", " + fields(groups) + ", " +
	       fields(access) + ", " + std::to_string(form) + " }";
}

// Both VEX2 opcode directions share a public row for register-to-register moves.
void emit_vex32_moves(Decoder &decoder)
{
	std::puts("static const struct VectorOutputRow vex32_move_rows[2] = {");
	for (unsigned pp : { 1u, 2u }) {
		std::string row;
		for (unsigned ll : { 0u, 1u }) {
			for (unsigned opcode : { 0x6fu, 0x7fu }) {
				for (unsigned mr = 0xc0; mr <= 0xff; ++mr) {
					const unsigned reg = (mr >> 3) & 7,
						       rm = mr & 7;
					const uint8_t bytes[] = {
						0xc5,
						uint8_t(0xf8 | ll << 2 | pp),
						uint8_t(opcode), uint8_t(mr)
					};
					const unsigned operands[] = {
						opcode == 0x6f ? reg : rm,
						opcode == 0x6f ? rm : reg
					};
					const auto value =
						checked_vex_registers(
							decoder, bytes, 2, true,
							0, ll, operands, 2,
							false);
					if (value.empty() ||
					    (!row.empty() && row != value))
						throw std::runtime_error(
							"inconsistent i386 VEX2 register move");
					row = value;
				}
			}
		}
		std::printf("\t%s,\n", row.c_str());
	}
	std::puts("};");
}

void emit_intel32_vex2_short_moves(Decoder &decoder)
{
	const struct {
		uint8_t flags, opcode, width;
		unsigned id;
		bool store;
	} rows[] = {
		{ 0xf9, 0x6e, 4, X86_INS_VMOVD, false },
		{ 0xf9, 0x7e, 4, X86_INS_VMOVD, true },
		{ 0xf9, 0xd6, 8, X86_INS_VMOVQ, true },
		{ 0xfa, 0x7e, 8, X86_INS_VMOVQ, false },
	};
	std::puts("/* Generated by x86_vector_output.cpp --intel32-vex2-short-moves. */");
	std::puts("static const struct X86LegacyVectorRow32 intel32_vex2_short_moves[][2] X86_INTEL32_SHORT_MOVE_DATA = {");
	std::puts("\t{ { 0 } },");
	for (const auto &encoding : rows) {
		std::string row;
		const unsigned memory_index = !encoding.store;
		for (unsigned reg = 0; reg < 8; ++reg) {
			const uint8_t bytes[] = { 0xc5, encoding.flags, encoding.opcode,
						  uint8_t((reg << 3) | 3) };
			const unsigned id = decoder.decode(bytes, sizeof(bytes));
			if (id != encoding.id)
				throw std::runtime_error("unexpected VEX2 short move opcode");
			const auto &insn = *decoder.insn;
			const auto &d = *insn.detail;
			const auto &x = d.x86;
			const auto &mem = x.operands[memory_index];
			const auto &vec = x.operands[!memory_index];
			if (insn.is_alias || insn.usesAliasDetails || insn.illegal ||
			    d.regs_read_count || d.regs_write_count || d.groups_count > 4 ||
			    x.eflags || x.op_count != 2 || x.addr_size != 4 || x.rex ||
			    std::memcmp(x.opcode, bytes, 2) || x.opcode[2] || x.opcode[3] ||
			    x.encoding.modrm_offset != 3 ||
			    mem.type != X86_OP_MEM || mem.mem.base != X86_REG_EBX ||
			    mem.size != encoding.width ||
			    mem.access != (encoding.store ? CS_AC_WRITE : CS_AC_READ) ||
			    vec.type != X86_OP_REG || vec.reg != X86_REG_XMM0 + reg ||
			    vec.access != (encoding.store ? CS_AC_READ : CS_AC_WRITE))
				throw std::runtime_error("unexpected canonical VEX2 short move");
			Bytes4 groups{};
			std::copy_n(d.groups, d.groups_count, groups.begin());
			const auto a=x.operands[0], b=x.operands[1];
			const auto pair = [](unsigned first, unsigned second) {
				return "{ " + std::to_string(first) + ", " +
				       std::to_string(second) + ", 0 }";
			};
			const std::string entry = "{ " + decoder.symbol(id) + ", \"" + insn.mnemonic +
				"\", " + std::to_string(d.groups_count) + ", " + fields(groups) +
				", " + pair(a.size,b.size) + ", " + pair(a.access,b.access) +
				", false, " + (encoding.store ? "true" : "false") + " }";
			if (!row.empty() && entry != row)
				throw std::runtime_error("inconsistent VEX2 short move");
			row = entry;
		}
		std::printf("\t{ { 0 }, %s },\n", row.c_str());
	}
	std::puts("};");
}

void emit_vex32_memory()
{
	Decoder decoder(CS_MODE_32);
	std::vector<std::string> rows(1, "{ 0 }");
	unsigned plans[8][256] = {};
	for (unsigned selector = 0; selector < 8; ++selector) {
		const unsigned pp = selector & 3, ll = selector >> 2;
		for (unsigned opcode = 0; opcode < 256; ++opcode) {
			const auto row = vex32_memory_record(
				decoder, opcode, pp, ll, 0, 0, 0, 0, 0);
			if (row.empty())
				continue;
			const unsigned sources =
				decoder.insn->detail->x86.op_count == 3 ? 8 : 1;
			bool uniform = true;
			for (unsigned mod = 0; mod < 3 && uniform; ++mod)
				for (unsigned base = 0; base < 8 && uniform;
				     ++base) {
					if (base == 4 || (!mod && base == 5))
						continue;
					const std::vector<int32_t> disps =
						!mod ?
							std::vector<int32_t>{
								0
							} :
						mod == 1 ?
							std::vector<int32_t>{
								0, 9, -1, -128,
								127
							} :
							std::vector<int32_t>{
								0,
								9,
								-1,
								0x12345678,
								INT32_MIN,
								INT32_MAX
							};
					for (unsigned dst = 0;
					     dst < 8 && uniform; ++dst)
						for (unsigned src = 0;
						     src < sources && uniform;
						     ++src)
							for (int32_t disp :
							     disps)
								if (vex32_memory_record(
									    decoder,
									    opcode,
									    pp,
									    ll,
									    dst,
									    src,
									    base,
									    mod,
									    disp) !=
								    row) {
									uniform =
										false;
									break;
								}
				}
			if (!uniform)
				continue;
			auto pos = std::find(rows.begin(), rows.end(), row);
			if (pos == rows.end()) {
				plans[selector][opcode] = unsigned(rows.size());
				rows.push_back(row);
			} else
				plans[selector][opcode] =
					unsigned(pos - rows.begin());
		}
	}
	for (unsigned opcode : { 0x6fu, 0x7fu, 0xf5u, 0xfeu })
		if (!plans[5][opcode])
			throw std::runtime_error(
				"missing canonical VEX32 memory plan");
	std::puts(
		"/* Generated by suite/synctools/x86_vector_output.cpp --vex32-memory. */");
	std::puts("#ifdef X86_VEX32_REGISTER_MOVES");
	emit_vex32_moves(decoder);
	std::puts("#else");
	std::puts(
		"struct Vex32MemoryRow {\n\tuint16_t id;\n\tchar mnemonic[16];\n\tuint8_t group_count, groups[4], access[4], form;\n};\nstatic const struct Vex32MemoryRow vex32_memory_rows[] = {");
	for (const auto &row : rows)
		std::printf("\t%s,\n", row.c_str());
	std::puts("};");
	std::printf("static const %s vex32_memory_plans[8][256] = {\n",
		    rows.size() <= 256 ? "uint8_t" : "uint16_t");
	for (const auto &block : plans) {
		std::puts("\t{");
		for (unsigned i = 0; i < 256; i += 16) {
			std::printf("\t\t");
			for (unsigned j = 0; j < 16; ++j)
				std::printf("%u,%s", block[i + j],
					    j == 15 ? "" : " ");
			std::puts("");
		}
		std::puts("\t},");
	}
	std::puts("};");
	const x86_reg gprs[] = { X86_REG_EAX, X86_REG_ECX, X86_REG_EDX,
				 X86_REG_EBX, X86_REG_ESP, X86_REG_EBP,
				 X86_REG_ESI, X86_REG_EDI };
	std::puts(
		"static const struct X86SimpleRegister vex32_base_registers[] = {");
	for (auto reg : gprs) {
		const char *name = cs_reg_name(decoder.handle, reg);
		if (!name || std::strlen(name) != 3)
			throw std::runtime_error(
				"unexpected canonical base register name");
		std::printf("\t{ %u, 3, \"%s\" },\n", unsigned(reg), name);
	}
	std::puts("};");
	std::fprintf(stderr, "%zu VEX32 memory rows; %llu full-record probes\n",
		     rows.size() - 1,
		     static_cast<unsigned long long>(decoder.probes));
	std::puts("#endif");
}

enum class EvexRegisterOrder { Three, Pair, ReversePair, Rounded };

struct EvexRegisterRecord {
	unsigned id = 0;
	std::string mnemonic;
	Bytes4 groups{}, access{};
	unsigned group_count = 0;
};

bool observe_evex_registers(Decoder &decoder, unsigned map, unsigned opcode,
			    unsigned pp, unsigned w, unsigned rc, unsigned dst,
			    unsigned src, unsigned rm, EvexRegisterOrder order,
			    EvexRegisterRecord &row, int immediate = -1)
{
	const bool rounded = order == EvexRegisterOrder::Rounded;
	const bool pair = order == EvexRegisterOrder::Pair ||
			  order == EvexRegisterOrder::ReversePair;
	const unsigned count = pair ? 2 : 3;
	const unsigned ll = rounded ? 2 : rc;
	const uint8_t code[] = {
		0x62,
		uint8_t(map | ((dst & 8) ? 0 : 0x80) | ((rm & 16) ? 0 : 0x40) |
			((rm & 8) ? 0 : 0x20) | (~dst & 16)),
		uint8_t((w << 7) | ((~src & 15) << 3) | 4 | pp),
		uint8_t((rc << 5) | (rounded ? 0x10 : 0) |
			((src & 16) ? 0 : 8)),
		uint8_t(opcode),
		uint8_t(0xc0 | ((dst & 7) << 3) | (rm & 7)),
		uint8_t(immediate)
	};
	const unsigned id = decoder.decode(code, 6 + (immediate >= 0));
	if (!id)
		return false;
	const cs_insn &insn = *decoder.insn;
	const cs_detail &detail = *insn.detail;
	if (insn.illegal || insn.is_alias || insn.usesAliasDetails ||
	    std::strlen(insn.mnemonic) >= 16 || detail.groups_count > 4)
		return false;
	if (!row.id) {
		row.id = id;
		row.mnemonic = insn.mnemonic;
		row.group_count = detail.groups_count;
		std::copy_n(detail.groups, row.group_count, row.groups.begin());
		for (unsigned n = 0; n < count + (immediate >= 0); ++n)
			row.access[n] = detail.x86.operands[n].access;
	}
	const char *const endings[] = { ", {rn-sae}", ", {rd-sae}",
					", {ru-sae}", ", {rz-sae}" };
	const x86_avx_rm modes[] = { X86_AVX_RM_RN, X86_AVX_RM_RD,
				     X86_AVX_RM_RU, X86_AVX_RM_RZ };
	const bool reverse = order == EvexRegisterOrder::ReversePair;
	const unsigned numbers[] = { reverse ? rm : dst,
				     pair ? (reverse ? dst : rm) : src, rm };
	const char *const names[] = { "xmm", "ymm", "zmm" };
	const char *name = names[ll];
	char text[64];
	if (pair)
		std::snprintf(text, sizeof(text), "%s%u, %s%u", name,
			      numbers[0], name, numbers[1]);
	else
		std::snprintf(text, sizeof(text), "%s%u, %s%u, %s%u%s", name,
			      dst, name, src, name, rm,
			      rounded ? endings[rc] : "");
	if (immediate >= 0) {
		const size_t pos = std::strlen(text);
		std::snprintf(text + pos, sizeof(text) - pos,
			      immediate <= 9 ? ", %u" : ", 0x%x",
			      unsigned(immediate));
	}
	if (row.id != id || row.mnemonic != insn.mnemonic ||
	    std::strcmp(text, insn.op_str))
		return false;
	cs_detail expected{};
	expected.groups_count = uint8_t(row.group_count);
	std::copy_n(row.groups.begin(), row.group_count, expected.groups);
	cs_x86 &x = expected.x86;
	std::memcpy(x.opcode, code, 4);
	x.modrm = code[5];
	x.rex = uint8_t(0x40 | (w << 3) | ((~unsigned(code[1]) >> 5) & 7));
	x.addr_size = 8;
	if (rounded) {
		x.avx_sae = true;
		x.avx_rm = modes[rc];
	}
	x.encoding.modrm_offset = 5;
	x.op_count = uint8_t(count + (immediate >= 0));
	if (immediate >= 0) {
		x.encoding.imm_offset = 6;
		x.encoding.imm_size = 1;
		auto &op = x.operands[count];
		op.type = X86_OP_IMM;
		op.imm = immediate;
		op.size = 1;
		op.access = cs_ac_type(row.access[count]);
	}
	const x86_reg bases[] = { X86_REG_XMM0, X86_REG_YMM0, X86_REG_ZMM0 };
	for (unsigned n = 0; n < count; ++n) {
		auto &op = x.operands[n];
		op.type = X86_OP_REG;
		op.size = uint8_t(16u << ll);
		op.reg = x86_reg(bases[ll] + numbers[n]);
		op.access = cs_ac_type(row.access[n]);
	}
	return std::memcmp(&expected, &detail,
			   offsetof(cs_detail, x86) + sizeof(cs_x86)) == 0;
}

void emit_plain_evex_registers(Decoder &decoder)
{
	using Prefix = std::array<unsigned, 24>;
	std::array<std::array<unsigned, 256>, 3> plans{};
	std::vector<Prefix> prefixes(1);
	std::vector<std::string> rows;
	for (unsigned map = 1; map <= plans.size(); ++map) {
		for (unsigned opcode = 0; opcode < 256; ++opcode) {
			Prefix prefix{};
			for (unsigned key = 0; key < prefix.size(); ++key) {
				const unsigned w = key / 12, pp = key / 3 % 4,
					       ll = key % 3;
				for (auto order :
				     { EvexRegisterOrder::Three,
				       EvexRegisterOrder::Pair,
				       EvexRegisterOrder::ReversePair }) {
					EvexRegisterRecord row;
					const bool three =
						order ==
						EvexRegisterOrder::Three;
					auto observe = [&](unsigned dst,
							   unsigned src,
							   unsigned rm,
							   int value) {
						return observe_evex_registers(
							decoder, map, opcode,
							pp, w, ll, dst, src, rm,
							order, row, value);
					};
					bool immediate = false;
					if (!observe(3, three ? 2 : 0, 1, -1)) {
						if (map != 3 &&
						    !(map == 1 && opcode == 0xc6))
							continue;
						row = {};
						if (!observe(3, three ? 2 : 0,
							     1, 0x5a))
							continue;
						immediate = true;
					}
					// For a register pair vvvv and V' are reserved. All other
					// allowed EVEX bits enumerate the architectural registers.
					bool uniform = true;
					// An imm8 can change the printed mnemonic or public ID.
					// Check every value before accepting this operand form.
					if (immediate) {
						for (int value = 0;
						     value <= 255 && uniform;
						     ++value)
							uniform =
								observe(3,
									three ? 2 :
										0,
									1,
									value) &&
								observe(28,
									three ? 31 :
										0,
									17,
									value);
					}
					for (unsigned dst = 0;
					     dst < 32 && uniform; ++dst)
						for (unsigned src = 0;
						     src < (three ? 32u : 1u) &&
						     uniform;
						     ++src)
							for (unsigned rm = 0;
							     rm < 32 && uniform;
							     ++rm) {
								const int value =
									immediate ?
										int((dst * 37 +
										     src * 11 +
										     rm) &
										    255) :
										-1;
								uniform = observe(
									dst,
									src, rm,
									value);
							}
					if (!uniform)
						continue;
					const char *tag =
						three ? "EVEX_REGISTERS_THREE" :
						order == EvexRegisterOrder::Pair ?
							"EVEX_REGISTERS_PAIR" :
							"EVEX_REGISTERS_REVERSED";
					const std::string value =
						"{ { " +
						decoder.symbol(row.id) +
						", \"" + row.mnemonic + "\", " +
						std::to_string(
							row.group_count) +
						", " + fields(row.groups) +
						", " + fields(row.access) +
						", " +
						std::to_string(immediate) +
						" }, " + tag + " }";
					const auto i = std::find(rows.begin(),
								 rows.end(),
								 value);
					prefix[key] =
						unsigned(i - rows.begin()) + 1;
					if (i == rows.end())
						rows.push_back(value);
					break;
				}
			}
			const auto i = std::find(prefixes.begin(),
						 prefixes.end(), prefix);
			plans[map - 1][opcode] = unsigned(i - prefixes.begin());
			if (i == prefixes.end())
				prefixes.push_back(prefix);
		}
	}
	if (rows.empty() || rows.size() > UINT16_MAX ||
	    prefixes.size() > UINT16_MAX || !plans[0][0x28] ||
	    !plans[0][0x58] || !plans[1][0xa8])
		throw std::runtime_error(
			"missing ordinary EVEX register plans");
	std::puts(
		"/* Generated by suite/synctools/x86_vector_output.cpp --plain-evex-registers. */");
	std::puts(
		"static const struct EvexRegisterOutput plain_evex_rows[] = {");
	for (const auto &v : rows)
		std::printf("\t%s,\n", v.c_str());
	std::printf("};\nstatic const %s plain_evex_opcodes[3][256] = {\n",
		    prefixes.size() <= 256 ? "uint8_t" : "uint16_t");
	for (const auto &map : plans) {
		std::puts("\t{");
		for (unsigned i = 0; i < map.size(); i += 16) {
			std::printf("\t\t");
			for (unsigned j = 0; j < 16; ++j)
				std::printf("%u,%s", map[i + j],
					    j == 15 ? "" : " ");
			std::puts("");
		}
		std::puts("\t},");
	}
	std::puts("};\nstatic const uint16_t plain_evex_prefixes[][24] = {");
	for (const auto &prefix : prefixes) {
		std::printf("\t{");
		for (auto k : prefix)
			std::printf(" %u,", k);
		std::puts(" },");
	}
	std::puts("};");
	std::fprintf(
		stderr,
		"%zu EVEX rows and %zu prefix plans from %llu canonical observations\n",
		rows.size(), prefixes.size() - 1,
		static_cast<unsigned long long>(decoder.probes));
}

/* A register row is reusable for a memory operand only when the canonical
 * memory operands, text, access, groups and all other x86 fields agree. */
bool matches_vector_memory_record(const cs_insn &insn, const uint8_t *code,
			unsigned prefix, unsigned ll, unsigned dst,
			unsigned src, unsigned rex, int32_t displacement,
			const char *suffix, const EvexRegisterRecord &row,
			x86_reg base, const char *base_name, unsigned disp_size)
{
	const char *const names[] = { "xmm", "ymm", "zmm" };
	char text[80];
	std::snprintf(text, sizeof(text), "%s%u, %s%u, %sword ptr [%s%s]",
		      names[ll], dst, names[ll], src, names[ll], base_name, suffix);
	if (insn.illegal || insn.is_alias || insn.usesAliasDetails ||
	    row.mnemonic != insn.mnemonic || std::strcmp(insn.op_str, text))
		return false;
	cs_detail expected{};
	expected.groups_count = uint8_t(row.group_count);
	std::copy_n(row.groups.begin(), row.group_count, expected.groups);
	auto &x = expected.x86;
	std::memcpy(x.opcode, code, prefix);
	x.rex = uint8_t(rex);
	x.addr_size = 8;
	x.modrm = code[prefix + 1];
	x.encoding.modrm_offset = uint8_t(prefix + 1);
	x.encoding.disp_offset = disp_size ? uint8_t(prefix + 2) : 0;
	x.encoding.disp_size = uint8_t(disp_size);
	x.disp = displacement;
	x.op_count = 3;
	const x86_reg bases[] = { X86_REG_XMM0, X86_REG_YMM0, X86_REG_ZMM0 };
	for (unsigned n = 0; n != 3; ++n) {
		auto &op = x.operands[n];
		op.size = uint8_t(16u << ll);
		op.access = cs_ac_type(row.access[n]);
		if (n == 2) {
			op.type = X86_OP_MEM;
			op.mem.base = base;
			op.mem.scale = 1;
			op.mem.disp = displacement;
		} else {
			op.type = X86_OP_REG;
			op.reg = x86_reg(bases[ll] + (n ? src : dst));
		}
	}
	return std::memcmp(&expected, insn.detail,
			   offsetof(cs_detail, x86) + sizeof(cs_x86)) == 0;
}

bool observe_evex_rip(Decoder &decoder, unsigned map, unsigned opcode,
		      unsigned pp, unsigned w, unsigned ll, unsigned dst,
		      unsigned src, unsigned xb, int32_t displacement,
		      const char *suffix, const EvexRegisterRecord &row)
{
	const uint32_t disp = uint32_t(displacement);
	const uint8_t code[] = {
		0x62,
		uint8_t(map | ((dst & 8) ? 0 : 0x80) | (xb << 5) | (~dst & 16)),
		uint8_t((w << 7) | ((~src & 15) << 3) | 4 | pp),
		uint8_t((ll << 5) | ((src & 16) ? 0 : 8)),
		uint8_t(opcode),
		uint8_t(((dst & 7) << 3) | 5),
		uint8_t(disp),
		uint8_t(disp >> 8),
		uint8_t(disp >> 16),
		uint8_t(disp >> 24)
	};
	if (decoder.decode(code, sizeof(code)) != row.id)
		return false;
	return matches_vector_memory_record(*decoder.insn, code, 4, ll, dst, src,
			  0x40 | (w << 3) | ((~unsigned(code[1]) >> 5) & 7),
			  displacement, suffix, row, X86_REG_RIP, "rip", 4);
}

// Only reuse the existing register row if every encoded register and prefix
// bit gives the same public metadata for the decoded memory operand.
std::string vex_base_memory_row(Decoder &decoder, unsigned map, unsigned opcode,
			unsigned w, unsigned ll, unsigned dst, unsigned src,
			unsigned xb, bool short_prefix, int32_t displacement,
			const char *suffix, unsigned address = 5, unsigned pp = 1)
{
	const unsigned prefix = short_prefix ? 2 : 3;
	const unsigned rxb = ((dst >> 3) << 2) | xb;
	const uint32_t disp = uint32_t(displacement);
	uint8_t code[9];
	code[0] = short_prefix ? 0xc5 : 0xc4;
	code[1] = uint8_t(((~rxb & 7) << 5) | map);
	code[prefix - 1] = uint8_t((short_prefix ? ((~rxb & 4) << 5) : w << 7) |
				   ((~src & 15) << 3) | (ll << 2) | pp);
	code[prefix] = uint8_t(opcode);
	const unsigned mod = address >> 6, rm = address & 7;
	const bool rip = mod == 0 && rm == 5;
	const unsigned disp_size = rip || mod == 2 ? 4 : mod;
	const x86_reg bases[] = {
		X86_REG_RAX, X86_REG_RCX, X86_REG_RDX, X86_REG_RBX,
		X86_REG_RSP, X86_REG_RBP, X86_REG_RSI, X86_REG_RDI,
		X86_REG_R8, X86_REG_R9, X86_REG_R10, X86_REG_R11,
		X86_REG_R12, X86_REG_R13, X86_REG_R14, X86_REG_R15,
	};
	const x86_reg base = rip ? X86_REG_RIP : bases[rm | ((xb & 1) << 3)];
	code[prefix + 1] = uint8_t(((dst & 7) << 3) | address);
	for (unsigned n = 0; n < disp_size; ++n)
		code[prefix + 2 + n] = uint8_t(disp >> (8 * n));
	const unsigned id = decoder.decode(code, prefix + 2 + disp_size);
	if (!id)
		return {};
	const auto &insn = *decoder.insn;
	const auto &detail = *insn.detail;
	if (detail.groups_count > 4 || std::strlen(insn.mnemonic) >= 16 ||
	    detail.x86.op_count != 3)
		return {};
	EvexRegisterRecord row;
	row.id = id;
	row.mnemonic = insn.mnemonic;
	row.group_count = detail.groups_count;
	std::copy_n(detail.groups, row.group_count, row.groups.begin());
	for (unsigned n = 0; n < 3; ++n)
		row.access[n] = detail.x86.operands[n].access;
	if (!matches_vector_memory_record(insn, code, prefix, ll, dst, src,
				0x40 | (w << 3) | rxb, displacement, suffix,
				row, base, cs_reg_name(decoder.handle, base), disp_size))
		return {};
	return "{ " + decoder.symbol(id) + ", \"" + row.mnemonic + "\", " +
	       std::to_string(row.group_count) + ", " + fields(row.groups) +
	       ", " + fields(row.access) + ", 0 }";
}

void emit_vex_plain_float_memory(Decoder &decoder)
{
	std::puts("#ifdef X86_PLAIN_VEX_FLOAT_MEMORY");
	std::puts("static const struct VectorOutputRow vex_plain_float_memory[12]");
	std::puts("\t__attribute__((section(\".cs_x86_vex_extra_transfer_data\"))) = {");
	for (unsigned opcode = 0x54; opcode <= 0x5f; ++opcode) {
		// 5A and 5B are conversion forms, with operand widths or
		// reserved fields that differ from three packed-float operands.
		if (opcode == 0x5a || opcode == 0x5b) {
			std::puts("\t{ 0 },");
			continue;
		}
		const auto row = vex_base_memory_row(decoder, 1, opcode, 0, 0,
						    9, 13, 0, true, 0, "", 5, 0);
		if (row.empty())
			throw std::runtime_error("missing plain VEX packed-float row");
		for (unsigned w = 0; w < 2; ++w)
			for (unsigned l = 0; l < 2; ++l)
				for (unsigned mod = 0; mod < 3; ++mod)
					for (unsigned rm = 0; rm < 8; ++rm) {
						if (rm == 4)
							continue;
						const unsigned address = (mod << 6) | rm;
						const int32_t disp = mod == 2 || (!mod && rm == 5) ?
								     0x1234 : mod ? -9 : 0;
						const char *suffix = disp == 0x1234 ? " + 0x1234" :
								     disp != 0 ? " - 9" : "";
						if (vex_base_memory_row(decoder, 1, opcode, w, l, 9,
							    13, 1, false, disp, suffix, address, 0) != row ||
						    (!w && vex_base_memory_row(decoder, 1, opcode, 0, l, 15,
							    8, 0, true, disp, suffix, address, 0) != row))
							throw std::runtime_error("nonuniform plain VEX packed-float row");
					}
		std::printf("\t%s,\n", row.c_str());
	}
	std::puts("};\n#endif");
}

void emit_vex_base_memory(Decoder &decoder)
{
	std::vector<std::string> rows;
	std::vector<Bytes4> widths(1);
	std::array<std::array<unsigned, 256>, 3> plans{};
	unsigned admitted = 0;
	for (unsigned map = 1; map <= plans.size(); ++map) {
		for (unsigned opcode = 0; opcode < 256; ++opcode) {
			Bytes4 by_width{};
			for (unsigned wl = 0; wl < 4; ++wl) {
				const unsigned w = wl >> 1, ll = wl & 1;
				const auto row = vex_register_row(
					decoder, map, opcode, w, ll, 0, 3, 2, 1,
					false, false, 0);
				if (row.empty())
					continue;
				const auto same = [&](unsigned dst,
						      unsigned src, unsigned xb,
						      int32_t disp,
						      const char *suffix) {
					if (vex_base_memory_row(decoder, map, opcode, w,
							ll, dst, src, xb, false,
							disp, suffix) != row)
						return false;
					return map != 1 || w || xb ||
					       vex_base_memory_row(decoder, map, opcode,
							   0, ll, dst, src, 0,
							   true, disp,
							   suffix) == row;
				};
				if (!same(3, 2, 0, 0, "") ||
				    !same(15, 8, 0, -9, " - 9") ||
				    !same(8, 15, 0, 10, " + 0xa") ||
				    !same(0, 1, 0, INT32_MIN,
					  " - 0x80000000") ||
				    !same(9, 0, 0, INT32_MAX, " + 0x7fffffff"))
					continue;
				bool uniform = true;
				for (unsigned dst = 0; dst < 16 && uniform;
				     ++dst)
					for (unsigned src = 0;
					     src < 16 && uniform; ++src)
						for (unsigned xb = 0;
						     xb < 4 && uniform; ++xb)
							uniform = same(
								dst, src, xb,
								0x1234,
								" + 0x1234");
				// Base-only forms use the same row for each ModR/M
				// displacement width and each encodable base register.
				for (unsigned mod = 0; mod < 3 && uniform; ++mod)
					for (unsigned reg = 0; reg < 16 && uniform; ++reg) {
						if ((reg & 7) == 4 || (!mod && (reg & 7) == 5))
							continue;
						const unsigned address = (mod << 6) | (reg & 7);
						const int32_t disp = mod == 2 ? 0x1234 : mod ? -9 : 0;
						const char *suffix = mod == 2 ? " + 0x1234" : mod ? " - 9" : "";
						const auto matches = [&](bool short_vex) {
							return vex_base_memory_row(decoder, map, opcode,
								w, ll, 9, 13, reg >> 3, short_vex,
								disp, suffix, address) == row;
						};
						uniform = matches(false) &&
							(map != 1 || w || reg >= 8 || matches(true));
					}
				if (!uniform)
					continue;
				const auto it = std::find(rows.begin(),
							  rows.end(), row);
				const unsigned index =
					unsigned(it - rows.begin()) + 1;
				if (index > UINT16_MAX)
					throw std::runtime_error(
						"too many VEX memory rows");
				if (it == rows.end())
					rows.push_back(row);
				by_width[wl] = index;
				++admitted;
			}
			const auto it = std::find(widths.begin(), widths.end(),
						  by_width);
			const unsigned plan = unsigned(it - widths.begin());
			if (plan > UINT8_MAX)
				throw std::runtime_error(
					"too many VEX memory plans");
			if (it == widths.end())
				widths.push_back(by_width);
			plans[map - 1][opcode] = plan;
		}
	}
	if (!plans[0][0xfe] || !plans[1][0xa8])
		throw std::runtime_error("missing VEX integer or FMA memory form");
	std::puts("/* Generated by suite/synctools/x86_vector_output.cpp --vex-base-memory. */");
	print_vex_tables("vex_base", rows, widths, plans);
	/* Opcode 28 is a two-operand load and has no arithmetic fallback. */
	if (plans[0][0x28])
		throw std::runtime_error("overlapping VEX aligned-load memory plan");
	emit_vex_indexed(decoder, true);
	emit_vex_plain_float_memory(decoder);
	std::fprintf(stderr, "%u VEX memory forms, %zu rows and %zu prefix plans\n",
		     admitted, rows.size(), widths.size() - 1);
}

void emit_evex_rip_memory(Decoder &decoder)
{
	std::array<std::array<uint32_t, 256>, 3> masks{};
	unsigned forms = 0;
	for (unsigned map = 1; map <= masks.size(); ++map) {
		for (unsigned opcode = 0; opcode < 256; ++opcode) {
			for (unsigned key = 0; key < 24; ++key) {
				const unsigned w = key / 12, pp = key / 3 % 4,
					       ll = key % 3;
				EvexRegisterRecord row;
				if (!observe_evex_registers(
					    decoder, map, opcode, pp, w, ll, 3,
					    2, 1, EvexRegisterOrder::Three,
					    row))
					continue;
				auto same = [&](unsigned dst, unsigned src,
						unsigned xb, int32_t disp,
						const char *suffix) {
					return observe_evex_rip(decoder, map,
								opcode, pp, w,
								ll, dst, src,
								xb, disp,
								suffix, row);
				};
				if (!same(3, 2, 3, 0, "") ||
				    !same(31, 17, 0, -9, " - 9") ||
				    !same(11, 30, 2, 10, " + 0xa") ||
				    !same(16, 0, 1, INT32_MIN,
					  " - 0x80000000") ||
				    !same(0, 31, 3, INT32_MAX, " + 0x7fffffff"))
					continue;
				bool uniform = true;
				for (unsigned dst = 0; dst < 32 && uniform;
				     ++dst)
					for (unsigned src = 0;
					     src < 32 && uniform; ++src)
						for (unsigned xb = 0;
						     xb < 4 && uniform; ++xb)
							uniform = same(
								dst, src, xb,
								0x1234,
								" + 0x1234");
				if (uniform) {
					masks[map - 1][opcode] |= uint32_t(1)
								  << key;
					++forms;
				}
			}
		}
	}
	if (!masks[0][0xfe] || !masks[1][0xa8])
		throw std::runtime_error(
			"missing RIP-relative EVEX integer or floating-point rows");
	std::puts(
		"/* Generated by suite/synctools/x86_vector_output.cpp --evex-rip-memory. */");
	std::puts("static const uint32_t evex_rip_forms[3][256] = {");
	for (const auto &map : masks) {
		std::puts("\t{");
		for (unsigned i = 0; i < map.size(); i += 8) {
			std::printf("\t\t");
			for (unsigned j = 0; j < 8; ++j)
				std::printf("0x%06xu,%s", unsigned(map[i + j]),
					    j == 7 ? "" : " ");
			std::puts("");
		}
		std::puts("\t},");
	}
	std::puts("};");
	std::fprintf(
		stderr,
		"%u RIP-relative EVEX forms from %llu canonical observations\n",
		forms, static_cast<unsigned long long>(decoder.probes));
}

void emit_rounded_vectors(Decoder &decoder)
{
	using PrefixRow = std::array<unsigned, 8>;
	std::array<std::array<unsigned, 256>, 3> plans{};
	std::vector<PrefixRow> prefixes(1);
	std::vector<std::string> rows;
	std::vector<unsigned> public_ids;
	for (unsigned map = 1; map <= plans.size(); ++map) {
		for (unsigned opcode = 0; opcode < 256; ++opcode) {
			PrefixRow prefix{};
			for (unsigned key = 0; key < prefix.size(); ++key) {
				EvexRegisterRecord row;
				auto same = [&](unsigned rc, unsigned dst,
						unsigned src, unsigned rm) {
					return observe_evex_registers(decoder, map,
							       opcode, key & 3,
							       key >> 2, rc,
							       dst, src, rm,
							       EvexRegisterOrder::Rounded, row);
				};
				if (!same(0, 3, 2, 1))
					continue;
				bool uniform = true;
				for (unsigned rc = 0; rc < 4 && uniform; ++rc)
					for (unsigned n = 0;
					     n < 32768 && uniform; ++n)
						uniform = same(rc, n >> 10,
							       (n >> 5) & 31,
							       n & 31);
				if (!uniform)
					continue;
				const std::string value =
					"{ " + decoder.symbol(row.id) + ", \"" +
					row.mnemonic + "\", " +
					std::to_string(row.group_count) + ", " +
					fields(row.groups) + ", " +
					fields(row.access) + ", 0 }";
				const auto i = std::find(rows.begin(),
							 rows.end(), value);
				const unsigned idx =
					unsigned(i - rows.begin()) + 1;
				if (i == rows.end()) {
					rows.push_back(value);
					public_ids.push_back(row.id);
				}
				prefix[key] = idx;
			}
			const auto i = std::find(prefixes.begin(),
						 prefixes.end(), prefix);
			const unsigned idx = unsigned(i - prefixes.begin());
			if (i == prefixes.end())
				prefixes.push_back(prefix);
			plans[map - 1][opcode] = idx;
		}
	}
	if (!plans[0][0x58] || !plans[1][0xa8] || prefixes.size() > 256 ||
	    rows.size() > UINT8_MAX)
		throw std::runtime_error("invalid rounded EVEX register plans");
	std::puts("#ifdef X86_ROUNDED_SCAN_IDS\nstatic const uint16_t evex_rounded_ids[] = {\n\t0,");
	for (unsigned id : public_ids) {
		if (id > UINT16_MAX)
			throw std::runtime_error("rounded register public ID exceeds uint16_t");
		std::printf("\t%s,\n", decoder.symbol(id).c_str());
	}
	std::puts("};\n#else");
	std::puts(
		"static const struct VectorOutputRow evex_rounded_rows[] = {\n\t{ 0 },");
	for (const auto &row : rows)
		std::printf("\t%s,\n", row.c_str());
	std::puts("};\n#endif\nstatic const uint8_t evex_rounded_prefixes[][8] = {");
	for (const auto &p : prefixes) {
		std::printf("\t{");
		for (const auto v : p)
			std::printf(" %u,", v);
		std::puts(" },");
	}
	std::puts("};\nstatic const uint8_t evex_rounded_plans[3][256] = {");
	for (const auto &p : plans) {
		std::puts("\t{");
		for (unsigned n = 0; n < p.size(); n += 16) {
			std::printf("\t\t");
			for (unsigned k = 0; k < 16; ++k)
				std::printf("%s%u,", k ? " " : "", p[n + k]);
			std::putchar('\n');
		}
		std::puts("\t},");
	}
	std::puts("};");
	std::fprintf(stderr,
		     "%zu rounded EVEX register rows, %zu prefix plans\n",
		     rows.size(), prefixes.size() - 1);
}

void emit_evex_shifts(Decoder &decoder)
{
	std::vector<std::string> records;
	std::vector<unsigned> ids;
	unsigned plans[3][8][6] = {};
	for (unsigned op = 0; op < 3; ++op) {
		const Form form{ 1, 0x71 + op, true };
		for (unsigned group = 0; group < 8; ++group) {
			for (unsigned wl = 0; wl < 6; ++wl) {
				const auto row = pair_immediate_record(
					decoder, form, wl / 3, wl % 3, group);
				if (row.empty())
					continue;
				const auto it = std::find(records.begin(),
							  records.end(), row);
				plans[op][group][wl] =
					unsigned(it - records.begin()) + 1;
				if (it == records.end()) {
					records.push_back(row);
					ids.push_back(decoder.insn->id);
				}
			}
		}
	}
	if (records.size() > UINT8_MAX || !plans[2][3][2] || !plans[2][7][2])
		throw std::runtime_error(
			"missing EVEX byte shift or too many shift records");
	std::puts("#ifdef X86_SHIFT_SCAN_IDS\nstatic const uint16_t evex_shift_ids[] = {\n\t0,");
	for (unsigned id : ids) {
		if (id > UINT16_MAX)
			throw std::runtime_error("EVEX shift ID exceeds uint16_t");
		std::printf("\t%s,\n", decoder.symbol(id).c_str());
	}
	std::puts("};\n#else");
	std::puts(
		"static const struct VectorOutputRow evex_shift_rows[] = {");
	for (const auto &row : records)
		std::printf("\t%s,\n", row.c_str());
	std::puts(
		"};\n#endif\n#ifdef X86_VECTOR_SELECTOR_DATA\nX86_VECTOR_SELECTOR_DATA\n#endif\nstatic const uint8_t evex_shift_plans[3][8][6] = {");
	for (const auto &op : plans) {
		std::puts("\t{");
		for (const auto &group : op)
			std::printf("\t\t{ %u, %u, %u, %u, %u, %u },\n",
				    group[0], group[1], group[2], group[3],
				    group[4], group[5]);
		std::puts("\t},");
	}
	std::puts("};");
}

void emit_vector_register_tokens(const Decoder &decoder)
{
	const x86_reg banks[] = { X86_REG_XMM0, X86_REG_YMM0, X86_REG_ZMM0 };
	std::puts("#ifdef X86_VECTOR_REGISTER_TOKENS\n"
		  "static const struct X86SimpleRegister vector_register_tokens[3][32] = {");
	for (auto base : banks) {
		std::puts("\t{");
		for (unsigned i = 0; i < 32; ++i) {
			const unsigned reg = unsigned(base) + i;
			const char *name = cs_reg_name(decoder.handle, reg);
			if (!name || !*name || std::strlen(name) + 2 >= 8)
				throw std::runtime_error("unrepresentable vector register name");
			std::printf("\t\t{ %u, %zu, \", %s\" },\n", reg, std::strlen(name), name);
		}
		std::puts("\t},");
	}
	std::puts("};\n#endif");
}

void emit_output(Decoder &decoder, bool scan_only)
{
	std::vector<std::string> records;
	std::map<unsigned, WidthRows> plans, scan_ids;
	for (const auto &form : forms) {
		auto &rows = plans[form.map << 8 | form.opcode];
		auto &ids = scan_ids[form.map << 8 | form.opcode];
		for (unsigned ll = 0; ll < 3; ++ll) {
			for (unsigned w = 0; w < 2; ++w) {
				auto row = output_record(decoder, form, w, ll);
				if (row.empty()) {
					rows[w][ll] = UINT8_MAX;
					ids[w][ll] = 0;
					continue;
				}
				ids[w][ll] = decoder.insn->id;
				const auto i = std::find(records.begin(),
							 records.end(), row);
				const auto index = static_cast<size_t>(
					i - records.begin());
				if (index >= UINT8_MAX)
					throw std::runtime_error(
						"too many EVEX output rows");
				rows[w][ll] = unsigned(index);
				if (i == records.end())
					records.push_back(row);
			}
		}
	}
	if (scan_only) {
		emit_evex_scan(decoder, scan_ids);
		return;
	}
	if (plans.at(0x339)[0][1] == UINT8_MAX ||
	    plans.at(0x33b)[1][2] == UINT8_MAX)
		throw std::runtime_error("missing EVEX extract register forms");
	std::puts("#ifndef X86_VECTOR_TOKENS_ONLY");
	std::puts("#ifndef X86_VEX_REGISTER_ROWS_ONLY");
	std::puts("static const struct VectorOutputRow evex_output_rows[] = {");
	for (const auto &row : records)
		std::printf("\t%s,\n", row.c_str());
	std::puts(
		"};\nstatic const struct VectorOutputRow *evexOutputRow(unsigned key, unsigned w, unsigned ll)\n{\n\tswitch (key) {");
	for (auto &[key, rows] : plans) {
		std::printf(
			"\tcase 0x%x: {\n\t\tstatic const uint8_t rows[2][3] = { { %u, %u, %u }, { %u, %u, %u } };\n",
			key, rows[0][0], rows[0][1], rows[0][2], rows[1][0],
			rows[1][1], rows[1][2]);
		std::puts(
			"\t\treturn rows[w][ll] == UINT8_MAX ? NULL : &evex_output_rows[rows[w][ll]];\n\t}");
	}
	std::puts("\tdefault: return NULL;\n\t}\n}");
	emit_vex_indexed(decoder);
	std::puts("#endif");
	emit_vex_registers(decoder);
	std::puts("#ifndef X86_VEX_REGISTER_ROWS_ONLY");
	emit_vex_shifts(decoder);
	emit_broadcast_rows(decoder, false);
	emit_broadcast_rows(decoder, true);
	emit_vex_rip_loads(decoder);
	Decoder padding32(CS_MODE_32);
	emit_padding_rows(padding32, decoder);
	emit_legacy_registers(decoder);
	std::puts("#endif\n#endif");
	emit_vector_register_tokens(decoder);
}
}

int main(int argc, char **argv)
{
	if (argc == 2 && !std::strcmp(argv[1], "--att32-plain")) {
		Decoder decoder(CS_MODE_32);
		emit_att32_legacy(decoder, ATT32LegacyFamily::Unprefixed);
		return 0;
	}
	if (argc == 2 && !std::strcmp(argv[1], "--intel32-plain")) {
		Decoder decoder(CS_MODE_32);
		emit_att32_legacy(decoder, ATT32LegacyFamily::Unprefixed, true);
		return 0;
	}
	if (argc == 2 && !std::strcmp(argv[1], "--intel32-legacy")) {
		Decoder decoder(CS_MODE_32);
		emit_att32_legacy(decoder, ATT32LegacyFamily::Packed, true);
		return 0;
	}
	if (argc == 2 && !std::strcmp(argv[1], "--att32-word-shuffle")) {
		Decoder decoder(CS_MODE_32);
		emit_att32_legacy(decoder, ATT32LegacyFamily::WordShuffle);
		return 0;
	}
	if (argc == 2 && !std::strcmp(argv[1], "--intel32-word-shuffle")) {
		Decoder decoder(CS_MODE_32);
		emit_att32_legacy(decoder, ATT32LegacyFamily::WordShuffle, true);
		return 0;
	}
	if (argc == 2 && !std::strcmp(argv[1], "--intel32-scalar")) {
		Decoder decoder(CS_MODE_32);
		emit_att32_legacy(decoder, ATT32LegacyFamily::Scalar, true);
		return 0;
	}
	if (argc == 2 && !std::strcmp(argv[1], "--att-vex-permute")) {
		Decoder decoder;
		emit_att_vex_permute(decoder);
		return 0;
	}
	if (argc == 2 && !std::strcmp(argv[1], "--att-evex-broadcast-memory")) {
		Decoder decoder;
		emit_att_evex_broadcast_memory(decoder);
		return 0;
	}
	if (argc == 2 && !std::strcmp(argv[1], "--intel32-plain-memory")) {
		Decoder decoder(CS_MODE_32);
		emit_att32_legacy(decoder, ATT32LegacyFamily::Unprefixed, true, true);
		return 0;
	}
	if (argc == 2 && !std::strcmp(argv[1], "--intel32-legacy-memory")) {
		Decoder decoder(CS_MODE_32);
		emit_att32_legacy(decoder, ATT32LegacyFamily::Packed, true, true);
		return 0;
	}
	if (argc == 2 && !std::strcmp(argv[1], "--att32-mmx")) {
		Decoder decoder(CS_MODE_32);
		emit_att32_legacy(decoder, ATT32LegacyFamily::MMX, false);
		return 0;
	}
	if (argc == 2 && !std::strcmp(argv[1], "--intel32-mmx")) {
		Decoder decoder(CS_MODE_32);
		emit_att32_legacy(decoder, ATT32LegacyFamily::MMX, true);
		return 0;
	}
	if (argc == 2 && !std::strcmp(argv[1], "--att32-plain-memory")) {
		Decoder decoder(CS_MODE_32);
		emit_att32_legacy(decoder, ATT32LegacyFamily::Unprefixed, false, true);
		return 0;
	}
	if (argc == 2 && !std::strcmp(argv[1], "--i386-movd-register")) {
		emit_i386_movd_register();
		return 0;
	}
	if (argc == 2 && !std::strcmp(argv[1], "--att32-legacy-memory")) {
		Decoder decoder(CS_MODE_32);
		emit_att32_legacy(decoder, ATT32LegacyFamily::Packed, false, true);
		return 0;
	}
	if (argc == 2 && !std::strcmp(argv[1], "--att32-legacy")) {
		Decoder decoder(CS_MODE_32);
		emit_att32_legacy(decoder);
		return 0;
	}
	if (argc == 2 && !std::strcmp(argv[1], "--att32-vex2-codecs")) {
		Decoder decoder(CS_MODE_32);
		emit_att32_vex2_codecs(decoder);
		return 0;
	}
	if (argc == 2 && !std::strcmp(argv[1], "--intel32-vex3-extract")) {
		Decoder decoder(CS_MODE_32);
		emit_intel32_vex3_extract(decoder);
		return 0;
	}
	if (argc == 2 && !std::strcmp(argv[1], "--intel32-vex2-short-moves")) {
		Decoder decoder(CS_MODE_32);
		emit_intel32_vex2_short_moves(decoder);
		return 0;
	}
	if (argc == 2 && !std::strcmp(argv[1], "--intel32-vex3-absolute")) {
		Decoder decoder(CS_MODE_32);
		emit_att32_vex3_lanes(decoder, true, true);
		return 0;
	}
	if (argc == 2 && !std::strcmp(argv[1], "--intel32-vex3-narrow")) {
		Decoder decoder(CS_MODE_32);
		emit_att32_vex3_lanes(decoder, true);
		return 0;
	}
	if (argc == 2 && !std::strcmp(argv[1], "--att32-vex3-lanes")) {
		Decoder decoder(CS_MODE_32);
		emit_att32_vex3_lanes(decoder);
		return 0;
	}
	if (argc == 2 && !std::strcmp(argv[1], "--vex-base-memory")) {
		Decoder decoder;
		emit_vex_base_memory(decoder);
		return 0;
	}
	if (argc == 2 && !std::strcmp(argv[1], "--evex-rip-memory")) {
		Decoder decoder;
		emit_evex_rip_memory(decoder);
		return 0;
	}
	if (argc == 2 && !std::strcmp(argv[1], "--plain-evex-registers")) {
		Decoder decoder;
		emit_plain_evex_registers(decoder);
		return 0;
	}
	if (argc == 2 && !std::strcmp(argv[1], "--legacy-map38-registers")) {
		Decoder wide;
		std::puts("/* Generated by suite/synctools/x86_vector_output.cpp --legacy-map38-registers. */");
		emit_legacy_registers(wide, true);
		return 0;
	}
	if (argc == 2 && !std::strcmp(argv[1], "--legacy-register-immediates")) {
		Decoder decoder;
		emit_legacy_immediates(decoder);
		return 0;
	}
	if (argc == 2 && !std::strcmp(argv[1], "--evex-shifts")) {
		Decoder decoder;
		std::puts("/* Generated by suite/synctools/x86_vector_output.cpp --evex-shifts. */");
		emit_evex_shifts(decoder);
		std::fprintf(stderr, "%llu canonical EVEX shift probes\n",
			     static_cast<unsigned long long>(decoder.probes));
		return 0;
	}
	if (argc == 2 && !std::strcmp(argv[1], "--rounded-registers64")) {
		Decoder decoder;
		std::puts(
			"/* Generated by suite/synctools/x86_vector_output.cpp --rounded-registers64. */");
		emit_rounded_vectors(decoder);
		std::fprintf(stderr, "%llu ordinary decoder probes\n",
			     static_cast<unsigned long long>(decoder.probes));
		return 0;
	}
	if (argc == 2 && !std::strcmp(argv[1], "--vex32-memory")) {
		emit_vex32_memory();
		return 0;
	}
	if (argc == 2 && !std::strcmp(argv[1], "--vex-register-immediates")) {
		Decoder decoder;
		emit_vex_mixed_immediates(decoder);
		return 0;
	}
	if (argc == 2 && !std::strcmp(argv[1], "--vex-sib-transfers")) {
		Decoder decoder;
		emit_vex_sib_transfers(decoder);
		return 0;
	}
	if (argc == 2 && !std::strcmp(argv[1], "--att-vex-transfers")) {
		Decoder decoder;
		emit_att_vex_transfers(decoder);
		std::puts("");
		emit_att_vex_broadcast_memory(decoder);
		return 0;
	}
	if (argc == 2 && !std::strcmp(argv[1], "--evex-packed-fp-memory64")) {
		Decoder decoder;
		emit_evex_packed_fp_memory64(decoder);
		return 0;
	}
	if (argc == 2 && !std::strcmp(argv[1], "--evex-ifma-memory64")) {
		Decoder decoder;
		emit_evex_ifma_memory64(decoder);
		return 0;
	}
	if (argc == 2 && !std::strcmp(argv[1], "--evex-fma-memory64")) {
		Decoder decoder;
		emit_evex_fma_memory64(decoder);
		return 0;
	}
	if (argc == 2 && !std::strcmp(argv[1], "--evex-broadcast-memory")) {
		Decoder decoder;
		emit_broadcast_rows(decoder, false);
		emit_broadcast_rows(decoder, true);
		return 0;
	}
	if (argc == 2 && !std::strcmp(argv[1], "--public-evex-memory")) {
		Decoder decoder;
		emit_public_evex_memory(decoder);
		return 0;
	}
	if (argc == 2 && !std::strcmp(argv[1], "--evex-memory")) {
		Decoder decoder;
		std::puts(
			"/* Generated by suite/synctools/x86_vector_output.cpp --evex-memory. */");
		emit_evex_memory(decoder);
		return 0;
	}
	const bool scan_only = argc == 2 && !std::strcmp(argv[1], "--evex-scan");
	if (argc > 1 && !scan_only)
		throw std::runtime_error(
			"usage: x86_vector_output [--vex-sib-transfers|--evex-scan|--evex-memory|--evex-fma-memory64|--evex-packed-fp-memory64|--evex-ifma-memory64|--vex-register-immediates|--vex32-memory|--rounded-registers64|--evex-shifts|--plain-evex-registers|--legacy-register-immediates|--vex-base-memory|--evex-rip-memory|--legacy-map38-registers]");
	Decoder decoder;
	std::puts("/* Generated by suite/synctools/x86_vector_output.cpp. */");
	emit_output(decoder, scan_only);
	std::fprintf(stderr, "%llu ordinary decoder probes\n",
		     static_cast<unsigned long long>(decoder.probes));
}
