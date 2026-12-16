/* Capstone Disassembly Engine */
/* SPDX-License-Identifier: BSD-3-Clause */

// Generate public x86 output records from the full decoder. Build this tool
// against a normal, non-DIET Capstone library with x86 enabled. A custom name
// for UD2 selects the ordinary printer even when regenerating with these
// tables already compiled in. From the source root, run
// c++ -std=c++17 -Iinclude suite/synctools/x86_simple_output.cpp /path/to/libcapstone.a -o /tmp/gen-x86-output
// /tmp/gen-x86-output > arch/X86/X86GenSimpleOutput.inc
// /tmp/gen-x86-output --legacy16 > arch/X86/X86GenLegacy16.inc
// The exhaustive x86_simple_output unit compares the result to normal decoding.
#include "../../arch/X86/X86ATT64OutputPlan.h"
#include "../../arch/X86/X86SimpleOutput.h"
#include "x86_packed_float.h"
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace
{
struct Decoder {
	csh handle = 0;
	cs_insn *insn = nullptr;
	explicit Decoder(cs_mode mode, size_t syntax = CS_OPT_SYNTAX_DEFAULT)
	{
		cs_opt_mnem ordinary = { X86_INS_UD2, "ud2" };
		if (cs_open(CS_ARCH_X86, mode, &handle) ||
		    (syntax != CS_OPT_SYNTAX_DEFAULT &&
		     cs_option(handle, CS_OPT_SYNTAX, syntax)) ||
		    cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON) ||
		    cs_option(handle, CS_OPT_MNEMONIC,
			      reinterpret_cast<size_t>(&ordinary)) ||
		    !(insn = cs_malloc(handle)))
			throw std::runtime_error(
				"cannot initialize the full x86 decoder");
	}
	~Decoder()
	{
		cs_free(insn, 1);
		cs_close(&handle);
	}
	void decode(const uint8_t *input, size_t length, unsigned consumed,
		    uint64_t ip)
	{
		const uint8_t *cursor = input;
		if (!cs_disasm_iter(handle, &cursor, &length, &ip, insn) ||
		    insn->size != consumed || cursor != input + consumed)
			throw std::runtime_error(
				"unexpected instruction boundary");
	}
};

bool fixed_opcode(unsigned opcode, bool wide)
{
	if ((!wide && opcode >= 0x40 && opcode <= 0x4f) ||
	    (opcode >= 0x50 && opcode <= 0x5f) ||
	    (opcode >= 0x90 && opcode <= 0x99) ||
	    (opcode >= 0x9c && opcode <= 0x9f) ||
	    (opcode >= 0xf8 && opcode <= 0xfd))
		return true;
	switch (opcode) {
	case 0xc3:
	case 0xc9:
	case 0xcb:
	case 0xcc:
	case 0xcf:
	case 0xd7:
	case 0xec:
	case 0xed:
	case 0xee:
	case 0xef:
	case 0xf4:
	case 0xf5:
		return true;
	default:
		return false;
	}
}

bool pair_opcode(unsigned opcode)
{
	return (opcode < 0x40 && (opcode & 7) <= 3) ||
	       (opcode >= 0x84 && opcode <= 0x8b);
}

template <typename T, size_t N>
void emit_array(std::ostream &out, const T (&values)[N])
{
	out << "{ ";
	for (size_t i = 0; i < N; ++i)
		out << (i ? ", " : "") << unsigned(values[i]);
	out << " }";
}

std::string initializer(const X86SimpleOutput &row)
{
	std::ostringstream out;
	out << "{ " << row.id << ", \"" << row.mnemonic << "\", \""
	    << row.operands << "\", .flags = UINT64_C(" << row.flags << "), .reads = ";
	emit_array(out, row.reads);
	out << ", .writes = ";
	emit_array(out, row.writes);
	out << ", .groups = ";
	emit_array(out, row.groups);
	out << ", .read_count = " << unsigned(row.read_count);
	for (unsigned v : { row.write_count, row.group_count, row.operand_count,
			    row.address_size, row.modrm_offset, row.imm_offset,
			    row.imm_size })
		out << ", " << v;
	out << ", { ";
	for (unsigned i = 0; i < 2; ++i) {
		const auto &op = row.ops[i];
		out << (i ? ", " : "") << "{ " << op.reg << ", "
		    << unsigned(op.size) << ", " << unsigned(op.access) << " }";
	}
	return out.str() + " } }";
}

// A pair row owns the operand sizes and access modes. REX and ModR/M supply
// its two register IDs. Every other public byte must be reproduced by the row.
std::string describe(const cs_insn &insn, uint8_t opcode, uint8_t rex,
		     uint8_t modrm, const X86SimpleRegister *first,
		     const X86SimpleRegister *second, bool branch = false,
		     bool lea = false, bool escaped_pair = false,
		     uint8_t vex_flags = 0, uint8_t mandatory = 0,
		     bool att = false)
{
	const auto &d = *insn.detail;
	const auto &x = d.x86;
	X86SimpleOutput row{};
	if (strlen(insn.mnemonic) >= sizeof(row.mnemonic) ||
	    (!first && !branch && !lea &&
	     strlen(insn.op_str) >= X86_SIMPLE_OPERAND_CAPACITY) ||
	    strpbrk(insn.mnemonic, "\n\r\t\\\"") ||
	    strpbrk(insn.op_str, "\n\r\t\\\"") || d.regs_read_count > 4 ||
	    d.regs_write_count > 4 || d.groups_count > 4 || x.op_count > 2)
		return {};
	row.id = insn.id;
	strcpy(row.mnemonic, insn.mnemonic);
	if (first) {
		const char *prefix = att ? "%" : "";
		if (x.op_count != 2 ||
		    (std::string(prefix) + first->name + ", " + prefix +
		     second->name) != insn.op_str)
			return {};
	} else if (!branch && !lea)
		strcpy(row.operands, insn.op_str);
	row.flags = x.eflags;
	row.read_count = d.regs_read_count;
	row.write_count = d.regs_write_count;
	row.group_count = d.groups_count;
	row.operand_count = x.op_count;
	row.address_size = x.addr_size;
	row.modrm_offset = escaped_pair ? 2 : x.encoding.modrm_offset;
	row.imm_offset = x.encoding.imm_offset;
	row.imm_size = x.encoding.imm_size;
	std::copy_n(d.regs_read, row.read_count, row.reads);
	std::copy_n(d.regs_write, row.write_count, row.writes);
	std::copy_n(d.groups, row.group_count, row.groups);
	for (unsigned i = 0; i < x.op_count; ++i) {
		const auto &op = x.operands[i];
		if (lea && i == unsigned(!att)) {
			if (op.type != X86_OP_MEM)
				return {};
			row.ops[i] = { 0, op.size,
				       static_cast<uint8_t>(op.access) };
			continue;
		}
		if (op.type != (branch ? X86_OP_IMM : X86_OP_REG) ||
		    (!branch && unsigned(op.reg) > UINT16_MAX) ||
		    unsigned(op.access) > UINT8_MAX)
			return {};
		row.ops[i] = { static_cast<uint16_t>(
				       (first || branch || lea) ? 0 : op.reg),
			       op.size, static_cast<uint8_t>(op.access) };
	}
	cs_detail rebuilt;
	X86_writeSimpleDetail(&rebuilt, &row, opcode, rex, modrm,
			      first ? first->reg : row.ops[0].reg,
			      second ? second->reg : row.ops[1].reg);

	if (escaped_pair) {
		rebuilt.x86.opcode[0] = vex_flags ? 0xc5 : 0x0f;
		rebuilt.x86.opcode[1] = vex_flags ? vex_flags : opcode;
		rebuilt.x86.encoding.modrm_offset = uint8_t(2 + (rex != 0) + (mandatory != 0));
		if (mandatory == 0x66)
			rebuilt.x86.prefix[2] = mandatory;
	}
	if (lea) {
		if (x.op_count != 2 || x.operands[att].type != X86_OP_REG)
			return {};
		rebuilt.x86.operands[att].reg = x.operands[att].reg;
		rebuilt.x86.operands[!att].type = X86_OP_MEM;
		rebuilt.x86.operands[!att].mem = x.operands[!att].mem;
	}
	if (branch) {
		if (x.op_count != 1)
			return {};
		if (row.imm_offset == 2) {
			rebuilt.x86.opcode[0] = 0x0f;
			rebuilt.x86.opcode[1] = opcode;
		}
		rebuilt.x86.operands[0].type = X86_OP_IMM;
		rebuilt.x86.operands[0].imm = x.operands[0].imm;
	}
	if (memcmp(&rebuilt, &d, offsetof(cs_detail, x86) + sizeof(cs_x86)))
		return {};
	return initializer(row);
}

void decode_pair(Decoder &d, uint8_t rex, uint8_t op, uint8_t mr)
{
	uint8_t bytes[] = { rex, op, mr };
	unsigned length = rex ? 3 : 2;
	d.decode(bytes + !rex, length, length, UINT64_MAX - 1);
}

unsigned register_class(unsigned opcode, unsigned rex)
{
	return (opcode & 1) ? ((rex & 8) ? 3 : 2) : (rex != 0);
}
using RegisterTable = X86SimpleRegister[4][16];
using PlanTable = uint16_t[2][4][256];

void describe_registers(Decoder &x64, RegisterTable &regs)
{
	for (unsigned width = 0; width < 4; ++width) {
		for (unsigned i = 0; i < (width ? 16u : 8u); ++i) {
			unsigned rex = width ? (0x40 | (i >= 8 ? 5 : 0) |
						(width == 3 ? 8 : 0)) :
					       0;
			decode_pair(x64, rex, width < 2 ? 0x88 : 0x89,
				    0xc0 | (i & 7) * 9);
			const auto &x = x64.insn->detail->x86;
			if (x.op_count != 2 ||
			    x.operands[0].type != X86_OP_REG ||
			    x.operands[1].type != X86_OP_REG ||
			    x.operands[0].reg != x.operands[1].reg)
				throw std::runtime_error(
					"invalid canonical register");
			auto &reg = regs[width][i];
			reg.reg = x.operands[0].reg;
			const char *name = cs_reg_name(x64.handle, reg.reg);
			if (!name || strlen(name) >= sizeof(reg.name))
				throw std::runtime_error(
					"invalid canonical register");
			strcpy(reg.name, name);
			reg.length = static_cast<uint8_t>(strlen(name));
		}
	}
}

struct CheckedRow {
	std::string fields;
	unsigned encodings = 0;
	void observe(const std::string &actual)
	{
		if (actual.empty() || (encodings && fields != actual))
			throw std::runtime_error(
				"the ordinary decoder changed the output for this encoding");
		fields = actual;
		++encodings;
	}
};

// Group 3 register forms differ in their implicit effects. Verify each
// row against all eight explicit registers before sharing it.
void emit_group3_registers(Decoder &decoder, const RegisterTable &regs)
{
	std::cout << "/* Generated by x86_simple_output.cpp --group3-registers32. */\n"
		     "static const struct X86SimpleOutput group3_registers[2][6] = {\n";
	for (uint8_t opcode : { 0xf6, 0xf7 }) {
		std::cout << "\t{\n";
		for (unsigned digit = 2; digit < 8; ++digit) {
			CheckedRow row;
			for (unsigned rm = 0; rm < 8; ++rm) {
				const uint8_t modrm = uint8_t(0xc0 | digit << 3 | rm);
				decode_pair(decoder, 0, opcode, modrm);
				cs_insn insn = *decoder.insn;
				cs_detail detail = *insn.detail;
				const auto &reg = regs[(opcode & 1) ? 2 : 0][rm];
				auto &x = detail.x86;
				if (x.op_count != 1 || x.operands[0].type != X86_OP_REG ||
				    unsigned(x.operands[0].reg) != reg.reg ||
				    std::strcmp(insn.op_str, reg.name))
					throw std::runtime_error("unexpected group 3 operand");
				// The runtime register table supplies this operand's ID and name.
				insn.detail = &detail;
				insn.op_str[0] = '\0';
				x.operands[0].reg = X86_REG_INVALID;
				row.observe(describe(insn, opcode, 0, modrm, nullptr, nullptr));
			}
			std::cout << "\t\t" << row.fields << ",\n";
		}
		std::cout << "\t},\n";
	}
	std::cout << "};\n";
}

CheckedRow check_fixed(Decoder &decoder, unsigned opcode)
{
	CheckedRow row;
	for (unsigned tail = 0; tail <= 256; ++tail) {
		uint8_t bytes[15];
		memset(bytes, tail, sizeof(bytes));
		bytes[0] = opcode;
		decoder.decode(bytes, tail ? sizeof(bytes) : 1, 1,
			       UINT64_MAX - tail);
		row.observe(describe(*decoder.insn, opcode, 0, 0, nullptr,
				     nullptr));
	}
	return row;
}

CheckedRow check_pair(Decoder &decoder, unsigned opcode, unsigned prefix_class,
		      const RegisterTable &regs, X86SimpleForm &form,
		      bool att = false)
{
	const unsigned start = prefix_class == 0 ? 0 :
			       prefix_class == 1 ? 0x40 :
						   0x48;
	const auto &names = regs[register_class(opcode, start)];
	decode_pair(decoder, start, opcode, 0xc1);
	form = decoder.insn->detail->x86.operands[0].reg == names[0].reg ?
		       X86_SIMPLE_REG_RM :
		       X86_SIMPLE_RM_REG;
	CheckedRow row;
	for (unsigned rex = start; rex <= start + (prefix_class ? 7 : 0);
	     ++rex) {
		for (unsigned mr = 0xc0; mr < 256; ++mr) {
			decode_pair(decoder, rex, opcode, mr);
			unsigned reg = ((rex & 4) << 1) | ((mr >> 3) & 7);
			unsigned rm = ((rex & 1) << 3) | (mr & 7);
			if (form == X86_SIMPLE_RM_REG)
				std::swap(reg, rm);
			row.observe(describe(*decoder.insn, opcode, rex, mr,
					     &names[reg], &names[rm], false,
					     false, false, 0, 0, att));
		}
	}
	return row;
}

CheckedRow check_att64_memory(Decoder &decoder, unsigned opcode, unsigned cls)
{
	CheckedRow row;
	const unsigned start = cls == 0 ? 0 : cls == 1 ? 0x40 : 0x48;
	const unsigned mem = opcode == 0x89;
	for (unsigned rex = start; rex <= start + (cls ? 7 : 0); ++rex) {
		for (uint8_t modrm : { 0x03, 0x45, 0x7f }) {
			const uint8_t bytes[] = { uint8_t(rex), uint8_t(opcode),
						  modrm, 0xfb };
			const unsigned lead = rex != 0;
			const unsigned length = lead + 2 + (modrm >= 0x40);
			decoder.decode(bytes + !rex, length, length, 0);
			cs_insn projected = *decoder.insn;
			cs_detail detail = *projected.detail;
			projected.detail = &detail;
			cs_x86 &x = detail.x86;
			if (x.op_count != 2 ||
			    x.operands[mem].type != X86_OP_MEM ||
			    x.operands[!mem].type != X86_OP_REG ||
			    x.encoding.modrm_offset != lead + 1)
				throw std::runtime_error(
					"unexpected AT&T move addressing form");
			projected.op_str[0] = '\0';
			x.disp = 0;
			x.encoding.disp_offset = x.encoding.disp_size = 0;
			x.operands[mem].type = X86_OP_REG;
			std::memset(&x.operands[mem].mem, 0,
				    sizeof(x.operands[mem].mem));
			x.operands[!mem].reg = X86_REG_INVALID;
			row.observe(describe(projected, opcode, rex, modrm,
					     nullptr, nullptr));
		}
	}
	return row;
}

void emit_att64_pairs(Decoder &decoder, const RegisterTable &regs,
		      uint16_t plans[3][256])
{
	std::vector<std::string> rows{ "{ 0 }" };
	for (unsigned cls = 0; cls < 3; ++cls) {
		for (unsigned op = 0; op < 256; ++op) {
			if (!pair_opcode(op))
				continue;
			X86SimpleForm form;
			const CheckedRow row =
				check_pair(decoder, op, cls, regs, form, true);
			const auto where =
				std::find(rows.begin(), rows.end(), row.fields);
			const size_t index = size_t(where - rows.begin());
			if (index > X86_ATT64_ROW)
				throw std::runtime_error(
					"too many AT&T register rows");
			if (where == rows.end())
				rows.push_back(row.fields);
			plans[cls][op] = X86_ATT64_PAIR | uint16_t(index);
			if (form == X86_SIMPLE_REG_RM)
				plans[cls][op] |= X86_ATT64_REG_FIRST;
			if (op == 0x89 || op == 0x8b)
				plans[cls][op] |= X86_ATT64_MEMORY;
		}
	}
	for (auto cls : { 0u, 1u, 2u })
		plans[cls][0x8d] = X86_ATT64_MEMORY;
	std::cout
		<< "static const struct X86SimpleOutput att64_pair_rows[] = {\n";
	for (const auto &row : rows)
		std::cout << '\t' << row << ",\n";
	std::cout
		<< "};\n\nstatic const struct X86SimpleOutput att64_memory_rows[3][3] = {\n";
	for (unsigned cls = 0; cls < 3; ++cls) {
		std::cout << "\t{\n";
		for (unsigned op : { 0x89, 0x8b, 0x8d })
			std::cout << "\t\t"
				  << check_att64_memory(decoder, op, cls).fields
				  << ",\n";
		std::cout << "\t},\n";
	}
	std::cout << "};\n";
}

// The register/imm8 form reuses the register row builder. Reconstruct the
// one varying immediate separately after checking its public value and text.
CheckedRow check_shift(Decoder &decoder, unsigned cls, unsigned group,
		       const RegisterTable &regs)
{
	CheckedRow row;
	const unsigned start = cls == 0 ? 0 : cls == 1 ? 0x40 : 0x48;
	for (unsigned rex = start; rex <= start + (cls ? 7 : 0); ++rex) {
		for (unsigned rm = 0; rm < 8; ++rm) {
			const auto &reg =
				regs[cls == 2 ? 3 : 2][rm | ((rex & 1) << 3)];
			for (unsigned imm : { 0u, 1u, 9u, 10u, 31u, 32u, 63u,
					      64u, 127u, 128u, 255u }) {
				const uint8_t modrm =
					uint8_t(0xc0 | (group << 3) | rm);
				uint8_t bytes[] = { uint8_t(rex), 0xc1, modrm,
						    uint8_t(imm) };
				unsigned length = 3 + !!rex;
				decoder.decode(bytes + !rex, length, length, 0);
				cs_insn projected = *decoder.insn;
				cs_detail detail = *projected.detail;
				auto &x = detail.x86;
				std::ostringstream printed;
				printed << reg.name << ", ";
				if (imm > HEX_THRESHOLD)
					printed << "0x" << std::hex;
				printed << imm;
				if (projected.op_str != printed.str() ||
				    x.op_count != 2 ||
				    x.operands[0].type != X86_OP_REG ||
				    x.operands[0].reg != reg.reg ||
				    x.operands[1].type != X86_OP_IMM ||
				    x.operands[1].imm != imm ||
				    x.encoding.imm_offset != length - 1 ||
				    x.encoding.imm_size != 1)
					throw std::runtime_error(
						"unexpected register shift count or spelling");
				// The runtime assigns this operand's type and value after
				// writing the row. Keep its generated size and access.
				projected.detail = &detail;
				projected.op_str[0] = 0;
				x.operands[0].reg = X86_REG_INVALID;
				x.operands[1].type = X86_OP_REG;
				x.operands[1].imm = 0;
				row.observe(describe(projected, 0xc1,
						     uint8_t(rex), modrm,
						     nullptr, nullptr));
			}
		}
	}
	return row;
}

CheckedRow check_push_immediate(Decoder &d, unsigned op)
{
	CheckedRow row;
	const unsigned width = op == 0x6a ? 1 : 4;
	for (uint32_t value : { 0u, 1u, 9u, 10u, 0x7fu, 0x80u, 0xffu,
				0x7fffffffu, 0x80000000u, 0xffffffffu }) {
		uint8_t data[] = { uint8_t(op), uint8_t(value),
				   uint8_t(value >> 8), uint8_t(value >> 16),
				   uint8_t(value >> 24) };
		d.decode(data, width + 1, width + 1, 0);
		row.observe(
			describe(*d.insn, op, 0, 0, nullptr, nullptr, true));
	}
	return row;
}

// Project the explicit memory operand out of a single-operand FF /digit
// instruction. The canonical row retains its implicit effects and offsets.
CheckedRow check_ff_memory(Decoder &d, unsigned cls, const RegisterTable &regs,
			   bool wide, unsigned group, unsigned id)
{
	CheckedRow row;
	const unsigned first = !cls ? 0 : cls == 1 ? 0x40 : 0x48;
	for (unsigned rex = first; rex <= first + (cls ? 7 : 0); ++rex) {
		for (unsigned rm = 0; rm < 8; ++rm) {
			if (rm == 4 || rm == 5)
				continue;
			uint8_t modrm = uint8_t((group << 3) | rm);
			decode_pair(d, rex, 0xff, modrm);
			cs_insn projected = *d.insn;
			cs_detail detail = *projected.detail;
			projected.detail = &detail;
			auto &op = detail.x86.operands[0];
			const auto &base =
				regs[wide ? 3 : 2][((rex & 1) << 3) | rm];
			if (projected.id != id || detail.x86.op_count != 1 ||
			    op.type != X86_OP_MEM ||
			    op.mem.base != (x86_reg)base.reg ||
			    std::string(wide ? "qword ptr [" : "dword ptr [") +
					    base.name + "]" !=
				    projected.op_str)
				throw std::runtime_error(
					"unexpected FF memory address or operand size");
			projected.op_str[0] = 0;
			auto access = op.access;
			auto size = op.size;
			op = {};
			op.type = X86_OP_REG;
			op.access = access;
			op.size = size;
			row.observe(describe(projected, 0xff, uint8_t(rex),
					     modrm, nullptr, nullptr));
		}
	}
	return row;
}

CheckedRow check_lea(Decoder &d, unsigned cls, const RegisterTable &regs,
		     bool wide)
{
	CheckedRow row;
	const unsigned start = !cls ? 0 : cls == 1 ? 0x40 : 0x48;
	for (unsigned rex = start; rex <= start + (cls ? 7 : 0); ++rex) {
		for (unsigned mr = 0; mr < 0x40; ++mr) {
			if ((mr & 7) == 4 || (mr & 7) == 5)
				continue;
			decode_pair(d, rex, 0x8d, mr);
			const auto &reg =
				regs[(rex & 8) ? 3 : 2]
				    [((rex & 4) << 1) | ((mr >> 3) & 7)];
			const auto &base =
				regs[wide ? 3 : 2][((rex & 1) << 3) | (mr & 7)];
			if (d.insn->detail->x86.operands[0].reg !=
				    (x86_reg)reg.reg ||
			    d.insn->detail->x86.operands[1].mem.base !=
				    (x86_reg)base.reg ||
			    std::string(reg.name) + ", [" + base.name + "]" !=
				    d.insn->op_str)
				throw std::runtime_error(
					"unexpected effective address");
			row.observe(describe(*d.insn, 0x8d, rex, mr, nullptr,
					     nullptr, false, true));
		}
	}
	return row;
}

bool relative_opcode(unsigned cls, unsigned op)
{
	if (cls == 3)
		return op >= 0x80 && op <= 0x8f;
	return cls == 0 && ((op >= 0x70 && op <= 0x7f) || op == 0xeb ||
			    op == 0xe8 || op == 0xe9);
}

CheckedRow check_relative(Decoder &d, bool wide, unsigned cls, unsigned op,
			  unsigned near_width = 4)
{
	CheckedRow row;
	const unsigned offset = cls == 3 ? 2 : 1;
	const unsigned width =
		offset == 1 && (op == 0xeb || (op & 0xf0) == 0x70) ? 1 : near_width;
	uint8_t bytes[6]{};
	bytes[0] = cls == 3 ? 0x0f : op;
	bytes[offset - 1] = op;
	for (uint32_t bits : { 0u, 1u, 9u, 10u, 127u, 128u, 255u, 0x7fffu,
			       0x8000u, 0x80000000u, 0x7fffffffu, 0xffffffffu }) {
		for (unsigned j = 0; j < width; ++j)
			bytes[offset + j] = uint8_t(bits >> (j * 8));
		const int64_t delta = width == 1 ? int8_t(bits) :
				      width == 2 ? int16_t(bits) : int32_t(bits);
		for (uint64_t target :
		     { uint64_t(0), uint64_t(1), uint64_t(9), uint64_t(10),
		       uint64_t(0x12345678), uint64_t(0xffffffffu), UINT64_MAX,
		       UINT64_C(0x8000000000000000) }) {
			const uint64_t address =
				target - delta - offset - width;
			const uint64_t expected = wide ? target :
							 uint32_t(target);
			d.decode(bytes, width + offset, width + offset,
				 address);
			const auto &x = d.insn->detail->x86;
			std::ostringstream text;
			if (expected > 9)
				text << "0x" << std::hex;
			text << expected;
			if (x.op_count != 1 ||
			    x.operands[0].type != X86_OP_IMM ||
			    uint64_t(x.operands[0].imm) != expected ||
			    text.str() != d.insn->op_str ||
			    x.encoding.imm_offset != offset ||
			    x.encoding.imm_size != width)
				throw std::runtime_error(
					"unexpected relative address, rendering or immediate extent");
			row.observe(describe(*d.insn, op, 0, 0, nullptr,
					     nullptr, true));
		}
	}
	return row;
}

void emit_att64_group1(Decoder &decoder, const RegisterTable &registers)
{
	std::puts("/* Generated by x86_simple_output.cpp --att64-group1. */");
	std::puts("static const struct X86SimpleOutput att64_group1_rows[3][8] = {");
	for (unsigned cls = 0; cls < 3; ++cls) {
		std::puts("\t{");
		for (unsigned field = 0; field < 8; ++field) {
			CheckedRow row;
			for (unsigned bits = 0; bits < (cls ? 8u : 1u); ++bits) {
				const unsigned length = cls ? 4 : 3;
				const uint8_t rex = cls ? uint8_t(0x40 | ((cls - 1) << 3) | bits) : 0;
				for (unsigned rm = 0; rm < 8; ++rm) {
					for (unsigned immediate : { 0u, 9u, 10u, 127u, 128u, 246u, 255u }) {
						const uint8_t mr = uint8_t(0xc0 | (field << 3) | rm);
						const uint8_t bytes[] = { rex, 0x83, mr, uint8_t(immediate) };
						decoder.decode(bytes + (rex == 0), length, length, 0);
						const cs_insn &insn = *decoder.insn;
						const cs_detail &detail = *insn.detail;
						const cs_x86 &x86 = detail.x86;
						const auto &dest = registers[cls == 2 ? 3 : 2][rm | ((rex & 1) << 3)];
						const bool logical = field == 1 || field == 4 || field == 6;
						const int64_t signed_value = int8_t(immediate);
						const bool negative = signed_value < 0 && !logical;
						const int64_t val = logical && cls != 2 ? uint32_t(signed_value) : signed_value;
						const uint64_t magnitude = negative ? -val : uint64_t(val);
						std::ostringstream text;
						text << '$' << (negative ? "-" : "");
						if (magnitude > 9) text << "0x" << std::hex;
						text << magnitude << ", %" << dest.name;
						if (x86.op_count != 2 || x86.operands[0].type != X86_OP_IMM ||
						    x86.operands[0].imm != val || x86.operands[1].type != X86_OP_REG ||
						    x86.operands[1].reg != dest.reg || text.str() != insn.op_str ||
						    detail.regs_read_count > 4 || detail.regs_write_count > 4 || detail.groups_count > 4 ||
						    insn.illegal || insn.is_alias || insn.usesAliasDetails)
							throw std::runtime_error("unexpected AMD64 AT&T immediate ALU effects");
						X86SimpleOutput out{};
						out.id = insn.id;
						std::strcpy(out.mnemonic, insn.mnemonic);
						out.flags = x86.eflags;
						out.read_count = detail.regs_read_count;
						out.write_count = detail.regs_write_count;
						out.group_count = detail.groups_count;
						std::copy_n(detail.regs_read, out.read_count, out.reads);
						std::copy_n(detail.regs_write, out.write_count, out.writes);
						std::copy_n(detail.groups, out.group_count, out.groups);
						out.operand_count = 2;
						out.address_size = 8;
						out.modrm_offset = length - 2;
						out.imm_offset = length - 1;
						out.imm_size = 1;
						for (unsigned i = 0; i < 2; ++i)
							out.ops[i] = { 0, x86.operands[i].size, uint8_t(x86.operands[i].access) };
						cs_detail rebuilt;
						X86_writeSimpleDetail(&rebuilt, &out, 0x83, rex, mr, 0, dest.reg);
						rebuilt.x86.operands[0].type = X86_OP_IMM;
						rebuilt.x86.operands[0].imm = val;
						if (std::memcmp(&rebuilt, &detail, offsetof(cs_detail, x86) + sizeof(cs_x86)))
							throw std::runtime_error("inconsistent AMD64 AT&T immediate ALU record");
						row.observe(initializer(out));
					}
				}
			}
			std::cout << '\t' << '\t' << row.fields << ",\n";
		}
		std::puts("\t},");
	}
	std::puts("};");
}

void emit_att64_scalar(Decoder &d, uint16_t plans[256])
{
	std::vector<std::string> rows = { "{ 0 }" };
	for (unsigned op = 0; op < 256; ++op) {
		if (relative_opcode(0, op)) {
			plans[op] = X86_ATT64_SCALAR | X86_ATT64_RELATIVE |
				    uint16_t(rows.size());
			rows.push_back(check_relative(d, true, 0, op).fields);
		} else if (op == 0x68 || op == 0x6a) {
			plans[op] = X86_ATT64_SCALAR | uint16_t(rows.size());
			rows.push_back(check_push_immediate(d, op).fields);
		} else if (op == 0xc2) {
			CheckedRow ret;
			for (unsigned imm :
			     { 0u, 1u, 9u, 10u, 32767u, 32768u, 65535u }) {
				const uint8_t bytes[] = { uint8_t(op),
							  uint8_t(imm),
							  uint8_t(imm >> 8) };
				d.decode(bytes, sizeof(bytes), sizeof(bytes),
					 0);
				ret.observe(describe(*d.insn, uint8_t(op), 0, 0,
						     nullptr, nullptr, true));
			}
			plans[op] = X86_ATT64_SCALAR | uint16_t(rows.size());
			rows.push_back(ret.fields);
		} else if ((op >= 0x50 && op <= 0x5f) || op == 0xc3) {
			const uint8_t bytes[] = { uint8_t(op) };
			d.decode(bytes, sizeof(bytes), sizeof(bytes), 0);
			CheckedRow fixed;
			fixed.observe(describe(*d.insn, uint8_t(op), 0, 0,
					       nullptr, nullptr));
			plans[op] = X86_ATT64_SCALAR | uint16_t(rows.size());
			rows.push_back(fixed.fields);
		}
	}
	if (rows.size() > X86_ATT64_ROW + 1)
		throw std::runtime_error("too many AT&T branch and stack rows");
	std::cout
		<< "static const struct X86SimpleOutput att64_scalar_rows[] = {\n";
	for (const auto &row : rows)
		std::cout << '\t' << row << ",\n";
	std::cout
		<< "};\n\nstatic const struct X86SimpleOutput att64_near_branches[16] = {\n";
	for (unsigned op = 0x80; op <= 0x8f; ++op)
		std::cout << '\t' << check_relative(d, true, 3, op).fields
			  << ",\n";
	std::cout << "};\n";
}

void emit_att64_output(Decoder &att, const RegisterTable &regs)
{
	uint16_t plans[3][256] = {};
	std::cout
		<< "/* Generated by suite/synctools/x86_simple_output.cpp --att64-output. */\n\n";
	emit_att64_scalar(att, plans[0]);
	emit_att64_pairs(att, regs, plans);
	plans[0][0x62] = X86_ATT64_EVEX;
	plans[0][0xc4] = plans[0][0xc5] = X86_ATT64_VEX;
	plans[0][0x0f] = X86_ATT64_NEAR;
	for (unsigned rex = 0x40; rex < 0x50; ++rex)
		plans[0][rex] = X86_ATT64_REX;
	std::cout << "\nstatic const uint16_t att64_plans[3][256] = {\n";
	for (const auto &table : plans) {
		std::cout << "\t{\n";
		for (unsigned op = 0; op < 256; ++op)
			if (table[op])
				std::printf("\t\t[0x%02x] = 0x%04x,\n", op,
					    unsigned(table[op]));
		std::cout << "\t},\n";
	}
	std::cout << "};\n";
}

// The low and extended register records are adjacent. Redundant REX.WRX bits
// still appear in the public prefix and leave the stack operand unchanged.
void add_rex_stack(Decoder &decoder, const RegisterTable &regs,
		   PlanTable &plans, std::vector<std::string> &rows,
		   unsigned &checked, unsigned &admitted)
{
	for (unsigned opcode = 0x50; opcode <= 0x5f; ++opcode) {
		CheckedRow by_base[2];
		for (unsigned rex = 0x40; rex < 0x50; ++rex) {
			const uint8_t bytes[] = { uint8_t(rex),
						  uint8_t(opcode) };
			decoder.decode(bytes, sizeof(bytes), sizeof(bytes),
				       UINT64_MAX - 1);
			const auto &insn = *decoder.insn;
			const auto &x = insn.detail->x86;
			const auto &reg =
				regs[3][((rex & 1) << 3) | (opcode & 7)];
			if (insn.id != (opcode < 0x58 ? X86_INS_PUSH :
							X86_INS_POP) ||
			    strcmp(insn.op_str, reg.name) || x.op_count != 1 ||
			    x.operands[0].type != X86_OP_REG ||
			    x.operands[0].reg != reg.reg)
				throw std::runtime_error(
					"unexpected REX stack operand");
			by_base[rex & 1].observe(describe(insn, uint8_t(opcode),
							  uint8_t(rex), 0,
							  nullptr, nullptr));
		}
		if (rows.size() + 1 >= (X86_PLAN_PUSH_IMMEDIATE >> 2))
			throw std::runtime_error(
				"too many fixed output records");
		const uint16_t plan =
			uint16_t((rows.size() << 2) | X86_SIMPLE_FIXED);
		plans[1][1][opcode] = plans[1][2][opcode] = plan;
		for (const auto &entry : by_base) {
			rows.push_back(entry.fields);
			checked += entry.encodings;
		}
		admitted += 2;
	}
}

void emit_register(const X86SimpleRegister &v)
{
	std::cout << "\t\t{ " << v.reg << ", " << unsigned(v.length) << ", \""
		  << v.name << "\" },\n";
}

// In 16-bit mode the operand-size prefix selects a different register bank.
// Keep segment and stack effects from the actual decoder, not i386 records.
void emit_legacy16()
{
	Decoder intel(CS_MODE_16), gas(CS_MODE_16, CS_OPT_SYNTAX_ATT);

	X86SimpleRegister names[3][8]{}, segments[6]{};
	for (unsigned bank = 0; bank < 3; ++bank) {
		for (unsigned r = 0; r < 8; ++r) {
			uint8_t bytes[] = { 0x66, uint8_t(bank ? 0x89 : 0x88),
					    uint8_t(0xc0 | r * 9) };
			const bool prefix = bank == 2;
			intel.decode(bytes + !prefix, 2 + prefix, 2 + prefix,
				     0);
			auto &reg = names[bank][r];
			reg.reg = intel.insn->detail->x86.operands[0].reg;
			const char *name = cs_reg_name(intel.handle, reg.reg);
			if (!name || strlen(name) >= sizeof(reg.name))
				throw std::runtime_error(
					"invalid legacy register name");
			reg.length = uint8_t(strlen(name));
			strcpy(reg.name, name);
		}
	}

	std::vector<std::string> rows(1, "{ 0 }");
	auto index = [&](const CheckedRow &row) {
		if (!row.encodings)
			throw std::runtime_error("missing legacy record");
		auto it = std::find(rows.begin(), rows.end(), row.fields);
		const size_t n = it - rows.begin();
		if (it == rows.end())
			rows.push_back(row.fields);
		if (n > UINT16_MAX >> 2)
			throw std::runtime_error(
				"legacy record index overflow");
		return uint16_t(n);
	};
	std::cout
		<< "/* Generated by suite/synctools/x86_simple_output.cpp --legacy16. */\n"
		   "static const struct Legacy16Plans legacy16_plans[2] = {\n";
	for (bool att : { false, true }) {
		Decoder &decoder = att ? gas : intel;
		uint16_t plans[2][256]{}, near_jcc[16]{}, escaped[2][5]{},
			shifts[2][8]{}, unary[3][6]{};
		for (unsigned i = 0; i < 16; ++i)
			near_jcc[i] = index(
				check_relative(decoder, false, 3, 0x80 + i, 2));
		for (unsigned prefix = 0; prefix < 2; ++prefix) {
			auto decode = [&](uint8_t *bytes,
					  unsigned width) -> cs_insn & {
				const unsigned length = width + prefix;
				decoder.decode(bytes + !prefix, length, length,
					       0);
				auto &p = decoder.insn->detail->x86.prefix[2];
				if (p != (prefix ? X86_PREFIX_OPSIZE : 0))
					throw std::runtime_error(
						"unexpected operand-size prefix");
				p = 0;
				return *decoder.insn;
			};
			for (unsigned op = 0; op < 256; ++op) {
				const bool segment = op == 0x06 || op == 0x07 ||
						     op == 0x0e || op == 0x16 ||
						     op == 0x17 || op == 0x1e ||
						     op == 0x1f;
				CheckedRow row;
				X86SimpleForm form = X86_SIMPLE_FIXED;
				uint8_t bytes[] = { 0x66, uint8_t(op), 0xc1,
						    0 };
				if (!prefix && relative_opcode(0, op)) {
					form = X86_SIMPLE_RELATIVE;
					row = check_relative(decoder, false, 0,
							     op, 2);
				} else if (pair_opcode(op)) {
					const auto &regs =
						names[(op & 1) ? 1 + prefix : 0];
					const auto &x =
						decode(bytes, 2).detail->x86;
					const bool reverse =
						x.operands[0].reg ==
						regs[0].reg;
					form = reverse ? X86_SIMPLE_REG_RM :
							 X86_SIMPLE_RM_REG;
					for (unsigned mr = 0xc0; mr <= 0xff;
					     ++mr) {
						bytes[2] = uint8_t(mr);
						unsigned a = (mr >> 3) & 7,
							 b = mr & 7;
						if (!reverse)
							std::swap(a, b);
						auto &insn = decode(bytes, 2);
						auto &offset =
							insn.detail->x86
								.encoding
								.modrm_offset;
						if (offset != 1 + prefix)
							throw std::runtime_error(
								"unexpected ModR/M offset");
						// The reader supplies the actual offset, including 66.
						offset = 1;
						row.observe(describe(
							insn, op, 0, mr,
							&regs[a], &regs[b],
							false, false, false, 0,
							0, att));
					}
				} else if (op == 0x8d) {
					form = att ? X86_SIMPLE_RM_REG :
						     X86_SIMPLE_REG_RM;
					for (unsigned mr = 0; mr < 64; ++mr) {
						if ((mr & 7) == 6)
							continue;
						bytes[2] = uint8_t(mr);
						row.observe(describe(
							decode(bytes, 2), op, 0,
							mr, nullptr, nullptr,
							false, true, false, 0,
							0, att));
					}
				} else if ((op & 0xe0) == 0x40) {
					// INC, DEC, PUSH and POP encode their register
					// in the opcode. Share the record, not its ID.
					auto &insn = decode(bytes, 1);
					auto &x = insn.detail->x86;
					const auto &reg = names[1 + prefix][op & 7];
					const std::string text =
						std::string(att ? "%" : "") + reg.name;
					if (x.op_count != 1 || x.operands[0].type != X86_OP_REG ||
					    x.operands[0].reg != reg.reg || insn.op_str != text)
						throw std::runtime_error(
							"unexpected embedded register");
					insn.op_str[0] = 0;
					x.operands[0].reg = X86_REG_INVALID;
					row.observe(describe(insn, op, 0, 0,
							     nullptr, nullptr));
				} else if (fixed_opcode(op, false) || segment) {
					const auto value = describe(
						decode(bytes, 1), op, 0, 0,
						nullptr, nullptr);
					if (value.empty())
						continue;
					row.observe(value);
				} else {
					continue;
				}
				plans[prefix][op] =
					uint16_t((index(row) << 2) | form);
			}
			if (!prefix) {
				for (unsigned op : { 0x8c, 0x8e }) {
					CheckedRow row;
					const bool first = (op == 0x8e) != att;
					for (unsigned r = 0; r < 6; ++r) {
						if (op == 0x8e && r == 1)
							continue;
						for (unsigned rm = 0; rm < 8;
						     ++rm) {
							const uint8_t mr =
								uint8_t(0xc0 +
									r * 8 +
									rm);
							uint8_t bytes[] = {
								0x66,
								uint8_t(op), mr
							};
							auto &insn = decode(
								bytes, 2);
							auto &seg = segments[r];
							seg.reg =
								insn.detail->x86
									.operands[!first]
									.reg;
							const char *name = cs_reg_name(
								decoder.handle,
								seg.reg);
							if (!name ||
							    strlen(name) != 2)
								throw std::runtime_error(
									"unexpected segment name");
							seg.length = 2;
							strcpy(seg.name, name);
							const auto &reg =
								names[1][rm];
							row.observe(describe(
								insn, op, 0, mr,
								first ? &seg :
									&reg,
								first ? &reg :
									&seg,
								false, false,
								false, 0, 0,
								att));
						}
					}
					plans[0][op] = uint16_t(
						(index(row) << 2) |
						(first ? X86_SIMPLE_REG_RM :
							 X86_SIMPLE_RM_REG));
				}
			}
			for (unsigned op :
			     { 0x68, 0x6a, 0xcd, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8,
			       0xe0, 0xe1, 0xe2, 0xe3 }) {
				if ((op == 0xe8) && !prefix)
					continue;
				const unsigned n = op == 0x68 || op == 0xe8 ?
							   2u << prefix :
							   1;
				const bool relative =
					op == 0xe8 ||
					(op >= 0xe0 && op <= 0xe3);
				CheckedRow row;
				for (unsigned v :
				     { 0u, 1u, 9u, 10u, 0x7fu, 0x80u, 0x8000u,
				       0x80000000u, UINT32_MAX }) {
					uint8_t bytes[] = { 0x66,
							    uint8_t(op),
							    uint8_t(v),
							    uint8_t(v >> 8),
							    uint8_t(v >> 16),
							    uint8_t(v >> 24) };
					auto &insn = decode(bytes, 1 + n);
					auto &x = insn.detail->x86;
					const unsigned i =
						(op >= 0xe4 && op <= 0xe7) &&
						(att == (op >= 0xe6));
					if (x.operands[i].type != X86_OP_IMM ||
					    x.encoding.imm_size != n ||
					    x.encoding.imm_offset != 1 + prefix)
						throw std::runtime_error(
							"unexpected 16-bit immediate");
					// This offset also comes from the input, not the row.
					x.encoding.imm_offset = 1;
					insn.op_str[0] = 0;
					x.operands[i].type = X86_OP_REG;
					x.operands[i].imm = 0;
					row.observe(describe(insn, op, 0, 0,
							     nullptr, nullptr));
				}
				plans[prefix][op] = uint16_t(
					(index(row) << 2) |
					(relative ? X86_SIMPLE_RELATIVE :
						    X86_SIMPLE_FIXED));
			}
			for (unsigned op : { 0xaf, 0xb6, 0xb7, 0xbe, 0xbf }) {
				CheckedRow pair;
				for (unsigned mr = 0xc0; mr <= 0xff; ++mr) {
					uint8_t bytes[] = { 0x66, 0x0f,
							    uint8_t(op),
							    uint8_t(mr) };
					auto &insn = decode(bytes, 3);
					auto &x = insn.detail->x86;
					if (x.encoding.modrm_offset !=
					    2 + prefix)
						throw std::runtime_error(
							"unexpected two-byte ModR/M offset");
					x.encoding.modrm_offset = 2;
					const auto &dst =
						names[1 + prefix][(mr >> 3) & 7];
					const auto &src =
						names[op == 0xaf ? 1 + prefix :
								   op & 1]
						     [mr & 7];
					pair.observe(describe(insn, op, 0, mr,
							      att ? &src : &dst,
							      att ? &dst : &src,
							      false, false,
							      true, 0, 0, att));
				}
				escaped[prefix][op == 0xaf ? 4 :
							     ((op >> 2) & 2) +
								     (op & 1)] =
					index(pair);
			}
			// F6/F7 unary forms use one explicit operand. The ModR/M byte
			// selects both the operation and the implicit register effects.
			for (unsigned w = prefix; w < 2; ++w) {
				for (unsigned group = 2; group < 8; ++group) {
					CheckedRow row;
					const unsigned op = 0xf6 + w;
					for (unsigned rm = 0; rm < 8; ++rm) {
						const auto mr = uint8_t(
							0xc0 + group * 8 + rm);
						uint8_t bytes[] = { 0x66,
								    uint8_t(op),
								    mr };
						auto &insn = decode(bytes, 2);
						auto &x = insn.detail->x86;
						if (x.op_count != 1 ||
						    x.operands[0].reg !=
							    names[w ? 1 + prefix :
								      0][rm]
								    .reg)
							throw std::runtime_error(
								"unexpected unary operand");
						x.operands[0].reg =
							X86_REG_INVALID;
						insn.op_str[0] = 0;
						row.observe(describe(
							insn, op, 0, mr,
							nullptr, nullptr));
					}
					unary[w ? 1 + prefix : 0][group - 2] =
						index(row);
				}
			}
			for (unsigned op : { 0x9a, 0xea }) {
				CheckedRow row;
				unsigned n = prefix ? 4 : 2;
				for (unsigned fill : { 0u, 1u, 0x80u, 0xffu }) {
					uint8_t bytes[8] = { 0x66,
							     uint8_t(op) };
					memset(bytes + 2, fill, n + 2);
					auto &insn = decode(bytes, n + 3);
					auto &x = insn.detail->x86;
					if (x.op_count != 2 ||
					    x.encoding.imm_offset !=
						    1 + prefix + n ||
					    x.encoding.imm_size != 2)
						throw std::runtime_error(
							"unexpected far address");
					for (unsigned i = 0; i != 2; ++i) {
						if (x.operands[i].type !=
						    X86_OP_IMM)
							throw std::runtime_error(
								"unexpected far operand");
						x.operands[i].type = X86_OP_REG;
						x.operands[i].imm = 0;
					}
					insn.op_str[0] = 0;
					row.observe(describe(insn, op, 0, 0,
							     nullptr, nullptr));
				}
				plans[prefix][op] = uint16_t(index(row) << 2);
			}

			const auto &regs = names[1 + prefix];
			for (unsigned group = 0; group < 8; ++group) {
				CheckedRow row;
				for (unsigned rm = 0; rm < 8; ++rm) {
					const auto mr =
						uint8_t(0xc0 + 8 * group + rm);
					for (unsigned count = 0; count < 256;
					     ++count) {
						uint8_t bytes[] = {
							0x66, 0xc1, mr,
							uint8_t(count)
						};
						auto &insn = decode(bytes, 3);
						auto &x = insn.detail->x86;
						if (x.op_count != 2 ||
						    x.operands[att].reg !=
							    regs[rm].reg ||
						    x.operands[!att].type !=
							    X86_OP_IMM ||
						    x.operands[!att].imm !=
							    count)
							throw std::runtime_error(
								"unexpected shift operands");
						insn.op_str[0] = 0;
						x.operands[att].reg =
							X86_REG_INVALID;
						x.operands[!att].type =
							X86_OP_REG;
						x.operands[!att].imm = 0;
						row.observe(describe(
							insn, 0xc1, 0, mr,
							nullptr, nullptr));
					}
				}
				shifts[prefix][group] = index(row);
			}
		}
		std::cout << "\t{ .primary = {\n";
		for (const auto &bank : plans) {
			std::cout << "\t\t{\n";
			for (unsigned i = 0; i < 256; i += 16) {
				std::cout << "\t\t\t";
				for (unsigned j = 0; j < 16; ++j)
					std::cout << (j ? " " : "")
						  << bank[i + j] << ',';
				std::cout << '\n';
			}
			std::cout << "\t\t},\n";
		}
		std::cout << "\t}, .near_jcc = ";
		emit_array(std::cout, near_jcc);
		std::cout << ",\n\t.escaped = { ";
		emit_array(std::cout, escaped[0]);
		std::cout << ", ";
		emit_array(std::cout, escaped[1]);
		std::cout << " }";
		std::cout << ",\n\t.shift = { ";
		emit_array(std::cout, shifts[0]);
		std::cout << ", ";
		emit_array(std::cout, shifts[1]);
		std::cout << " },\n\t.unary = { ";
		emit_array(std::cout, unary[0]);
		std::cout << ", ";
		emit_array(std::cout, unary[1]);
		std::cout << ", ";
		emit_array(std::cout, unary[2]);
		std::cout << " } },\n";
	}
	std::cout
		<< "};\nstatic const struct Legacy16String legacy16_strings[2][2][2] = {\n";
	for (bool att : { false, true }) {
		Decoder &decoder = att ? gas : intel;
		std::cout << "\t{\n";
		for (bool rep : { false, true }) {
			std::cout << "\t\t{\n";
			for (unsigned op : { 0xa4, 0xa5 }) {
				uint8_t bytes[] = { 0xf3, uint8_t(op) };
				decoder.decode(bytes + !rep, 1 + rep, 1 + rep,
					       0);
				const auto &insn = *decoder.insn;
				const auto &d = *insn.detail;
				const auto &x = d.x86;
				uint16_t reads[5]{}, writes[3]{};
				if (d.regs_read_count > 5 ||
				    d.regs_write_count > 3 || d.groups_count ||
				    x.op_count != 2 ||
				    strlen(insn.mnemonic) >= 12 ||
				    strlen(insn.op_str) >= 36 ||
				    strpbrk(insn.mnemonic, "\n\r\t\\\"") ||
				    strpbrk(insn.op_str, "\n\r\t\\\""))
					throw std::runtime_error(
						"unexpected string record");
				std::copy_n(d.regs_read, d.regs_read_count,
					    reads);
				std::copy_n(d.regs_write, d.regs_write_count,
					    writes);
				std::cout << "\t\t\t{ " << insn.id << ", \""
					  << insn.mnemonic << "\", \""
					  << insn.op_str << "\", ";
				emit_array(std::cout, reads);
				std::cout << ", ";
				emit_array(std::cout, writes);
				std::cout
					<< ", " << unsigned(d.regs_read_count)
					<< ", " << unsigned(d.regs_write_count)
					<< ", UINT64_C(" << x.eflags << "), { ";
				for (unsigned i = 0; i != 2; ++i) {
					const auto &o = x.operands[i];
					if (o.type != X86_OP_MEM ||
					    o.mem.index || o.mem.disp ||
					    o.mem.scale != 1)
						throw std::runtime_error(
							"unexpected string operand");
					std::cout << (i ? ", " : "") << "{ "
						  << o.mem.segment << ", "
						  << o.mem.base << ", "
						  << unsigned(o.size) << ", "
						  << unsigned(o.access) << " }";
				}
				std::cout << " } },\n";
			}
			std::cout << "\t\t},\n";
		}
		std::cout << "\t},\n";
	}
	std::cout
		<< "};\nstatic const struct X86SimpleRegister legacy16_segments[6] = {\n";
	for (const auto &reg : segments)
		emit_register(reg);
	std::cout
		<< "};\nstatic const struct X86SimpleRegister legacy16_regs[3][8] = {\n";
	for (const auto &bank : names) {
		std::cout << "\t{\n";
		for (const auto &reg : bank)
			emit_register(reg);
		std::cout << "\t},\n";
	}
	std::cout
		<< "};\nstatic const struct X86SimpleOutput legacy16_rows[] = {\n";
	for (const auto &row : rows)
		std::cout << '\t' << row << ",\n";
	std::cout << "};\n";
}

void emit_test32(const PlanTable &plans, const RegisterTable &regs,
		 const std::vector<std::string> &rows)
{
	std::cout
		<< "/* Generated by suite/synctools/x86_simple_output.cpp --test32-registers. */\n\n"
		<< "static const struct X86SimpleOutput test32_rows[2] = {\n";
	for (unsigned opcode : { 0x84u, 0x85u })
		std::cout << '\t' << rows.at(plans[0][0][opcode] >> 2) << ",\n";
	std::cout
		<< "};\n\nstatic const struct X86SimpleRegister test32_regs[2][8] = {\n";
	for (unsigned bank : { 0u, 2u }) {
		std::cout << "\t{\n";
		for (unsigned reg = 0; reg < 8; ++reg)
			emit_register(regs[bank][reg]);
		std::cout << "\t},\n";
	}
	std::cout << "};\n";
}

void emit_tables(const PlanTable &plans, const RegisterTable &regs,
		 const std::vector<std::string> &rows)
{
	std::cout
		<< "/* Generated by suite/synctools/x86_simple_output.cpp. */\n\n"
		<< "static const uint16_t x86_simple_plans[2][4][256] = {\n";
	for (auto &mode : plans) {
		std::cout << "\t{\n";
		for (auto &prefix : mode) {
			std::cout << "\t\t{\n";
			for (unsigned j = 0; j < 256; j += 16) {
				std::cout << "\t\t\t";
				for (unsigned k = 0; k < 16; ++k)
					std::cout << (k ? " " : "")
						  << prefix[j + k] << ',';
				std::cout << '\n';
			}
			std::cout << "\t\t},\n";
		}
		std::cout << "\t},\n";
	}
	std::cout
		<< "};\n\nstatic const struct X86SimpleOutput x86_simple_outputs[] = {\n";
	for (const auto &v : rows)
		std::cout << '\t' << v << ",\n";
	std::cout
		<< "};\n\nstatic const struct X86SimpleRegister x86_simple_registers[4][16] = {\n";
	for (auto &names : regs) {
		std::cout << "\t{\n";
		for (auto &v : names)
			emit_register(v);
		std::cout << "\t},\n";
	}
	std::cout << "};\n";
}
bool decode_sse(Decoder &decoder, const uint8_t *code, size_t size)
{
	const uint8_t *cursor = code;
	size_t left = size;
	uint64_t ip = UINT64_MAX - 1;
	cs_insn &insn = *decoder.insn;
	insn.is_alias = insn.usesAliasDetails = insn.illegal = false;
	return cs_disasm_iter(decoder.handle, &cursor, &left, &ip, &insn) &&
	       !left && cursor == code + size && !insn.is_alias &&
	       !insn.usesAliasDetails && !insn.illegal;
}

// Use one record only when both operand order and every public detail field
// are uniform over the complete ModR/M and REX register space.
std::string describe_escaped_pair(Decoder &decoder, const X86SimpleRegister *regs,
			      unsigned opcode, unsigned rex, unsigned mr,
			      bool reverse, unsigned width, bool att = false)
{
	uint8_t bytes[] = { uint8_t(rex), 0x0f, uint8_t(opcode), uint8_t(mr) };
	if (!decode_sse(decoder, bytes + !rex, sizeof(bytes) - !rex))
		return {};
	const cs_insn &insn = *decoder.insn;
	const auto &operands = insn.detail->x86;
	if (width && (operands.op_count != 2 || operands.operands[0].size != width ||
		      operands.operands[1].size != width))
		return {};
	const unsigned reg = ((mr >> 3) & 7) | ((rex & 4) << 1);
	const unsigned rm = (mr & 7) | ((rex & 1) << 3);
	return describe(insn, uint8_t(opcode), uint8_t(rex), uint8_t(mr),
			&regs[reverse ? rm : reg], &regs[reverse ? reg : rm],
			false, false, true, 0, 0, att);
}

// The ordinary MOV decoder supplies the address for the same ModR/M and SIB.
bool supports_packed_memory(Decoder &decoder, unsigned opcode, bool reverse,
			    int selector = -1,
			    std::string *memory_row = nullptr,
			    uint8_t mandatory = 0)
{
	const bool vex = selector >= 0;
	const unsigned width_bytes = vex && (selector & 4) ? 32 : 16;
	for (unsigned prefix = 0; prefix <= (vex ? 1u : 16u); ++prefix) {
		const auto rex = uint8_t(vex ? (0x40 | (prefix << 2)) :
					       (prefix ? 0x3f + prefix : 0));
		for (unsigned field = 0; field < 8; ++field) {
			uint8_t code[] = { rex,
					   0x0f,
					   uint8_t(opcode),
					   uint8_t(0xc0 | (field << 3)),
					   0,
					   0,
					   0,
					   0,
					   0 };
			if (vex) {
				code[0] = 0xc5;
				code[1] = uint8_t((prefix ? 0 : 0x80) | 0x78 |
						  selector);
			}
			const unsigned start = !rex, header = 4 - start;
			auto decode_packed = [&](unsigned length) {
				if (!mandatory)
					return decode_sse(decoder, code + start,
							  length);
				uint8_t encoded[1 + sizeof(code)] = { mandatory };
				std::memcpy(encoded + 1, code + start, length);
				return decode_sse(decoder, encoded, length + 1);
			};
			if (!decode_packed(header))
				return false;
			const cs_insn &insn = *decoder.insn;
			const auto id = insn.id;
			const std::string mnemonic = insn.mnemonic;
			const cs_detail reg_detail = *insn.detail;
			const cs_insn reg_insn = insn;
			const auto &reg_op =
				reg_detail.x86.operands[reverse ? 1 : 0];
			const auto &rm_op =
				reg_detail.x86.operands[reverse ? 0 : 1];
			if (rm_op.type != X86_OP_REG ||
			    rm_op.size != width_bytes ||
			    reg_op.type != X86_OP_REG)
				return false;
			if (memory_row) {
				const unsigned first = width_bytes == 32 ?
							       X86_REG_YMM0 :
							       X86_REG_XMM0;
				if (unsigned(reg_op.reg) !=
					    first + ((rex & 4) << 1) + field ||
				    unsigned(rm_op.reg) !=
					    first + ((rex & 1) << 3) ||
				    reg_op.size != width_bytes)
					return false;
			}
			const std::string reg =
				cs_reg_name(decoder.handle, reg_op.reg);
			for (unsigned mod = 0; mod < 3; ++mod) {
				for (unsigned rm = 0; rm < 8; ++rm) {
					const bool sib = rm == 4;
					if (sib && (rex & 2))
						continue;
					const unsigned width =
						(mod == 2 ||
						 (!mod && rm == 5)) ?
							4 :
							mod;
					const auto mr = uint8_t(
						(mod << 6) | (field << 3) | rm);
					code[3] = mr;
					code[4] = 0x24;
					const uint8_t disp[] = { 0x99, 0xba,
								 0xdc, 0xfe };
					std::memcpy(code + 4 + sib, disp,
						    width);
					const unsigned length =
						header + sib + width;
					uint8_t mov[8] = { rex, 0x8b };
					std::memcpy(mov + 2, code + 3,
						    1 + sib + width);
					if (!decode_sse(decoder, mov + start,
							length - 1))
						return false;
					const cs_x86 addr = insn.detail->x86;
					const char *bracket =
						std::strchr(insn.op_str, '[');
					if (!bracket ||
					    addr.operands[1].type != X86_OP_MEM)
						return false;
					const std::string address(bracket);
					if (!decode_packed(length) || insn.id != id ||
					    mnemonic != insn.mnemonic)
						return false;
					const auto &memory = insn.detail->x86.operands[reverse ? 0 : 1];
					const unsigned width_bytes_mem = mandatory ? memory.size : width_bytes;
					const char *size_name =
						width_bytes_mem == 4 ? "dword ptr " :
						width_bytes_mem == 8 ? "qword ptr " :
						width_bytes_mem == 16 ? "xmmword ptr " :
						width_bytes_mem == 32 ? "ymmword ptr " : nullptr;
					if (memory.type != X86_OP_MEM || !size_name ||
					    (mandatory && width_bytes_mem > 16))
						return false;
					const std::string mem = size_name + address;
					if ((reverse ? mem + ", " + reg : reg + ", " + mem) != insn.op_str)
						return false;
					cs_detail expected = reg_detail;
					if (memory_row) {
						if (mandatory)
							expected.x86.operands[reverse ? 0 : 1].size =
								uint8_t(width_bytes_mem);
						/* The memory encoding can have different group membership and
						 * operand access from the same opcode's register encoding. */
						std::memcpy(&expected,
							    insn.detail,
							    offsetof(cs_detail,
								     x86));
						expected.x86.eflags =
							insn.detail->x86.eflags;
						X86SimpleRegister regs[2]{};
						for (unsigned i = 0; i < 2;
						     ++i) {
							expected.x86.operands[i]
								.access =
								insn.detail->x86
									.operands[i]
									.access;
							const auto reg =
								expected.x86
									.operands[i]
									.reg;
							regs[i].reg =
								uint16_t(reg);
							std::strcpy(
								regs[i].name,
								cs_reg_name(
									decoder.handle,
									reg));
						}
						cs_insn normalized = reg_insn;
						normalized.detail = &expected;
						const auto fields = describe(
							normalized,
							uint8_t(opcode), rex,
							reg_detail.x86.modrm,
							&regs[0], &regs[1],
							false, false, true,
							vex ? code[1] : 0,
							mandatory);
						if (fields.empty() ||
						    (!memory_row->empty() &&
						     *memory_row != fields))
							return false;
						*memory_row = fields;
					}
					auto &x = expected.x86;
					auto &op = x.operands[reverse ? 0 : 1];
					op.type = X86_OP_MEM;
					op.mem = addr.operands[1].mem;
					x.modrm = mr;
					x.sib = addr.sib;
					x.sib_base = addr.sib_base;
					x.sib_index = addr.sib_index;
					x.sib_scale = addr.sib_scale;
					x.disp = addr.disp;
					x.encoding.disp_size =
						addr.encoding.disp_size;
					x.encoding.disp_offset =
						width ? addr.encoding.disp_offset +
								1 + (mandatory != 0) :
							0;
					if (std::memcmp(&expected, insn.detail,
							offsetof(cs_detail,
								 x86) +
								sizeof(cs_x86)))
						return false;
				}
			}
		}
	}
	return true;
}

// These transfers can have a different register form or no register form.
std::string packed_transfer(Decoder &decoder, unsigned opcode,
			    bool reverse, int rex_w)
{
	CheckedRow fields;
	for (uint8_t lead = 0x3f; lead < 0x50; ++lead) {
		const uint8_t rex = lead == 0x3f ? 0 : lead;
		if (rex_w >= 0 && ((rex >> 3) & 1) != rex_w)
			continue;
		for (unsigned mod = 0; mod < 3; ++mod) {
			for (unsigned field = 0; field < 8; ++field) {
				for (unsigned rm = 0; rm < 8; ++rm) {
					uint8_t code[] = { 0x66, rex, 0x0f, uint8_t(opcode),
						uint8_t((mod << 6) | (field << 3) | rm),
						0x24, 0xfe, 0x80, 0x7f, 0x81 };
					const bool sib = rm == 4;
					const unsigned disp = mod == 2 || (!mod && rm == 5) ? 4 : mod;
					if (!rex)
						std::memmove(code + 1, code + 2, sizeof(code) - 2);
					const unsigned offset = 4 + (rex != 0);
					const unsigned length = offset + sib + disp;
					if (!decode_sse(decoder, code, length))
						throw std::runtime_error("invalid legacy packed transfer");
					const cs_insn &insn = *decoder.insn;
					cs_detail detail = *insn.detail;
					cs_x86 &x = detail.x86;
					cs_x86_op &reg = x.operands[reverse], &mem = x.operands[!reverse];
					const unsigned number = field | ((rex & 4) << 1);
					if (x.op_count != 2 || reg.type != X86_OP_REG ||
					    reg.reg != X86_REG_XMM0 + number || reg.size != 16 ||
					    mem.type != X86_OP_MEM || (mem.size != 4 && mem.size != 8))
						throw std::runtime_error("unexpected packed transfer operands");
					// Normalize the fields supplied by the shared address writer.
					const uint8_t modrm = code[offset - 1];
					x.disp = x.sib = x.sib_scale = 0;
					x.sib_base = x.sib_index = X86_REG_INVALID;
					x.encoding.disp_offset = x.encoding.disp_size = 0;
					const uint8_t size = mem.size;
					const cs_ac_type access = mem.access;
					std::memset(&mem, 0, sizeof(mem));
					mem.type = X86_OP_REG;
					mem.size = size;
					mem.access = access;

					X86SimpleRegister names[2]{};
					names[reverse].reg = uint16_t(reg.reg);
					std::strcpy(names[reverse].name, "xmm0");
					std::strcpy(names[!reverse].name, "rax");
					cs_insn record = insn;
					record.detail = &detail;
					std::strcpy(record.op_str, reverse ? "rax, xmm0" : "xmm0, rax");
					fields.observe(describe(record, uint8_t(opcode), rex, modrm,
							&names[0], &names[1], false, false, true, 0, 0x66));
				}
			}
		}
	}
	if (!fields.encodings)
		throw std::runtime_error("unrepresentable legacy packed transfer");
	return "{ " + fields.fields + (reverse ? ", true, true }" : ", false, true }");
}

void emit_packed_memory(Decoder &decoder, bool legacy)
{
	std::vector<std::string> rows{ "{ { 0 }, false, false }" };
	unsigned plans[8][256]{};
	const uint8_t prefixes[] = { 0x66, 0xf2, 0xf3 };
	const unsigned blocks = legacy ? 3 : 8;
	for (unsigned flags = 0; flags < blocks; ++flags) {
		for (unsigned opcode = 0; opcode < 256; ++opcode) {
			for (bool reverse : { false, true }) {
				std::string row;
				if (!supports_packed_memory(
					    decoder, opcode, reverse,
					    legacy ? -1 : int(flags), &row, legacy ? prefixes[flags] : 0))
					continue;
				row = "{ " + row +
				      (reverse ? ", true, true }" :
						 ", false, true }");
				auto found = std::find(rows.begin(), rows.end(),
						       row);
				plans[flags][opcode] =
					unsigned(found - rows.begin());
				if (found == rows.end())
					rows.push_back(row);
				break;
			}
		}
	}
	const unsigned first_transfer = unsigned(rows.size());
	unsigned width_transfer = 0;
	if (legacy) {
		for (unsigned opcode : { 0x12u, 0x13u, 0x16u, 0x17u }) {
			if (plans[0][opcode])
				throw std::runtime_error("duplicate packed transfer");
			plans[0][opcode] = unsigned(rows.size());
			rows.push_back(packed_transfer(decoder, opcode, opcode & 1, -1));
		}
		width_transfer = unsigned(rows.size());
		for (unsigned opcode : { 0x6eu, 0x7eu }) {
			if (plans[0][opcode])
				throw std::runtime_error("duplicate packed MOVD/MOVQ");
			plans[0][opcode] = unsigned(rows.size());
			for (int wide : { 0, 1 })
				rows.push_back(packed_transfer(decoder, opcode, opcode == 0x7e, wide));
		}
	}
	if (rows.size() > 256 ||
	    (legacy ? !plans[0][0x58] || !plans[0][0x6f] || !plans[2][0x6f] :
		    !plans[0][0x10] || !plans[4][0x29] || !plans[5][0x6f]))
		throw std::runtime_error("unexpected packed memory rows");
	const char *name = legacy ? "legacy" : "vex64";
	std::cout << "/* Generated by x86_simple_output.cpp --" << name
		  << "-packed-memory. */\n";
	if (legacy) {
		std::printf("enum { X86_LEGACY_TRANSFER_FIRST = %u, X86_LEGACY_TRANSFER_WIDTH = %u };\n",
			    first_transfer, width_transfer);
		std::puts("#ifdef X86_LEGACY_TRANSFER_DATA");
		std::puts("static const struct X86SseRegisterOutput legacy_transfer_rows[] X86_LEGACY_TRANSFER_DATA = {");
		for (unsigned i = first_transfer; i < rows.size(); ++i)
			std::cout << '\t' << rows[i] << ",\n";
		std::puts("};\n#endif");
	}
	std::cout << "static const struct X86SseRegisterOutput " << name
		  << "_packed_rows[] = {\n";
	for (unsigned i = 0; i < first_transfer; ++i)
		std::cout << '\t' << rows[i] << ",\n";
	std::cout << "};\nstatic const uint8_t " << name << "_packed_plans["
		  << blocks << "][256] = {\n";
	for (unsigned f = 0; f < blocks; ++f) {
		const auto &block = plans[f];
		std::cout << "\t{\n";
		for (unsigned i = 0; i < 256; i += 16) {
			std::cout << "\t\t";
			for (unsigned j = 0; j < 16; ++j)
				std::cout << (j ? " " : "") << block[i + j]
					  << ',';
			std::cout << '\n';
		}
		std::cout << "\t},\n";
	}
	std::cout << "};\n";
	std::cerr << rows.size() - 1 << " packed 64-bit " << name
		  << " memory rows\n";
}

// The sample chooses the operand order. Every register pair and applicable REX
// prefix must reproduce the same canonical detail before a plan is emitted.
std::string uniform_escaped_pair(Decoder &decoder,
				 const X86SimpleRegister *regs, unsigned opcode,
				 unsigned last_prefix,
				 unsigned width, bool &reverse,
				   unsigned first_prefix = 0, bool att = false)
{
	const unsigned sample_rex = first_prefix ? 0x3f + first_prefix : 0;
	auto sample = [&](bool order) {
		return describe_escaped_pair(decoder, regs, opcode, sample_rex,
					     0xd9, order, width, att);
	};
	reverse = false;
	std::string row = sample(reverse);
	if (row.empty()) {
		reverse = true;
		row = sample(reverse);
	}
	if (row.empty())
		return {};
	for (unsigned prefix = first_prefix; prefix <= last_prefix; ++prefix) {
		const unsigned rex = prefix ? 0x3f + prefix : 0;
		for (unsigned mr = 0xc0; mr <= 0xff; ++mr)
			if (describe_escaped_pair(decoder, regs, opcode, rex, mr,
						  reverse, width, att) != row)
				return {};
	}
	return row;
}

void emit_escaped_gpr64(Decoder &decoder, const RegisterTable &regs, bool att)
{
	std::cout << "/* Generated by x86_simple_output.cpp --escaped-gpr64-"
		  << (att ? "att" : "intel") << ". */\n"
		  << "static const struct X86SimpleOutput x86_escaped64_rows[2][17]"
		     " X86_ESCAPED64_DATA = {\n";
	for (unsigned wide = 0; wide < 2; ++wide) {
		std::cout << "\t{\n";
		for (unsigned row = 0; row < 17; ++row) {
			const unsigned opcode = row < 16 ? 0x40 + row : 0xa3;
			bool reverse = false;
			const auto fields = uniform_escaped_pair(
				decoder, regs[2 + wide], opcode, wide ? 16 : 8,
				wide ? 8 : 4, reverse, wide ? 9 : 0, att);
			if (fields.empty() || reverse != ((opcode == 0xa3) != att))
				throw std::runtime_error("unexpected AMD64 escaped register pair");
			std::cout << "\t\t" << fields << ",\n";
		}
		std::cout << "\t},\n";
	}
	std::cout << "};\n";
}

void emit_escaped_gpr32(Decoder &decoder, const X86SimpleRegister *regs)
{
	std::vector<std::string> rows{ "{ 0 }" };
	uint8_t plans[256]{};
	for (unsigned opcode = 0; opcode < 256; ++opcode) {
		bool reverse;
		auto row = uniform_escaped_pair(decoder, regs, opcode, 0, 4, reverse);
		if (row.empty())
			continue;
		if (rows.size() >= 128)
			throw std::runtime_error("escaped register row index overflow");
		plans[opcode] = uint8_t(rows.size() | (reverse ? 0x80 : 0));
		rows.push_back(row);
	}
	std::cout << "/* Generated by x86_simple_output.cpp --escaped-gpr32. */\n"
		  << "static const struct X86SimpleOutput x86_escaped_gpr_rows[] = {\n";
	for (const auto &row : rows)
		std::cout << '\t' << row << ",\n";
	std::cout << "};\nstatic const uint8_t x86_escaped_gpr_plans[256] = {\n";
	for (unsigned i = 0; i < 256; i += 16) {
		std::cout << '\t';
		for (unsigned j = i; j < i + 16; ++j)
			std::cout << (j == i ? "" : " ") << unsigned(plans[j]) << ',';
		std::cout << '\n';
	}
	std::cout << "};\n";
}

void emit_sse64_registers(Decoder &decoder)
{
	X86SimpleRegister regs[16]{};
	for (unsigned i = 0; i < 16; ++i) {
		auto &reg = regs[i];
		reg.reg = uint16_t(X86_REG_XMM0 + i);
		const char *name = cs_reg_name(decoder.handle, reg.reg);
		if (!name || std::strlen(name) >= sizeof(reg.name))
			throw std::runtime_error("invalid XMM register name");
		std::strcpy(reg.name, name);
	}
	std::vector<std::string> table(256);
	unsigned first = 256, last = 0, count = 0;
	for (unsigned opcode = 0; opcode < table.size(); ++opcode) {
		bool reverse = false;
		auto row = uniform_escaped_pair(decoder, regs, opcode, 16, 0,
					       reverse);
		if (!row.empty()) {
			table[opcode] = "{ " + row +
					(reverse ? ", true" : ", false") +
					(supports_packed_memory(decoder, opcode,
								reverse) ?
						 ", true }" :
						 ", false }");
			first = std::min(first, opcode);
			last = opcode;
			++count;
		}
	}
	if (table[0x28].empty() || table[0x58].empty() || table[0x59].empty())
		throw std::runtime_error("missing legacy SSE register forms");
	std::cout
		<< "/* Generated by x86_simple_output.cpp --sse64-registers. */\n"
		<< "#define X86_SSE_REGISTER_FIRST " << first << "u\n"
		<< "static const struct X86SseRegisterOutput x86_sse_register_outputs[] = {\n";
	for (unsigned opcode = first; opcode <= last; ++opcode)
		std::cout
			<< "\t"
			<< (table[opcode].empty() ? "{ { 0 }, false, false }" :
						    table[opcode])
			<< ",\n";
	std::cout << "};\n";
	std::cerr << count
		  << " SSE opcodes verified over every REX and register pair\n";
}

void emit_extend64(Decoder &decoder, const RegisterTable &regs)
{
	X86SimpleRegister words[16]{};
	std::cout
		<< "/* Generated by x86_simple_output.cpp --extend64. */\n"
		<< "static const struct X86SimpleRegister x86_extend64_words[16] = {\n";
	for (unsigned i = 0; i < 16; ++i) {
		const uint8_t code[] = { uint8_t(0x40 | (i >> 3)), 0x0f, 0xb7,
					 uint8_t(0xc0 | (i & 7)) };
		decoder.decode(code, sizeof(code), sizeof(code), 0);
		const auto &src = decoder.insn->detail->x86.operands[1];
		const char *name = cs_reg_name(decoder.handle, src.reg);
		if (src.type != X86_OP_REG || src.size != 2 || !name ||
		    strlen(name) >= sizeof(words[i].name))
			throw std::runtime_error(
				"invalid canonical word register");
		words[i].reg = src.reg;
		words[i].length = uint8_t(strlen(name));
		strcpy(words[i].name, name);
		std::cout << "\t{ " << unsigned(src.reg) << ", " << strlen(name)
			  << ", \"" << name << "\" },\n";
	}
	std::cout
		<< "};\nstatic const struct X86SimpleOutput x86_extend64[9] = {\n";
	for (unsigned form = 0; form < 9; ++form) {
		const bool escaped = form != 8;
		const uint8_t opcode = escaped ? uint8_t(0xb6 + (form & 1) +
							 ((form & 2) << 2)) :
						 0x63;
		CheckedRow row;
		for (unsigned prefix = 0; prefix <= 16; ++prefix) {
			const uint8_t rex = prefix ? uint8_t(0x3f + prefix) : 0;
			if (bool(rex & 8) != (form >= 4))
				continue;
			for (unsigned reg = 0; reg < 8; ++reg) {
				auto observe = [&](uint8_t mr,
						   const X86SimpleRegister *src) {
					uint8_t code[4];
					unsigned n = 0;
					if (rex)
						code[n++] = rex;
					if (escaped)
						code[n++] = 0x0f;
					code[n++] = opcode;
					code[n++] = mr;
					decoder.decode(code, n, n, 0);
					const auto *dest =
						src ? &regs[form >= 4 ? 3 : 2]
							   [((rex & 4) << 1) |
							    reg] :
						      nullptr;
					auto fields = describe(*decoder.insn,
							       opcode, rex, mr,
							       dest, src, false,
							       !src, escaped);
					if (fields.empty() ||
					    (row.encodings &&
					     fields != row.fields)) {
						std::cerr
							<< "unexpected widening record for form "
							<< form << ", REX "
							<< unsigned(rex)
							<< ", ModRM "
							<< unsigned(mr) << ": "
							<< decoder.insn->mnemonic
							<< " "
							<< decoder.insn->op_str
							<< " (canonical "
							<< fields << ", prior "
							<< row.fields << ")\n";
					}
					row.observe(fields);
				};
				for (unsigned rm = 0; rm < 8; ++rm) {
					const unsigned i = ((rex & 1) << 3) |
							   rm;
					const auto *src =
						!escaped     ? regs[2] :
						(opcode & 1) ? words :
							       regs[rex != 0];
					observe(uint8_t(0xc0 | reg << 3 | rm),
						&src[i]);
				}
				observe(uint8_t(reg << 3), nullptr);
			}
		}
		if (row.encodings != (form < 4 ? 9u : 8u) * 72)
			throw std::runtime_error(
				"incomplete amd64 widening coverage");
		std::cout << "\t" << row.fields << ",\n";
	}
	std::cout << "};\n";
}

void emit_extend32(Decoder &decoder, const RegisterTable &regs)
{
	X86SimpleRegister words[8]{};
	std::cout
		<< "/* Generated by x86_simple_output.cpp --extend32. */\n"
		<< "static const struct X86SimpleRegister x86_extend32_words[8] = {\n";
	for (unsigned i = 0; i < 8; ++i) {
		const uint8_t code[] = { 0x0f, 0xb7, uint8_t(0xc0 + i) };
		decoder.decode(code, sizeof(code), sizeof(code), 0);
		const auto &src = decoder.insn->detail->x86.operands[1];
		const char *name = cs_reg_name(decoder.handle, src.reg);
		if (src.type != X86_OP_REG || src.size != 2 || !name ||
		    strlen(name) >= sizeof(words[i].name))
			throw std::runtime_error(
				"invalid canonical 16-bit source");
		words[i].reg = src.reg;
		words[i].length = uint8_t(strlen(name));
		strcpy(words[i].name, name);
		std::cout << "\t{ " << unsigned(src.reg) << ", " << strlen(name)
			  << ", \"" << name << "\" },\n";
	}
	std::cout
		<< "};\nstatic const struct X86SimpleOutput x86_extend32[4] = {\n";
	for (uint8_t opcode : { 0xb6, 0xb7, 0xbe, 0xbf }) {
		CheckedRow row;
		for (unsigned reg = 0; reg < 8; ++reg) {
			for (unsigned rm = 0; rm < 8; ++rm) {
				const uint8_t mr =
					uint8_t(0xc0 | reg << 3 | rm);
				const uint8_t code[] = { 0x0f, opcode, mr };
				decoder.decode(code, sizeof(code), sizeof(code),
					       0);
				const auto &src =
					(opcode & 1 ? words : regs[0])[rm];
				row.observe(describe(*decoder.insn, opcode, 0,
						     mr, &regs[2][reg], &src,
						     false, false, true));
			}
			const uint8_t mr = uint8_t(reg << 3);
			const uint8_t mem[] = { 0x0f, opcode, mr };
			decoder.decode(mem, sizeof(mem), sizeof(mem), 0);
			row.observe(describe(*decoder.insn, opcode, 0, mr,
					     nullptr, nullptr, false, true,
					     true));
		}
		if (row.encodings != 72)
			throw std::runtime_error(
				"inconsistent i386 extension operands");
		std::cout << "\t" << row.fields << ",\n";
	}
	std::cout << "};\n";
}

// The operand register varies while the rest of the public row must agree
// with the memory target for the same mode and group.
void check_indirect_register(Decoder &decoder, CheckedRow &row, unsigned id,
			     uint8_t rex, uint8_t mr, const X86SimpleRegister &reg)
{
	decode_pair(decoder, rex, 0xff, mr);
	cs_insn projected = *decoder.insn;
	cs_detail detail = *projected.detail;
	projected.detail = &detail;
	auto &op = detail.x86.operands[0];
	if (projected.id != id || detail.x86.op_count != 1 ||
	    op.type != X86_OP_REG || unsigned(op.reg) != reg.reg ||
	    std::strcmp(projected.op_str, reg.name))
		throw std::runtime_error("unexpected near indirect register target");
	op.reg = X86_REG_INVALID;
	projected.op_str[0] = 0;
	row.observe(describe(projected, 0xff, rex, mr, nullptr, nullptr));
}

void emit_indirect_memory(Decoder &decoder, const RegisterTable &regs)
{
	std::cout
		<< "/* Generated by x86_simple_output.cpp --indirect-memory. */\n"
		   "static const struct X86SimpleOutput x86_indirect_memory[2] = {\n";
	for (unsigned group : { 2u, 4u }) {
		const auto id = group == 2 ? X86_INS_CALL : X86_INS_JMP;
		auto row =
			check_ff_memory(decoder, 0, regs, false, group, id);
		if (!row.encodings)
			throw std::runtime_error(
				"missing i386 indirect branch operands");
		for (unsigned rm = 0; rm < 8; ++rm)
			check_indirect_register(decoder, row, id, 0,
						uint8_t(0xc0 | group << 3 | rm),
						regs[2][rm]);
		std::cout << "\t" << row.fields << ",\n";
	}
	std::cout << "};\n"
		     "#ifdef X86_MEMORY32_OUTPUT\n"
		     "static const struct X86SimpleOutput x86_unary_memory[] = {\n";
	for (unsigned group = 0; group < 2; ++group) {
		const auto id = group ? X86_INS_DEC : X86_INS_INC;
		const auto row = check_ff_memory(decoder, 0, regs, false, group, id);
		if (!row.encodings)
			throw std::runtime_error("missing i386 unary memory operand");
		std::cout << "\t" << row.fields << ",\n";
	}
	std::cout << "};\n#endif\n";
}

// Near indirect register and memory targets have the same access and implicit
// effects. Check the whole row for every REX and every register, including
// cases where the extension bits do not participate in operand selection.
void emit_indirect64(Decoder &decoder, const RegisterTable &regs)
{
	std::cout
		<< "/* Generated by x86_simple_output.cpp --indirect64. */\n"
		<< "static const struct X86SimpleOutput x86_indirect64[2][2] = {\n";
	for (unsigned prefix = 0; prefix < 2; ++prefix) {
		std::cout << "\t{\n";
		for (unsigned group : { 2u, 4u }) {
			const unsigned id = group == 2 ? X86_INS_CALL :
							 X86_INS_JMP;
			auto row = check_ff_memory(decoder, prefix, regs, true,
						   group, id);
			if (prefix)
				row.observe(check_ff_memory(decoder, 2, regs,
							    true, group, id)
						    .fields);
			const unsigned first = prefix ? 0x40 : 0;
			const unsigned last = prefix ? 0x4f : 0;
			for (unsigned rex = first; rex <= last; ++rex) {
				for (unsigned rm = 0; rm < 8; ++rm) {
					const uint8_t mr =
						uint8_t(0xc0 | group << 3 | rm);
					check_indirect_register(decoder, row, id, rex, mr,
								regs[3][(rex & 1) << 3 | rm]);
				}
			}
			std::cout << "\t\t" << row.fields << ",\n";
		}
		std::cout << "\t},\n";
	}
	std::cout << "};\n";
}

} // namespace

/* The high four bits select the allowed ModR/M.mod values. The FF
 * writer selects its /2, /4 or /6 memory row after operand admission. */
static void emit_i386_modrm_plans(const PlanTable &plans)
{
	std::cout << "\n#ifdef X86_I386_MODRM_PLANS\n"
		     "#ifdef X86_MIXED_PUBLIC_ITER_ROUTE\n"
		     "enum { X86_I386_PACKED = X86_PLAN_VECTOR };\n"
		     "#else\n"
		     "enum { X86_I386_PACKED = 0 };\n"
		     "#endif\n"
		     "static const uint16_t x86_i386_modrm_plans[2][256] = {\n";
	for (unsigned cls : { 0u, 3u }) {
		std::cout << "\t{\n";
		for (unsigned opcode = 0; opcode < 256; ++opcode) {
			const unsigned plan = plans[0][cls][opcode];
			if (plan >= 0x7f8 && plan < X86_PLAN_PUSH_IMMEDIATE)
				throw std::runtime_error("i386 output plan exceeds 11 bits");
			unsigned record = plan & 0x7ff;
			const unsigned form = plan & 3;
			if (form == X86_SIMPLE_REG_RM || form == X86_SIMPLE_RM_REG) {
				const bool pair_memory = pair_opcode(opcode) &&
							 (opcode & 0xfe) != 0x86;
				if (pair_memory || opcode == 0x8d || opcode == 0xff)
					record |= 0x7000;
				if (opcode != 0x8d && opcode != 0xff)
					record |= 0x8000;
			}
			if (opcode % 8 == 0)
				std::cout << "\t\t";
			// Use only vacant 0F slots. The existing vector writer owns
			// the ModR/M, address, and SHUFPS immediate checks.
			if (cls == 3 &&
			    (x86_packed_float(opcode) || opcode == 0xc6)) {
				if (record)
					throw std::runtime_error(
						"conflicting i386 vector plan");
				std::cout << "X86_I386_PACKED";
			} else
				std::cout << record;
			std::cout << ',' << (opcode % 8 == 7 ? '\n' : ' ');
		}
		std::cout << "\t},\n";
	}
	std::cout << "};\n#endif\n";
}

/* The low eleven bits form the regular row or a reserved immediate/vector
 * plan. Bits 12..15 admit ModR/M.mod, and bit 11 limits FF to push memory.
 * The optional indirect writer independently accepts FF /2 and /4. */
static void emit_amd64_modrm_plans(const PlanTable &plans)
{
	constexpr unsigned prefix_tag = 0x0800;
	std::cout << "\n#ifdef X86_AMD64_MODRM_PLANS\n"
		     "enum { X86_AMD64_PREFIX_TAG = " << prefix_tag << " };\n"
		     "static const uint16_t x86_amd64_modrm_plans[4][256] = {\n";
	for (unsigned cls = 0; cls < 4; ++cls) {
		const auto &prefix = plans[1][cls];
		std::cout << "\t{\n";
		for (unsigned opcode = 0; opcode < 256; ++opcode) {
			const unsigned plan = prefix[opcode];
			if (plan >= 0x7f8 && plan < X86_PLAN_PUSH_IMMEDIATE)
				throw std::runtime_error("x86-64 output plan exceeds 11 bits");
			unsigned record = plan & 0x7ff;
			const unsigned form = plan & 3;
			if (form == X86_SIMPLE_REG_RM || form == X86_SIMPLE_RM_REG) {
				const bool pair_memory = pair_opcode(opcode) &&
							 (opcode & 0xfe) != 0x86;
				if (pair_memory || opcode == 0x8d || opcode == 0xff)
					record |= 0x7000;
				if (opcode == 0xff)
					record |= 0x0800;
				else if (opcode != 0x8d)
					record |= 0x8000;
			}
			// Only the lead-byte row recognizes REX and the 0F escape.
			// Ordinary ModR/M records with bit 11 also admit a ModR/M mode.
			if (record / prefix_tag == 1)
				throw std::runtime_error("reserved x86-64 prefix descriptor");
			if (cls == 0 && (opcode == 0x0f || (opcode & 0xf0) == 0x40)) {
				if (record)
					throw std::runtime_error("unexpected instruction at x86-64 prefix");
				record = prefix_tag | (opcode == 0x0f ? 3 : 1 + ((opcode >> 3) & 1));
			}
			if (opcode % 8 == 0)
				std::cout << "\t\t";
			std::cout << record << ',' << (opcode % 8 == 7 ? '\n' : ' ');
		}
		std::cout << "\t},\n";
	}
	std::cout << "};\n#endif\n";
}

int main(int argc, char **argv)
{
	if (argc == 2 && std::strcmp(argv[1], "--legacy16") == 0) {
		emit_legacy16();
		return 0;
	}
	if (argc == 2 && std::strcmp(argv[1], "--att64-group1") == 0) {
		Decoder intel(CS_MODE_64), att(CS_MODE_64, CS_OPT_SYNTAX_ATT);
		RegisterTable regs{};
		describe_registers(intel, regs);
		emit_att64_group1(att, regs);
		return 0;
	}
	if (argc == 2 && std::strcmp(argv[1], "--att64-output") == 0) {
		Decoder intel(CS_MODE_64), att(CS_MODE_64, CS_OPT_SYNTAX_ATT);
		RegisterTable regs{};
		describe_registers(intel, regs);
		emit_att64_output(att, regs);
		return 0;
	}
	if (argc == 2 && std::strcmp(argv[1], "--vex64-packed-memory") == 0) {
		Decoder decoder(CS_MODE_64);
		emit_packed_memory(decoder, false);
		return 0;
	}
	if (argc == 2 && std::strcmp(argv[1], "--indirect64") == 0) {
		Decoder decoder(CS_MODE_64);
		RegisterTable regs{};
		describe_registers(decoder, regs);
		emit_indirect64(decoder, regs);
		return 0;
	}
	if (argc == 2 && std::strcmp(argv[1], "--legacy-packed-memory") == 0) {
		Decoder decoder(CS_MODE_64);
		emit_packed_memory(decoder, true);
		return 0;
	}
	if (argc == 2 && std::strcmp(argv[1], "--sse64-registers") == 0) {
		Decoder decoder(CS_MODE_64);
		emit_sse64_registers(decoder);
		return 0;
	}
	if (argc == 2 && (!std::strcmp(argv[1], "--escaped-gpr64-intel") ||
			  !std::strcmp(argv[1], "--escaped-gpr64-att"))) {
		const bool att = !std::strcmp(argv[1], "--escaped-gpr64-att");
		Decoder decoder(CS_MODE_64, att ? CS_OPT_SYNTAX_ATT : CS_OPT_SYNTAX_INTEL);
		RegisterTable regs{};
		describe_registers(decoder, regs);
		emit_escaped_gpr64(decoder, regs, att);
		return 0;
	}
	if (argc == 2 && !std::strcmp(argv[1], "--escaped-gpr32")) {
		Decoder x64(CS_MODE_64), x86(CS_MODE_32);
		RegisterTable regs{};
		describe_registers(x64, regs);
		emit_escaped_gpr32(x86, regs[2]);
		return 0;
	}
	const bool indirect = argc == 2 &&
			      std::strcmp(argv[1], "--indirect-memory") == 0;
	if (argc == 2 && std::strcmp(argv[1], "--extend64") == 0) {
		Decoder x64(CS_MODE_64);
		RegisterTable regs{};
		describe_registers(x64, regs);
		emit_extend64(x64, regs);
		return 0;
	}
	const bool extend = argc == 2 &&
			    std::strcmp(argv[1], "--extend32") == 0;
	const bool test32 = argc == 2 && std::strcmp(argv[1], "--test32-registers") == 0;
	const bool group3 = argc == 2 && std::strcmp(argv[1], "--group3-registers32") == 0;
	if (argc != 1 && !indirect && !extend && !test32 && !group3)
		throw std::runtime_error(
			"expected no arguments, --legacy16, --sse64-registers, --vex64-packed-memory, --legacy-packed-memory, --indirect-memory, --indirect64, --extend32, --extend64, --test32-registers, --group3-registers32 or --escaped-gpr32");
	Decoder x86(CS_MODE_32), x64(CS_MODE_64);
	RegisterTable regs{};
	describe_registers(x64, regs);
	if (group3) {
		emit_group3_registers(x86, regs);
		return 0;
	}
	if (extend) {
		emit_extend32(x86, regs);
		return 0;
	}
	if (indirect) {
		emit_indirect_memory(x86, regs);
		return 0;
	}
	PlanTable plans{};
	std::vector<std::string> rows{ initializer(X86SimpleOutput{}) };
	unsigned checked = 0, admitted = 0;
	for (unsigned wide = 0; wide < 2; ++wide) {
		Decoder &decoder = wide ? x64 : x86;
		for (unsigned cls = 0; cls < 4; ++cls) {
			if (!wide && (cls == 1 || cls == 2))
				continue;
			for (unsigned op = 0; op < 256; ++op) {
				X86SimpleForm form = X86_SIMPLE_FIXED;
				CheckedRow row;
				if (!cls && fixed_opcode(op, wide))
					row = check_fixed(decoder, op);
				else if (relative_opcode(cls, op)) {
					form = X86_SIMPLE_RELATIVE;
					row = check_relative(decoder, wide, cls,
							     op);
				} else if (cls != 3 && op == 0xff) {
					form = X86_SIMPLE_RM_REG;
					row = check_ff_memory(decoder, cls,
							      regs, wide, 6,
							      X86_INS_PUSH);
				} else if (cls != 3 && op == 0x8d) {
					form = X86_SIMPLE_REG_RM;
					row = check_lea(decoder, cls, regs,
							wide);
				} else if (cls != 3 && pair_opcode(op))
					row = check_pair(decoder, op, cls, regs,
							 form);
				else
					continue;
				auto index = static_cast<size_t>(
					std::find(rows.begin(), rows.end(),
						  row.fields) -
					rows.begin());
				if (index == rows.size())
					rows.push_back(row.fields);
				if (index >= (X86_PLAN_PUSH_IMMEDIATE >> 2))
					return 1;
				plans[wide][cls][op] = static_cast<uint16_t>(
					(index << 2) | form);
				checked += row.encodings;
				++admitted;
			}
		}
	}
	// Reserve unprefixed EVEX for its own verified vector output records.
	plans[0][0][0x66] = plans[1][0][0x66] = X86_PLAN_VECTOR;
	plans[0][3][0x1f] = plans[1][3][0x1f] = X86_PLAN_VECTOR;
	plans[0][0][0xf3] = plans[1][0][0xf3] = X86_PLAN_VECTOR;
	plans[1][0][0x62] = X86_PLAN_VECTOR;
	plans[1][0][0xc4] = X86_PLAN_VECTOR;
	plans[1][0][0xc5] = X86_PLAN_VECTOR;
	for (unsigned wide = 0; wide < 2; ++wide) {
		for (unsigned cls = 0; cls < (wide ? 3u : 1u); ++cls) {
			for (unsigned alu = 1; alu < 0x40; alu += 8) {
				if (!plans[wide][cls][alu])
					throw std::runtime_error(
						"missing group-1 register row");
			}
			plans[wide][cls][0x81] = X86_PLAN_GROUP1_IMMEDIATE;
			plans[wide][cls][0x83] = X86_PLAN_GROUP1_IMMEDIATE;
		}
	}
	for (unsigned wide = 0; wide < 2; ++wide) {
		// B8+rd with no REX.W uses an unsigned immediate and a 32-bit destination.
		for (unsigned cls = 0; cls <= wide; ++cls) {
			if (!plans[wide][cls][0x8b])
				throw std::runtime_error(
					"missing 32-bit register MOV row");
			for (unsigned opcode = 0xb8; opcode <= 0xbf; ++opcode)
				plans[wide][cls][opcode] =
					X86_PLAN_MOV_REG_IMM32;
		}
	}
	uint16_t shifts[2][3][8]{};
	for (unsigned wide = 0; wide < 2; ++wide) {
		Decoder &decoder = wide ? x64 : x86;
		for (unsigned cls = 0; cls < (wide ? 3u : 1u); ++cls) {
			plans[wide][cls][0xc1] = X86_PLAN_SHIFT_IMM8;
			for (unsigned group = 0; group < 8; ++group) {
				auto row =
					check_shift(decoder, cls, group, regs);
				size_t index = std::find(rows.begin(),
							 rows.end(),
							 row.fields) -
					       rows.begin();
				if (index >= (X86_PLAN_PUSH_IMMEDIATE >> 2))
					return 1;
				if (index == rows.size())
					rows.push_back(row.fields);
				shifts[wide][cls][group] = uint16_t(index);
				checked += row.encodings;
			}
		}
	}
	uint16_t pushes[2][2];
	for (unsigned wide = 0; wide < 2; ++wide) {
		Decoder &decoder = wide ? x64 : x86;
		for (unsigned index = 0; index < 2; ++index) {
			const unsigned op = index ? 0x6a : 0x68;
			CheckedRow row = check_push_immediate(decoder, op);
			if (rows.size() >= (X86_PLAN_PUSH_IMMEDIATE >> 2))
				return 1;
			pushes[wide][index] =
				static_cast<uint16_t>(rows.size());
			rows.push_back(row.fields);
			checked += row.encodings;
			plans[wide][0][op] = X86_PLAN_PUSH_IMMEDIATE;
		}
	}
	add_rex_stack(x64, regs, plans, rows, checked, admitted);
	if (test32) {
		emit_test32(plans, regs, rows);
		return 0;
	}
	emit_tables(plans, regs, rows);
	std::cout << "\nstatic const uint16_t x86_shift_rows[2][3][8] = {\n";
	for (const auto &mode : shifts) {
		std::cout << "\t{\n";
		for (const auto &cls : mode) {
			std::cout << "\t\t";
			emit_array(std::cout, cls);
			std::cout << ",\n";
		}
		std::cout << "\t},\n";
	}
	std::cout << "};\n";

	std::cout << "\nstatic const uint16_t x86_push_rows[2][2] = {\n";
	for (const auto &mode : pushes) {
		std::cout << "\t";
		emit_array(std::cout, mode);
		std::cout << ",\n";
	}
	std::cout << "};\n";

	emit_i386_modrm_plans(plans);
	emit_amd64_modrm_plans(plans);
	std::cerr << "records=" << rows.size() - 1 << " plans=" << admitted
		  << " encodings_checked=" << checked << " table_bytes="
		  << sizeof(plans) + sizeof(regs) +
			     rows.size() * sizeof(X86SimpleOutput)
		  << '\n';
}
