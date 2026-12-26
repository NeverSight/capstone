/// Capstone Disassembly Engine
/// SPDX-License-Identifier: BSD-3-Clause
///
/// Project the checked-in word decoder's scan and output trees into plans.
/// This tool only consumes the existing trees; it never samples instructions.

#include "../../arch/X86/X86WordTemplate.h"
#include "../../include/capstone/capstone.h"
#include <algorithm>
#include <cstddef>
#include <iterator>
#include "template_tables.h"
#include "../../arch/X86/X86GenWordTemplates32.inc"
#include "../../arch/X86/X86GenWordTemplates64.inc"

namespace
{

template <bool Rows = false, class Tables>
uint16_t lookup(const Tables &t, unsigned root, uint64_t word)
{
	cs_word_node node = Rows ? t.rows_root[root] : t.scan_root[root];
	for (;;) {
		const unsigned field = (word >> CS_WORD_NODE_SHIFT(node)) &
				       CS_WORD_NODE_MASK(node);
		const unsigned index = CS_WORD_NODE_BASE(node) + field;
		const uint16_t entry = Rows ? t.rows_entries[index] :
					      t.scan_entries[index];
		if (entry < CS_WORD_NODE)
			return entry;
		node = Rows ? t.rows_nodes[entry - CS_WORD_NODE] :
			      t.scan_nodes[entry - CS_WORD_NODE];
	}
}

/// Test every reachable branch, not just the first decision for an opcode.
template <bool Rows = false, class Tables>
uint64_t dependencies(const Tables &t, cs_word_node node)
{
	const unsigned mask = CS_WORD_NODE_MASK(node);
	uint64_t bits = uint64_t(mask) << CS_WORD_NODE_SHIFT(node);
	for (unsigned i = 0; i <= mask; ++i) {
		if (i & ~mask)
			continue;
		const unsigned index = CS_WORD_NODE_BASE(node) + i;
		const uint16_t entry = Rows ? t.rows_entries[index] :
					      t.scan_entries[index];
		if (entry >= CS_WORD_NODE) {
			const unsigned next = entry - CS_WORD_NODE;
			bits |= dependencies<Rows>(t,
						   Rows ? t.rows_nodes[next] :
							  t.scan_nodes[next]);
		} else if (Rows) {
			// Text and detail slots are read after the choice, not here.
			bits |= t.word_rows[entry].check_mask;
		}
	}
	return bits;
}

/// When there is a SIB, only its three base bits can affect the length.
/// Check all 65536 ModR/M and SIB pairs. The low 16 bits of the field
/// word must also be independent of the SIB, including the REX masks.
template <class Tables> uint64_t addresses(Writer &out, const Tables &t)
{
	uint64_t varies = 0;
	std::vector<uint8_t> bytes(2048);
	for (unsigned i = 0; i < 65536; ++i) {
		const uint64_t addr = x86_address(t.modrm, t.sib, i);
		// A projected output row also checks leaf guards. Account for
		// every bit a SIB can change, including the REX extension mask.
		const uint64_t delta = addr ^ t.modrm[i & 255];
		varies |= uint32_t(delta) |
			  (uint32_t(delta >> 32) &
			   (X86_WORD_REX_REGISTERS | X86_WORD_REX_BASE |
			    X86_WORD_REX_INDEX));
		const unsigned length = X86_ADDRESS_LENGTH(addr);
		if (i < bytes.size())
			bytes[i] = length;
		if (!(addr >> X86_WORD_MEMORY & 1) &&
		    (X86_ADDRESS_DISP(addr) ||
		     addr & (X86_ADDRESS_HAS_SIB | X86_ADDRESS_ABSOLUTE)))
			die("address fields on register form: %#x", i);
		if (!length || bytes[i & 2047] != length ||
		    ((addr ^ t.modrm[i & 255]) & (0xffff | X86_ADDRESS_NONE)))
			die("unprojectable ModR/M and SIB: %#x", i);
	}
	out.integers("uint8_t", "address_length", bytes);
	return varies;
}

/// The low three bits mask the address length and bits 3..6 hold the
/// base size. Bits 8..15 mask the ModR/M byte for the ID lookup.
/// A constant ID uses mask zero and indexes the identity prefix of ids.
template <class Tables> void primary(Writer &out, const Tables &t, bool wide)
{
	std::vector<uint32_t> plans;
	std::vector<uint16_t> ids(2048);
	for (unsigned i = 0; i < ids.size(); ++i)
		ids[i] = i;
	std::map<std::vector<uint16_t>, unsigned> indices;
	for (unsigned prefix = 0; prefix <= (wide ? 16 : 0); ++prefix) {
		const unsigned rex = prefix ? 15 + prefix : 0;
		for (unsigned root = 0; root < 512; ++root) {
			const uint32_t op = t.opcodes[root];
			if (op & (X86_OPCODE_OTHER | X86_OPCODE_GROUP3)) {
				plans.push_back(0);
				continue;
			}
			if (dependencies(t, t.scan_root[root]) >> 16)
				die("scan opcode %#x reads address or immediate",
				    root);
			const bool modrm = op & X86_OPCODE_MODRM;
			std::vector<uint16_t> row(256);
			for (unsigned i = 0; i < 256; ++i) {
				const uint64_t addr = modrm ? t.modrm[i] :
							      X86_ADDRESS_NONE;
				const uint32_t word =
					uint32_t(addr) |
					(t.rex[rex] & (addr >> 32));
				row[i] = lookup(t, root, word);
			}
			unsigned index = row.front(), mask = 0;
			if (index >= 2048 ||
			    !std::all_of(row.begin(), row.end(),
					 [index](uint16_t id) {
						 return id == index;
					 })) {
				auto item = indices.emplace(row, ids.size());
				if (item.second)
					ids.insert(ids.end(), row.begin(),
						   row.end());
				index = item.first->second;
				mask = 255;
			}
			const unsigned width = rex >> 3 & 1;
			const unsigned immediate =
				op >> X86_OPCODE_IMMEDIATE_SHIFT(width) & 15;
			const unsigned length = 1 + (root >> 8) + immediate;
			if (index > UINT16_MAX || length > 15)
				die("oversized scan plan");
			plans.push_back(index << 16 | mask << 8 | length << 3 |
					(modrm ? 7 : 0));
		}
	}
	// The masked x86 reader selects a REX bank before loading the plan.
	// Include its prefix in the base length to keep that addition off
	// the cursor dependency chain. Other readers can overlap it with
	// the plan lookup. Only one representation is compiled.
	if (wide) {
		auto total = plans;
		for (size_t i = 512; i < total.size(); ++i) {
			if (!total[i])
				continue;
			if (((total[i] >> 3) & 15) == 15)
				die("oversized REX scan plan");
			total[i] += 1u << 3;
		}
		// Number the prefixed banks by the low nibble of REX.
		// The unprefixed bank is the only one without the extra byte.
		std::rotate(total.begin(), total.begin() + 512, total.end());
		out.directive("#ifdef X86_MASKED");
		out.integers("uint32_t", "primary", total);
		out.directive("#else");
	}
	out.integers("uint32_t", "primary", plans);
	if (wide)
		out.directive("#endif");
	out.integers("uint16_t", "ids", ids);
}

bool emptyHead(const x86_word_row &r)
{
	uint64_t first;
	memcpy(&first, r.slot, sizeof(first));
	return !first;
}

constexpr size_t spare = offsetof(cs_detail, x86) + offsetof(cs_x86, operands) +
			 CS_WORD_COPIED_OPERANDS * sizeof(cs_x86_op);

/// Only the projected detail writers specialize numeric output. Do not
/// infer the presence of a patch from the printed operand count.
template <class Tables>
uint16_t writerFlags(const Tables &t, const x86_word_row &r, uint64_t word)
{
	const uint64_t kind =
		r.control &
		(X86_CONTROL_DISP | X86_CONTROL_IMMEDIATE | X86_CONTROL_TARGET);
	if (!x86_short_row(&r, word)) {
		if (kind &&
		    !(kind == X86_CONTROL_DISP &&
		      !X86_CONTROL_NARROW(r.control)) &&
		    !(kind == X86_CONTROL_IMMEDIATE &&
		      X86_CONTROL_LEFT(r.control) == 56 &&
		      X86_CONTROL_NARROW(r.control) == 56))
			die("unsupported direct number: %s", r.mnemonic);
		return 0;
	}
	/* The short writers read the numeric immediate directly from the
	 * input. No fragment or detail patch may select on its word bits. */
	for (const auto &slot : r.slot)
		if ((uint64_t(slot.mask) << (slot.shift & 63)) &
		    (UINT64_C(0xff) << X86_WORD_IMMEDIATE))
			die("short row selects an immediate byte: %s",
			    r.mnemonic);
	const bool empty = emptyHead(r);
	if (kind && kind != X86_CONTROL_IMMEDIATE &&
	    !(empty && kind == (X86_CONTROL_IMMEDIATE | X86_CONTROL_TARGET)))
		die("unsupported short number: %s", r.mnemonic);
	if (!empty && !kind &&
	    ((r.control >> X86_CONTROL_STYLE) ||
	     t.word_details[r.detail].number != spare))
		die("live number on plain row: %s", r.mnemonic);
	return X86_ROW_SHORT | (empty ? X86_ROW_NO_SLOTS : 0);
}

/// An empty text field can still carry a detail patch. The short writer
/// only skips stores into the first spare operand, never live fields.
template <class Tables> void checkShortRows(const Tables &t)
{
	if (std::size(t.word_rows) > X86_ROW_INDEX + 1)
		die("too many output rows");
	if (t.word_texts[0].length || t.word_wides[0].length)
		die("nonempty zero text");
	for (size_t i = 1; i < std::size(t.word_rows); ++i) {
		const auto &r = t.word_rows[i];
		if ((r.control &
		     (X86_CONTROL_SPECIAL | X86_CONTROL_SPECIAL_DETAIL)) ||
		    !x86_short_row(&r, 0))
			continue;
		const auto &record = t.word_details[r.detail];
		if ((emptyHead(r) && (record.value[0].offset != spare ||
				      record.value[1].offset != spare)) ||
		    record.value[2].offset != spare ||
		    record.value[3].offset != spare ||
		    record.op_count > CS_WORD_COPIED_OPERANDS ||
		    record.more_count)
			die("live patch on short output row: %s", r.mnemonic);
	}
}

/// Combine the opcode, the row tree and its guard for each primary-map
/// instruction. These plans do not use scan IDs: scan and output can
/// accept different encodings. Zero is always a miss, never a valid row.
template <class Tables>
void outputs(Writer &out, const Tables &t, bool wide, uint64_t sibBits)
{
	std::vector<uint32_t> plans;
	const size_t count = sizeof(t.word_rows) / sizeof(t.word_rows[0]);
	if (sibBits & (UINT64_C(1) << X86_WORD_MEMORY))
		die("SIB changes memory form");
	std::vector<uint16_t> choices(count);
	std::map<std::vector<uint16_t>, size_t> known;
	for (unsigned prefix = 0; prefix <= (wide ? 16 : 0); ++prefix) {
		const unsigned rex = prefix ? 15 + prefix : 0;
		for (unsigned root = 0; root < 512; ++root) {
			const unsigned op = t.opcodes[root];
			if ((op & (X86_OPCODE_OTHER | X86_OPCODE_GROUP3)) ||
			    root == X86_WORD_PREDICATE_ROOT) {
				plans.push_back(0);
				continue;
			}
			if (!prefix &&
			    (dependencies<true>(t, t.rows_root[root]) &
			     (sibBits | (UINT64_C(0xff) << X86_WORD_IMMEDIATE))))
				die("output row %#x needs SIB or immediate before selection",
				    root);
			const bool modrm = op & X86_OPCODE_MODRM;
			std::vector<uint16_t> row(256);
			for (unsigned i = 0; i < 256; ++i) {
				const uint64_t addr = modrm ? t.modrm[i] :
							      X86_ADDRESS_NONE;
				const uint32_t word =
					uint32_t(addr) |
					(t.rex[rex] & (addr >> 32));
				const uint16_t index =
					lookup<true>(t, root, word);
				const auto &r = t.word_rows[index];
				if (!index ||
				    (word & r.check_mask) != r.check_value ||
				    (r.control & X86_CONTROL_SPECIAL))
					continue;
				const bool textOnly =
					r.control & X86_CONTROL_SPECIAL_DETAIL;
				row[x86_row_key(uint8_t(i))] =
					index |
					(textOnly ? X86_ROW_TEXT_ONLY :
						    writerFlags(t, r, word));
			}
			// Retain a bit iff changing that bit can change the choice.
			unsigned mask = 0;
			for (unsigned bit = 1; bit < 256; bit <<= 1)
				for (unsigned i = 0; i < 256; ++i)
					if (row[i] != row[i ^ bit]) {
						mask |= bit;
						break;
					}
			// Store a constant choice at its row index. If a different
			// form needs different flags, use the ordinary pool.
			size_t base = row.front() & X86_ROW_INDEX;
			if (!mask && !choices[base])
				choices[base] = row.front();
			if (mask || choices[base] != row.front()) {
				auto item = known.emplace(row, choices.size());
				if (item.second)
					choices.insert(choices.end(),
						       row.begin(),
						       row.begin() + mask + 1);
				base = item.first->second;
			}
			if (base > UINT16_MAX)
				die("oversized output plan");
			for (unsigned i = 0; i < 256; ++i)
				if (choices[base + (i & mask)] != row[i])
					die("incorrect output projection at %#x",
					    root);
			const unsigned width = rex >> 3 & 1;
			const unsigned immediate =
				op >> X86_OPCODE_IMMEDIATE_SHIFT(width) & 15;
			plans.push_back(uint32_t(base) << 16 | mask << 8 |
					immediate << 4 |
					(op & X86_OPCODE_MODRM));
		}
	}
	out.integers("uint32_t", "output_plans", plans);
	out.integers("uint16_t", "output_rows", choices);
}

/// For the common 66/F3/F2 0F encodings, admit a single ID only if every
/// REX register extension and ModR/M byte agrees. Distinguish W because
/// it can also change the immediate length. A missing entry is a miss,
/// including register groups and encodings requiring more prefixes.
template <class Tables> void secondary(Writer &out, const Tables &t, bool wide)
{
	std::vector<uint16_t> plans(3 * 512);
	for (unsigned group = 0; group < 3; ++group) {
		const unsigned prefix = group == 0 ? 1u << X86_WORD_OPSIZE :
						     group << X86_WORD_REPEAT;
		for (unsigned i = 0; i < 256; ++i) {
			const unsigned root = 256 + i;
			const uint32_t op = t.opcodes[root];
			if ((op & (X86_OPCODE_OTHER | X86_OPCODE_GROUP3)) ||
			    dependencies(t, t.scan_root[root]) >> 16)
				continue;
			const bool modrm = op & X86_OPCODE_MODRM;
			for (unsigned w = 0; w <= unsigned(wide); ++w) {
				const unsigned immediate =
					op >> X86_OPCODE_IMMEDIATE_SHIFT(
						      w +
						      (group == 0 ? 2 : 0)) &
					15;
				const uint16_t id = lookup(
					t, root, prefix | (w << X86_WORD_WIDE));
				if (!id || id >= 2048 || immediate > 1)
					continue;
				bool same = true;
				for (unsigned r = w ? 24 : 0;
				     r <= (wide ? (w ? 31 : 23) : 0);
				     r = r ? r + 1 : 16) {
					for (unsigned m = 0; m < 256; ++m) {
						const uint64_t addr =
							modrm ? t.modrm[m] :
								X86_ADDRESS_NONE;
						const uint32_t word =
							prefix |
							uint32_t(addr) |
							(t.rex[r] &
							 (addr >> 32));
						same &= id ==
							lookup(t, root, word);
					}
				}
				if (same)
					plans[group * 512 + w * 256 + i] =
						id << 5 | (modrm ? 14 : 0) |
						immediate;
			}
		}
	}
	out.integers("uint16_t", "secondary", plans);
}

constexpr uint64_t vectorFields =
	(1ull << X86_WORD_MEMORY) | (1ull << X86_WORD_WIDE) |
	(3ull << X86_WORD_REPEAT) | (1ull << X86_WORD_OPSIZE) |
	(15ull << X86_WORD_SECOND) | (1ull << X86_WORD_LENGTH);

uint64_t vectorWord(uint32_t op, unsigned selector)
{
	return uint64_t(selector & 3) << X86_WORD_REPEAT |
	       uint64_t(selector >> 2 & 1) << X86_WORD_LENGTH |
	       uint64_t(selector >> 3 & 1) << X86_WORD_WIDE |
	       uint64_t((op & X86_OPCODE_MODRM) && (selector & 16))
		       << X86_WORD_MEMORY;
}

/// A register pair followed by a memory operand takes an extra text
/// fragment and two more patches. Project only this exact sequence.
/// The displacement and the bracket are not additional register slots.
template <class Tables>
bool memoryPair(const Tables &t, const x86_word_row &r, uint64_t word)
{
	if (!(word & (1u << X86_WORD_MEMORY)) ||
	    r.control != (X86_CONTROL_SPECIAL | X86_CONTROL_SPECIAL_DETAIL))
		return false;
	const auto &d = t.word_details[r.detail];
	if (d.op_count != 3 || d.more_count != 2 || d.number != spare ||
	    d.value[3].offset != spare ||
	    r.more + 6u >= std::size(t.word_pieces) ||
	    d.more + 1u >= std::size(t.word_more_patches))
		return false;

	const auto *m = t.word_more_patches + d.more;
	constexpr size_t mem = offsetof(cs_detail, x86) +
			       offsetof(cs_x86, operands) +
			       2 * sizeof(cs_x86_op) + offsetof(cs_x86_op, mem);
	if (m[0].kind != X86_PATCH_PAIR ||
	    m[0].offset != mem + offsetof(x86_op_mem, index) ||
	    m[0].value.shift != X86_WORD_SCALE || m[0].value.mask != 255 ||
	    m[1].kind != X86_PATCH_NUMBER ||
	    m[1].offset != mem + offsetof(x86_op_mem, disp) ||
	    t.word_controls[m[1].value.base] != X86_CONTROL_DISP)
		return false;

	const auto *p = t.word_pieces + r.more;
	constexpr unsigned kinds[] = { X86_PIECE_TEXT, X86_PIECE_TEXT,
				       X86_PIECE_WIDE, X86_PIECE_TEXT,
				       X86_PIECE_DISP, X86_PIECE_TEXT,
				       X86_PIECE_END };
	for (size_t i = 0; i < std::size(kinds); ++i)
		if (p[i].kind != kinds[i])
			return false;
	for (unsigned i = 0; i < 3; ++i)
		if (p[i].value.shift != r.slot[i].shift ||
		    p[i].value.mask != r.slot[i].mask)
			return false;
	return p[3].value.shift == X86_WORD_SCALE && p[3].value.mask == 255 &&
	       !p[5].value.mask;
}

/// VEX output and scan can have different trees and different misses.
/// Project only leaves whose guards and indices depend on the selector
/// and vvvv alone. The actual address and registers still feed the writer.
template <class Tables> void vectorOutputs(Writer &out, const Tables &t)
{
	std::vector<uint16_t> rows(3 * 256 * 32);
	for (unsigned i = 0; i < 3 * 256; ++i) {
		const unsigned root = 256 * X86_MAP_VEX_0F + i;
		const uint32_t op = t.opcodes[root];
		if ((op & (X86_OPCODE_OTHER | X86_OPCODE_GROUP3)) ||
		    (dependencies<true>(t, t.rows_root[root]) & ~vectorFields))
			continue;
		for (unsigned selector = 0; selector < 32; ++selector) {
			const uint64_t word = vectorWord(op, selector);
			auto choice = [&](unsigned v) -> uint16_t {
				const uint64_t w =
					word | uint64_t(v) << X86_WORD_SECOND;
				const uint16_t index = lookup<true>(t, root, w);
				const auto &r = t.word_rows[index];
				if (!index ||
				    (w & r.check_mask) != r.check_value)
					return 0;
				if (r.control & (X86_CONTROL_SPECIAL |
						 X86_CONTROL_SPECIAL_DETAIL))
					return memoryPair(t, r, w) ?
						       index | X86_VEX_MEMORY_PAIR :
						       0;
				return index;
			};
			const uint16_t first = choice(0);
			if (!first)
				continue;
			bool same = true, reserved = true;
			for (unsigned v = 1; v < 16; ++v) {
				const uint16_t entry = choice(v);
				same &= entry == first;
				reserved &= entry == 0;
			}
			if (same || reserved) {
				uint16_t choice = first;
				if (!(first & X86_VEX_MEMORY_PAIR))
					choice |= writerFlags(
						t, t.word_rows[first], word);
				if (reserved)
					choice |= X86_VEX_ZERO_SECOND;
				rows[i * 32 + selector] = choice;
			}
		}
	}
	out.integers("uint16_t", "vex_rows", rows);
}

/// A direct VEX entry must agree for every value of vvvv, apart from
/// the reserved-vvvv check. Memory forms can reserve vvvv where the
/// register form of the same instruction has a third operand.
template <class Tables> void vectors(Writer &out, const Tables &t)
{
	std::vector<uint16_t> plans(3 * 256 * 32);
	std::vector<uint8_t> shapes(256);
	for (unsigned i = 0; i < 3 * 256; ++i) {
		const unsigned root = 256 * X86_MAP_VEX_0F + i;
		const uint32_t op = t.opcodes[root];
		if ((op & (X86_OPCODE_OTHER | X86_OPCODE_GROUP3)) ||
		    (dependencies(t, t.scan_root[root]) & ~vectorFields))
			continue;
		const bool modrm = op & X86_OPCODE_MODRM;
		bool seen = false;
		for (unsigned selector = 0; selector < 32; ++selector) {
			const unsigned width = selector >> 3 & 1;
			const unsigned immediate =
				op >> X86_OPCODE_IMMEDIATE_SHIFT(width) & 15;
			const uint64_t word = vectorWord(op, selector);
			const uint16_t id = lookup(t, root, word);
			if (!id || id >= 2048 || immediate > 1)
				continue;
			bool all = true, reserved = true;
			for (unsigned v = 1; v < 16; ++v) {
				const uint16_t entry = lookup(
					t, root,
					word | uint64_t(v) << X86_WORD_SECOND);
				all &= entry == id;
				reserved &= entry == 0;
			}
			if (!all && !reserved)
				continue;
			// Length need not wait for W, L, pp, or the register/memory
			// decision. Only successful entries can publish the length.
			const unsigned shape = (modrm ? 14 : 0) | immediate;
			if (i < 256) {
				if (seen && shapes[i] != shape)
					die("VEX length depends on selector: %#x",
					    root);
				shapes[i] = shape;
				seen = true;
			} else if (!modrm || immediate != (i >= 512))
				die("unexpected VEX map length: %#x", root);
			plans[i * 32 + selector] = id << 4 |
						   (reserved ? 15 : 0);
		}
	}
	out.integers("uint8_t", "vex_shape", shapes);
	out.integers("uint16_t", "vex", plans);
}

} // namespace

int main(int argc, char **argv)
{
	if (argc < 2 || argc > 3 || (argc == 3 && strcmp(argv[2], "--check")))
		die("usage: x86_word_scan FILE [--check]");
	Writer a, b;
	const uint64_t sib32 = addresses(a, X86_32_word_tables);
	const uint64_t sib64 = addresses(b, X86_64_word_tables);
	if (a.text != b.text)
		die("address lengths differ between 32- and 64-bit modes");
	b = Writer();
	checkShortRows(X86_32_word_tables);
	checkShortRows(X86_64_word_tables);
	primary(a, X86_32_word_tables, false);
	primary(b, X86_64_word_tables, true);
	secondary(a, X86_32_word_tables, false);
	secondary(b, X86_64_word_tables, true);
	vectors(b, X86_64_word_tables);
	vectorOutputs(b, X86_64_word_tables);
	outputs(a, X86_32_word_tables, false, sib32);
	outputs(b, X86_64_word_tables, true, sib64);
	return save(argv[1],
		    a.structure("x86_scan32", "x86_word_scan.cpp") + "\n" +
			    b.structure("x86_scan64", "x86_word_scan.cpp"),
		    argc == 3);
}
