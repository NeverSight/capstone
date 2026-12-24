/// Capstone Disassembly Engine
/// SPDX-License-Identifier: BSD-3-Clause
///
/// Shared output tables, decision trees and the C emitter for x86_templates.cpp.

#ifndef CS_TEMPLATE_TABLES_H
#define CS_TEMPLATE_TABLES_H

#include "../../WordTemplate.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cinttypes>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace
{

[[noreturn]] void die(const char *format, ...)
{
	va_list args;
	va_start(args, format);
	vfprintf(stderr, format, args);
	va_end(args);
	fputc('\n', stderr);
	_Exit(1);
}

unsigned threadCount = std::max(1u, std::thread::hardware_concurrency());
bool verbose;

template <class Body> void parallel(size_t count, Body body)
{
	std::atomic<size_t> next{ 0 };
	std::vector<std::thread> pool;
	for (unsigned t = 0; t < threadCount; ++t)
		pool.emplace_back([&] {
			for (size_t i; (i = next.fetch_add(1)) < count;)
				body(i);
		});
	for (auto &thread : pool)
		thread.join();
}

uint64_t mix(uint64_t hash, uint64_t value)
{
	hash ^= value + 0x9e3779b97f4a7c15ull + (hash << 6) + (hash >> 2);
	hash *= 0xff51afd7ed558ccdull;
	return hash ^ (hash >> 33);
}

struct Key {
	uint64_t a = 0x243f6a8885a308d3ull, b = 0x13198a2e03707344ull;
	void add(uint64_t value)
	{
		a = mix(a, value);
		b = mix(b, value ^ 0xa5a5a5a5a5a5a5a5ull);
	}
	bool operator==(const Key &other) const
	{
		return a == other.a && b == other.b;
	}
};
struct KeyHash {
	size_t operator()(const Key &key) const
	{
		return key.a;
	}
};

/// What a row is looked up with.
typedef uint64_t Word;

/// A function of some bits of the word, one value per combination.
struct Cube {
	std::vector<uint8_t> bits; /* ascending */
	std::vector<uint32_t> values;
};

/// The value of a word that may get any row, because every row rejects it.
constexpr uint32_t anyRow = ~0u;

/// Drop the bits the values do not depend on.
void reduce(Cube &cube)
{
	for (size_t i = cube.bits.size(); i-- > 0;) {
		const size_t stride = size_t(1) << i, n = cube.values.size();
		bool same = true;
		for (size_t base = 0; same && base < n; base += 2 * stride)
			for (size_t at = base; at < base + stride; ++at) {
				const uint32_t a = cube.values[at],
					       b = cube.values[at + stride];
				if (a != b && a != anyRow && b != anyRow) {
					same = false;
					break;
				}
			}
		if (!same)
			continue;
		for (size_t base = 0, to = 0; base < n; base += 2 * stride)
			for (size_t at = base; at < base + stride; ++at) {
				const uint32_t a = cube.values[at],
					       b = cube.values[at + stride];
				cube.values[to++] = a == anyRow ? b : a;
			}
		cube.values.resize(n / 2);
		cube.bits.erase(cube.bits.begin() + i);
	}
	cube.values.shrink_to_fit();
}

inline Word deposit(uint32_t index, const std::vector<uint8_t> &bits)
{
	Word word = 0;
	for (size_t i = 0; i < bits.size(); ++i)
		word |= Word(index >> i & 1) << bits[i];
	return word;
}

uint32_t extract(Word word, const std::vector<uint8_t> &bits)
{
	uint32_t index = 0;
	for (size_t i = 0; i < bits.size(); ++i)
		index |= uint32_t(word >> bits[i] & 1) << i;
	return index;
}

inline std::vector<uint8_t> bitsOf(Word mask)
{
	std::vector<uint8_t> bits;
	for (unsigned i = 0; i < 64; ++i)
		if (mask >> i & 1)
			bits.push_back(uint8_t(i));
	return bits;
}

//===----------------------------------------------------------------------===//
// Shared tables
//===----------------------------------------------------------------------===//

/// Entries of several tables, shared where they agree. An entry no word
/// reaches agrees with everything.
template <class Entry> struct Pool {
	std::vector<Entry> entries;
	std::vector<uint8_t> known;
	std::multimap<Entry, uint32_t> starts;

	uint16_t add(const std::vector<Entry> &table,
		     const std::vector<uint8_t> &have)
	{
		size_t first = 0;
		while (first < table.size() && !have[first])
			++first;
		if (first == table.size())
			return 0;
		auto range = starts.equal_range(table[first]);
		for (auto at = range.first; at != range.second; ++at) {
			if (at->second < first)
				continue;
			const size_t base = at->second - first;
			if (base + table.size() > entries.size())
				continue;
			bool fits = true;
			for (size_t i = 0; fits && i < table.size(); ++i)
				fits = !have[i] || !known[base + i] ||
				       entries[base + i] == table[i];
			if (!fits)
				continue;
			for (size_t i = 0; i < table.size(); ++i)
				if (have[i] && !known[base + i]) {
					entries[base + i] = table[i];
					known[base + i] = 1;
					starts.emplace(table[i],
						       uint32_t(base + i));
				}
			return uint16_t(base);
		}
		const size_t base = entries.size();
		if (base + table.size() > 65536)
			die("shared table is full");
		for (size_t i = 0; i < table.size(); ++i) {
			entries.push_back(have[i] ? table[i] : Entry());
			known.push_back(have[i]);
			if (have[i])
				starts.emplace(table[i], uint32_t(base + i));
		}
		return uint16_t(base);
	}
};

template <class T>
uint32_t share(std::map<std::string, uint32_t> &known, std::vector<T> &all,
	       const T *items, size_t count)
{
	const std::string bytes((const char *)items, count * sizeof(T));
	auto at = known.emplace(bytes, uint32_t(all.size()));
	if (at.second)
		all.insert(all.end(), items, items + count);
	return at.first->second;
}

template <class T>
uint16_t share16(std::map<std::string, uint32_t> &known, std::vector<T> &all,
		 const T *items, size_t count)
{
	const uint32_t at = share(known, all, items, count);
	if (at > 0xffff)
		die("shared records are full");
	return uint16_t(at);
}

inline cs_word_field fieldOf(uint16_t base, unsigned low, unsigned length)
{
	cs_word_field f;
	f.base = base;
	f.shift = uint8_t(low);
	f.mask = uint8_t((1u << length) - 1);
	return f;
}

/// Let a table read a field that contains the one it reads now.
template <class Entry>
void widen(std::vector<Entry> &table, std::vector<uint8_t> &known, uint8_t &low,
	   uint8_t &length, unsigned newLow, unsigned newLength)
{
	std::vector<Entry> wide(size_t(1) << newLength);
	std::vector<uint8_t> have(size_t(1) << newLength);
	for (size_t i = 0; i < wide.size(); ++i) {
		const size_t from =
			length ? i >> (low - newLow) & ((1u << length) - 1) : 0;
		wide[i] = table[from];
		have[i] = known[from];
	}
	table = std::move(wide);
	known = std::move(have);
	low = uint8_t(newLow);
	length = uint8_t(newLength);
}

//===----------------------------------------------------------------------===//
// The decision tree
//===----------------------------------------------------------------------===//

/// The field that the first lookup of a block reads.
struct FirstField {
	uint16_t block;
	uint8_t low, length;
};

/// Words of ordinary programs by block, to choose those fields. Every word has
/// its share of all words of a program, averaged over the programs.
typedef std::map<uint64_t, double> Shares;
std::vector<Shares> corpus;

struct Tree {
	const char *name = "";
	const FirstField *fields = nullptr;
	size_t fieldCount = 0;
	std::vector<uint16_t> entries;
	std::vector<cs_word_node> root, nodes;
	std::unordered_map<cs_word_node, uint16_t> knownNodes;
	std::unordered_map<std::string, uint16_t> known;
	std::unordered_map<std::string, uint32_t> knownTables;

	/// How often a field has a value in ordinary code, roughly: small
	/// numbers are common, and so are zero and the last register.
	static double likely(uint32_t value, unsigned length)
	{
		double weight = 1;
		for (unsigned i = 0; i < length; ++i)
			weight *= value >> i & 1 ? 0.8 : 1.2;
		weight /= double(1u << length);
		if (!value || value == (1u << length) - 1)
			weight += 0.05;
		return weight;
	}

	/// The function for each value of the field.
	static std::vector<Cube> divide(const Cube &cube, unsigned low,
					unsigned length)
	{
		/* The bits of a field are neighbors in the index too. */
		std::vector<uint8_t> inside, outside;
		unsigned position = 0;
		for (size_t i = 0; i < cube.bits.size(); ++i)
			if (cube.bits[i] >= low &&
			    cube.bits[i] < low + length) {
				if (inside.empty())
					position = unsigned(i);
				inside.push_back(cube.bits[i]);
			} else
				outside.push_back(cube.bits[i]);
		std::vector<Cube> byInside(size_t(1) << inside.size());
		for (Cube &part : byInside) {
			part.bits = outside;
			part.values.resize(size_t(1) << outside.size());
		}
		const size_t run = size_t(1) << position;
		for (size_t from = 0, block = 0; from < cube.values.size();
		     block += run)
			for (Cube &part : byInside) {
				memcpy(&part.values[block], &cube.values[from],
				       run * sizeof(uint32_t));
				from += run;
			}
		for (Cube &part : byInside)
			reduce(part);
		std::vector<Cube> parts;
		for (Word value = 0; value < 1u << length; ++value)
			parts.push_back(
				byInside[extract(value << low, inside)]);
		return parts;
	}

	uint32_t place(const std::vector<uint16_t> &table)
	{
		const std::string bytes((const char *)table.data(),
					table.size() * 2);
		auto at = knownTables.emplace(bytes, uint32_t(entries.size()));
		if (at.second)
			entries.insert(entries.end(), table.begin(),
				       table.end());
		return at.first->second;
	}

	/// The field that settles most values at once, not knowing any program.
	static FirstField guess(const Cube &cube)
	{
		FirstField field = { 0, 0, 0 };
		double best = 1e300;
		eachField(cube, 11, [&](unsigned low, unsigned length) {
			const std::vector<Cube> parts =
				divide(cube, low, length);
			double open = 0, weights = 0;
			for (uint32_t v = 0; v < parts.size(); ++v) {
				const double weight = likely(v, length);
				weights += weight;
				if (!parts[v].bits.empty())
					open += weight *
						(1 +
						 0.05 * parts[v].bits.size());
			}
			/* The common blocks have a chosen first field. This
			 * is for all others, which should stay small. */
			const double cost =
				open / weights + 0.002 * double(parts.size());
			if (cost < best) {
				best = cost;
				field.low = uint8_t(low);
				field.length = uint8_t(length);
			}
		});
		return field;
	}

	template <class Body>
	static void eachField(const Cube &cube, unsigned longest, Body body)
	{
		for (unsigned low : cube.bits)
			for (unsigned length = 1; length <= longest; ++length)
				if (std::find(cube.bits.begin(),
					      cube.bits.end(),
					      uint8_t(low + length - 1)) !=
				    cube.bits.end())
					body(low, length);
	}

	/// The lookups that the given words take after reading the field.
	static double further(const Cube &cube, const Shares &words,
			      unsigned low, unsigned length)
	{
		const std::vector<Cube> parts = divide(cube, low, length);
		std::map<uint32_t, Shares> open;
		for (auto &entry : words) {
			const uint32_t value = uint32_t(entry.first >> low) &
					       (uint32_t(parts.size()) - 1);
			if (!parts[value].bits.empty())
				open[value].insert(entry);
		}
		double sum = 0;
		for (auto &entry : open) {
			for (auto &word : entry.second)
				sum += word.second;
			const Cube &part = parts[entry.first];
			const FirstField next = guess(part);
			sum += further(part, entry.second, next.low,
				       next.length);
		}
		return sum;
	}

	/// Print the field whose lookup settles most words of real programs at
	/// once, if that is worth it.
	void tune(uint32_t block, const Cube &cube, std::string &out) const
	{
		if (cube.bits.empty() || corpus[block].empty())
			return;
		double total = 0;
		for (auto &entry : corpus[block])
			total += entry.second;
		if (total < 1e-4)
			return;
		auto open = [&](unsigned low, unsigned length) {
			return further(cube, corpus[block], low, length);
		};
		/* One lookup more for a share of all instructions, against two
		 * bytes for every entry. */
		auto cost = [&](double left, unsigned length) {
			return left + double(size_t(1) << length) * 5e-8;
		};
		const FirstField old = guess(cube);
		double best =
			cost(open(old.low, old.length), old.length) - 2e-5;
		FirstField field = { uint16_t(block), 0, 0 };
		double left = 0;
		eachField(cube, 12, [&](unsigned low, unsigned length) {
			const double mine = open(low, length);
			if (cost(mine, length) >= best)
				return;
			best = cost(mine, length);
			left = mine;
			field.low = uint8_t(low);
			field.length = uint8_t(length);
		});
		if (!field.length)
			return;
		char line[128];
		snprintf(line, sizeof(line),
			 "\t{ 0x%03x, %u, %u }, /* %.2f%%, %.2f%% more */\n",
			 block, field.low, field.length, 100 * total,
			 100 * left);
		out = line;
	}

	/// Build the tree for a cube, with a given first field or the one that
	/// looks best without knowing any program.
	uint16_t build(const Cube &cube, const FirstField *given = nullptr)
	{
		if (cube.bits.empty()) {
			const uint32_t value = cube.values[0];
			if (value == anyRow)
				return 0;
			if (value >= CS_WORD_NODE)
				die("too many rows");
			return uint16_t(value);
		}
		std::string id((const char *)cube.bits.data(),
			       cube.bits.size());
		id.push_back(char(0xff));
		id.append((const char *)cube.values.data(),
			  cube.values.size() * sizeof(uint32_t));
		auto at = known.find(id);
		if (at != known.end())
			return at->second;

		const FirstField field = given ? *given : guess(cube);
		const std::vector<Cube> parts =
			divide(cube, field.low, field.length);
		std::vector<uint16_t> table;
		for (const Cube &part : parts)
			table.push_back(build(part));
		const cs_word_node node = CS_WORD_NODE_AT(
			place(table), (1u << field.length) - 1, field.low);
		const uint16_t result = uint16_t(CS_WORD_NODE | nodes.size());
		if (nodes.size() >= CS_WORD_NODE)
			die("too many nodes");
		nodes.push_back(node);
		known.emplace(id, result);
		return result;
	}

	/// Take over an entry of a tree built on its own.
	uint16_t adopt(const Tree &from, uint16_t entry,
		       std::unordered_map<uint16_t, uint16_t> &done)
	{
		if (!(entry & CS_WORD_NODE))
			return entry;
		auto at = done.find(entry);
		if (at != done.end())
			return at->second;
		const cs_word_node old = from.nodes[entry & ~CS_WORD_NODE];
		std::vector<uint16_t> table;
		for (uint32_t i = 0; i <= CS_WORD_NODE_MASK(old); ++i)
			table.push_back(adopt(
				from, from.entries[CS_WORD_NODE_BASE(old) + i],
				done));
		const cs_word_node node =
			CS_WORD_NODE_AT(place(table), CS_WORD_NODE_MASK(old),
					CS_WORD_NODE_SHIFT(old));
		if (nodes.size() >= CS_WORD_NODE)
			die("too many nodes");
		auto mine = knownNodes.emplace(node, uint16_t(CS_WORD_NODE |
							      nodes.size()));
		if (mine.second)
			nodes.push_back(node);
		done.emplace(entry, mine.first->second);
		return mine.first->second;
	}

	/// Build one tree per block in parallel, then join them in a fixed
	/// order. The description of a block is for verbose output.
	template <class Describe>
	void plant(const char *architecture, size_t blockCount,
		   const std::vector<uint32_t> &selected,
		   const std::vector<Cube> &cubes, Describe describe)
	{
		root.assign(blockCount, CS_WORD_NODE_AT(place({ 0 }), 0, 0));
		std::vector<Tree> alone(selected.size());
		std::vector<uint16_t> top(selected.size());
		if (!corpus.empty()) {
			std::vector<std::string> lines(selected.size());
			parallel(selected.size(), [&](size_t i) {
				tune(selected[i], cubes[selected[i]], lines[i]);
			});
			printf("const FirstField %s%s[] = {\n", architecture,
			       name);
			for (const std::string &line : lines)
				fputs(line.c_str(), stdout);
			printf("};\n\n");
			return;
		}
		parallel(selected.size(), [&](size_t i) {
			const FirstField *given = nullptr;
			for (size_t k = 0; k < fieldCount; ++k)
				if (fields[k].block == selected[i])
					given = &fields[k];
			top[i] = alone[i].build(cubes[selected[i]], given);
		});
		for (size_t i = 0; i < selected.size(); ++i) {
			const uint32_t block = selected[i];
			const size_t before = entries.size();
			std::unordered_map<uint16_t, uint16_t> done;
			const uint16_t entry = adopt(alone[i], top[i], done);
			root[block] =
				entry & CS_WORD_NODE ?
					nodes[entry & ~CS_WORD_NODE] :
					CS_WORD_NODE_AT(place({ entry }), 0, 0);
			alone[i] = Tree();
			if (verbose && entries.size() - before >= 2048)
				fprintf(stderr,
					"  %s %03x: %zu entries, %zu bits, %s\n",
					name, block, entries.size() - before,
					cubes[block].bits.size(),
					describe(block).c_str());
		}
		fprintf(stderr, "%s: %zu nodes, %zu entries\n", name,
			nodes.size(), entries.size());
	}
};

//===----------------------------------------------------------------------===//
// Output
//===----------------------------------------------------------------------===//

inline std::string quote(const std::string &s)
{
	std::string out = "\"";
	for (char c : s) {
		if (c == '"' || c == '\\')
			out += '\\';
		out += c;
	}
	return out + "\"";
}

/// All tables of an instruction set as one structure.
struct Writer {
	std::string members, text;
	size_t column = 0;

	void open(const char *type, const std::string &name, size_t count)
	{
		members += std::string("\tCS_WORD_PAGE ") + type + " " + name +
			   "[" + std::to_string(std::max<size_t>(1, count)) +
			   "];\n";
		text += "\t/* " + name + " */\n\t{\n";
	}
	void line(const std::string &s)
	{
		text += "\t" + s + "\n";
	}
	void item(const std::string &s)
	{
		if (!column)
			text += '\t';
		text += s;
		column += s.size() + 1;
		if (column > 72) {
			text += '\n';
			column = 0;
		} else
			text += ' ';
	}
	void close(size_t count)
	{
		if (!count)
			item("0");
		if (column)
			text.back() = '\n';
		column = 0;
		text += "\t},\n";
	}
	void directive(const char *s)
	{
		members += std::string(s) + "\n";
		text += std::string(s) + "\n";
	}
	/// The file with everything written so far.
	std::string structure(const std::string &name, const char *tool) const
	{
		return "/* Capstone Disassembly Engine */\n"
		       "/* SPDX-License-Identifier: BSD-3-Clause */\n"
		       "/* Generated by suite/synctools/" +
		       std::string(tool) + ". */\n\nstatic const struct " +
		       name + " {\n" + members + "} " + name + " = {\n" + text +
		       "};\n";
	}
	template <class T>
	void integers(const char *type, const std::string &name,
		      const std::vector<T> &items)
	{
		open(type, name, items.size());
		char buffer[32];
		for (T value : items) {
			if (sizeof(T) == 8)
				snprintf(buffer, sizeof(buffer),
					 "0x%" PRIx64 ",", uint64_t(value));
			else
				snprintf(buffer, sizeof(buffer), "%u,",
					 unsigned(value));
			item(buffer);
		}
		close(items.size());
	}
};

/// A brace list of numbers.
template <class... T> std::string braces(T... items)
{
	std::string s = "{";
	for (long long value : { (long long)items... })
		s += (s.size() > 1 ? "," : "") + std::to_string(value);
	return s + "}";
}

std::string fieldText(const cs_word_field &f)
{
	return braces(f.base, f.shift, f.mask);
}

inline void writeTree(Writer &out, const Tree &tree)
{
	const std::string name = tree.name;
	out.integers("cs_word_node", name + "_root", tree.root);
	out.integers("cs_word_node", name + "_nodes", tree.nodes);
	out.integers("uint16_t", name + "_entries", tree.entries);
}

/// The records of cs_detail, and the patches some of them add.
inline void writeDetails(Writer &out, const std::vector<cs_word_detail> &details,
		  const std::vector<cs_word_more_patch> &morePatches)
{
	out.open("cs_word_detail", "word_details", details.size());
	for (const cs_word_detail &d : details) {
		std::string text = "{{";
		for (unsigned i = 0; i < 4; ++i)
			text += (i ? "," : "") +
				braces(d.value[i].base, d.value[i].offset);
		text += "}," +
			braces(d.regs_read[0], d.regs_read[1], d.regs_read[2],
			       d.regs_read[3]) +
			"," + std::to_string(d.regs_read_count) + ",0," +
			braces(d.regs_write[0], d.regs_write[1],
			       d.regs_write[2], d.regs_write[3]);
		for (unsigned value :
		     { unsigned(d.number), unsigned(d.number32),
		       unsigned(d.more), unsigned(d.regs_write_count) })
			text += "," + std::to_string(value);
		text += "," + braces(d.groups[0], d.groups[1], d.groups[2],
				     d.groups[3], d.groups[4], d.groups[5],
				     d.groups[6]);
		for (unsigned value :
		     { unsigned(d.groups_count), unsigned(d.writeback),
		       unsigned(d.op_count), unsigned(d.more_count),
		       unsigned(d.list) })
			text += "," + std::to_string(value);
		out.line(text + ",{0}},");
	}
	out.close(details.size());
	out.open("cs_word_more_patch", "word_more_patches", morePatches.size());
	for (const cs_word_more_patch &p : morePatches)
		out.item("{" + fieldText(p.value) + "," +
			 std::to_string(p.offset) + "," +
			 std::to_string(p.kind) + "},");
	out.close(morePatches.size());
}

void phase(const char *name)
{
	static auto start = std::chrono::steady_clock::now();
	fprintf(stderr, "[%6.1fs] %s\n",
		std::chrono::duration<double>(std::chrono::steady_clock::now() -
					      start)
			.count(),
		name);
}

/// Write a file, or compare it with what is there.
int save(const char *path, const std::string &text, bool check)
{
	if (check) {
		std::ifstream file(path, std::ios::binary);
		std::stringstream old;
		old << file.rdbuf();
		if (old.str() != text)
			die("%s is out of date", path);
		return 0;
	}
	std::ofstream file(path, std::ios::binary);
	file << text;
	file.close();
	phase("done");
	return file.good() ? 0 : 1;
}

} // namespace

#endif
