#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Project common PE32 operand forms from the canonical AT&T writer."""

import argparse
import json
import random
import re
from pathlib import Path

from x86_mnemonic_sizes import ROW, SIZED_APPEND, TABLE, require, string_bytes
from x86_printer_dispatch import fragments

ROOT = Path(__file__).resolve().parents[2]
ACCESS = re.compile(r"X86_ACCESS_ENTRY\(UINT64_C\((0x[0-9a-f]+)\), ([0-9, ]+)\)")
VECTOR = re.compile(
    r"V?(?:MOVDQ[AU]|P(?:ADD[BWDQ]|SUB[BWDQ]|MULHW|MULLW|MADDWD|XOR|OR|ANDN?|"
    r"UNPCK[HL](?:BW|WD|DQ|QDQ)|CMP(?:EQ|GT)[BWDQ]|ACK(?:SS|US)(?:WB|DW)))Y?rr"
)
SCALAR = {
    "ADD32rr", "AND32rr", "CMP32rr", "MOV32rr", "OR32rr", "SUB32rr",
    "TEST32rr", "XOR32rr", "PUSH32r", "POP32r", "INC32r", "DEC32r",
}
PATHS = {(0,), (1, 0), (2, 0), (2, 1), (2, 1, 0)}
OPERAND = re.compile(r"printOperand\(MI, ([0-9]), O\);")


def writer_rows(writer):
    names = None
    words = None
    for column in TABLE.finditer(writer):
        entries = list(ROW.finditer(column[3]))
        require(entries and "".join(e[0] for e in entries) == column[3],
                "Unrecognized writer table entries")
        symbols = [e[4] for e in entries]
        shift = int(re.search(
            rf"Bits \|= (?:\(uint64_t\))?{column[2]}\[opcode\] << (\d+);", writer)[1])
        require(names is None or names == symbols, "AT&T writer columns disagree")
        values = [int(e[2]) << shift for e in entries]
        names = symbols
        words = values if words is None else [a | b for a, b in zip(words, values)]

    tail = writer[writer.index("  // Fragment 0"):]
    branch = re.compile(r"  if \(\(Bits >> (\d+)\) & 1\) \{\n(.*?)\n  \} else \{\n(.*?)\n  \}", re.S)

    def normalize(match):
        return (f"  switch ((uint32_t)((Bits >> {match[1]}) & 1)) {{\n"
                f"  default:\n  case 0:\n{match[3]}\n    break;\n"
                f"  case 1:\n{match[2]}\n    break;\n  }}")

    rules = fragments(branch.sub(normalize, tail))
    require(names and words and rules, "Empty AT&T writer")
    return names, words, rules


def writer_actions(code, rules):
    actions = []
    for off, mask, options in rules:
        actions.extend(options[(code >> off) & mask])
        if actions[-1] == "return;":
            break
    require(actions[-1] == "return;", "AT&T writer did not terminate")
    return actions[:-1]


def operand_steps(steps):
    for step in steps[1::2]:
        require(step == 'SStream_concat0(O, ", ");', f"Unexpected operand separator {step}")
    require(len(steps) % 2, "Missing AT&T operands")
    return steps[::2]


def operand_order(steps):
    operands = []
    for step in operand_steps(steps):
        parsed = OPERAND.fullmatch(step)
        require(parsed is not None, f"Unexpected action {step}")
        operands.append(int(parsed[1]))
    require(tuple(operands) in PATHS, "Unexpected AT&T operand order")
    return tuple(operands)


MEMORY = {
    "MOV32mr", "MOV32rm", "MOVDQAmr", "MOVDQArm", "MOVDQUmr", "MOVDQUrm",
    "PADDDrm", "PADDWrm", "PMADDWDrm", "PMULHWrm", "PMULLWrm", "PORrm",
    "VMOVDQAYmr", "VMOVDQAYrm", "VMOVDQUYmr", "VMOVDQUYrm", "VMOVDQUmr",
    "VMOVDQUrm", "VPADDDYrm", "VPADDWYrm", "VPMADDWDYrm", "VPMULHWYrm",
}
MEMORY_OPERAND = re.compile(r"printi(32|128|256)mem\(MI, ([0-2]), O\);")


def memory_layout(steps):
    operands = operand_steps(steps)
    memory = [i for i, step in enumerate(operands) if MEMORY_OPERAND.fullmatch(step)]
    require(len(memory) == 1, "Expected one AT&T memory operand")
    i = memory[0]
    count = len(operands)
    match = MEMORY_OPERAND.fullmatch(operands[i])
    width, address = map(int, match.groups())
    registers = tuple(int(OPERAND.fullmatch(op)[1]) for j, op in enumerate(operands) if j != i)
    require((i, count, address, registers) in {
        (0, 2, 1, (0,)), (0, 2, 2, (0,)), (0, 3, 2, (1, 0)), (1, 2, 0, (5,)),
    }, "Unrecognized AT&T memory operand order")
    return address | count << 2 | {32: 0, 128: 2, 256: 3}[width] << 4 | i << 6, count


def output_rows(register_opcodes, register_forms, memory_forms, opcode_count):
    require(len(register_forms) < 255, "AT&T formatter uses byte selectors")
    rows = []
    deltas = [0]
    selected = {}
    for form, (text, operands, access) in enumerate(register_forms, 1):
        keys = register_opcodes[form - 1]
        require(1 <= len(keys) <= 2, "Unexpected register opcode count for an output form")
        deltas.append(keys[-1] - keys[0])
        require(deltas[-1] < 256, "AT&T opcode delta exceeds one byte")
        for opcode in keys:
            require(opcode not in selected, "Duplicate AT&T register opcode")
            selected[opcode] = form
        recipe = len(operands) << 6
        for position, operand in enumerate(operands):
            recipe |= operand << (2 * position)
        rows.append((keys[0], text, recipe, access))
    memory_first = len(rows) + 1
    for opcode, text, layout, access in sorted(memory_forms, key=lambda row: (row[0] * 33 >> 4) & 63):
        require(opcode not in selected, "Duplicate AT&T memory opcode")
        selected[opcode] = len(rows) + 1
        rows.append((opcode, text, layout, access))
    require(len(rows) < 256, "AT&T output row count exceeds one byte")

    cuts = 2048, 8192, 12288
    def band(opcode):
        return sum(opcode >= cut for cut in cuts)

    groups = [[] for _ in range(len(cuts) + 1)]
    for opcode in selected:
        groups[band(opcode)].append(opcode)
    rng = random.Random(0)
    factors = []
    index = {}
    shifts = (25, 25, 25, 26)
    for group, keys in enumerate(groups):
        for _ in range(2_000_000):
            factor = rng.getrandbits(32) | 1
            slots = [((opcode * factor) & 0xffffffff) >> shifts[group] for opcode in keys]
            if len(set(slots)) == len(keys):
                break
        else:
            raise ValueError("No collision-free hash for the selected AT&T opcodes")
        factors.append(factor)
        for slot, opcode in zip(slots, keys):
            index[group * 128 + slot] = selected[opcode]

    for opcode in range(opcode_count):
        group = band(opcode)
        slot = group * 128 + (((opcode * factors[group]) & 0xffffffff) >> shifts[group])
        form = index.get(slot, 0)
        match = 0
        if form:
            first_opcode = rows[form - 1][0]
            other_opcode = first_opcode + deltas[form] if form < memory_first else first_opcode
            if opcode in (first_opcode, other_opcode):
                match = form
        require(match == selected.get(opcode, 0), f"Lost AT&T format coverage for opcode {opcode}")

    output = ["/* Derived from the canonical AT&T writer and operand access records. */",
              f"#define X86_ATT_MEMORY_FIRST {memory_first}",
              "static const uint8_t att_output_index[448] X86_ATT_INDEX_DATA = {"]
    output += [f"\t[{slot}] = {entry}," for slot, entry in sorted(index.items())]
    output += ["};", "", "static inline unsigned att_output_slot(uint32_t opcode)", "{",
               f"\tif (opcode < {cuts[1]}) {{", f"\t\tif (opcode < {cuts[0]})",
               f"\t\t\treturn (opcode * UINT32_C(0x{factors[0]:08x})) >> 25;",
               f"\t\treturn 128 + ((opcode * UINT32_C(0x{factors[1]:08x})) >> 25);", "\t}",
               f"\tif (opcode < {cuts[2]})",
               f"\t\treturn 256 + ((opcode * UINT32_C(0x{factors[2]:08x})) >> 25);",
               f"\treturn 384 + ((opcode * UINT32_C(0x{factors[3]:08x})) >> 26);", "}", "",
               "static const uint8_t att_output_opcode_delta[] X86_ATT_INDEX_DATA = {"]
    for start in range(0, len(deltas), 16):
        output.append("\t" + ", ".join(map(str, deltas[start:start + 16])) + ",")

    parts = []
    for text in sorted({row[1] for row in rows}, key=lambda text: (-len(text), text)):
        if not any(text in part for part in parts):
            parts.append(text)
    pool = "".join(parts)
    output += ["};", "", "static const struct X86ATTOutputForm att_output_forms[] X86_ATT_OUTPUT_DATA = {",
               "\t{ 0 },"]
    for opcode, text, layout, access in rows:
        start = pool.index(text)
        require(start < 1 << 11, "AT&T mnemonic pool exceeds its offset field")
        mnemonic = start << 5 | len(text)
        output.append(f"\t{{ {opcode}, {mnemonic}, 0x{layout:02x}, {access} }},")
    output += ["};", "", f"static const char att_register_mnemonics[{len(pool) + 16}] X86_ATT_STRING_DATA ="]
    output += ["\t" + json.dumps(text) for text in parts]
    output[-1] += ";"
    return "\n".join(output + [""]), pool, rows


def compact_plan(word, text, pool, permissions):
    # The three possible orders (r/m, reg), (r/m, vvvv, reg) and
    # (reg, r/m) use the low nibbles 2, 6 and 8. The low bit is
    # always zero. Bit 2 of the order also encodes the third operand.
    recipe = (word >> 20) & 255
    require(recipe in (0x82, 0xc6, 0x88) and not word >> 30,
            "Unsupported PE32 SIMD operand order or flags")
    require(permissions == (1, 1, 2) if recipe == 0xc6 else
            permissions == (1, 2) or (recipe == 0x82 and permissions == (1, 3)),
            "Unsupported PE32 SIMD operand permissions")
    name = pool.index(text) << 5 | len(text)
    require(name < 1 << 14, "Compact SIMD mnemonic exceeds 14 bits")
    public_id = (word >> 8) & 0xfff
    groups = (word >> 28) & 3
    reads_dst = permissions[-1] == 3
    return (name | (public_id << 14) | (groups << 26) |
            (reads_dst << 28) | ((recipe & 15) << 28))


def compact_memory_plans(source, rows, pool, first):
    # The C verifier compares the source plans (including the width
    # aliases) with the full decoder. Project only their output fields.
    body = source.split("att_memory_plan[] X86_ATT_MEMORY_PLANS = {", 1)[1].split("};", 1)[0]
    values = [item.strip() for item in body.split(",")]
    require(values[0] == "0" and values[-1] == "" and len(values) > 2,
            "Expected a zero sentinel and PE32 memory plans")
    result = ["static const uint32_t att_memory_plan[] X86_ATT_READ_DATA = {", "\t0,"]
    for value in values[1:-1]:
        match = re.fullmatch(r"UINT32_C\((0x[0-9a-f]+)\)", value)
        require(match, "Malformed PE32 memory plan")
        word = int(match[1], 16)
        form = word & 255
        require(first <= form <= len(rows), "Unknown PE32 memory form")
        _, text, layout, access = rows[form - 1]
        count = (layout >> 2) & 3
        require(count == (word >> 26) & 3 and not access >> (2 * count),
                "PE32 memory form and operands disagree")
        permissions = tuple((access >> (i * 2)) & 3 for i in range(count))
        plan = compact_plan(word, text, pool, permissions)
        result.append(f"\tUINT32_C(0x{plan:08x}),")
    return "\n".join(result + ["};", ""])


def compact_register_plans(source, forms, accesses, pool):
    index, bodies = source.split("static const uint32_t att_simd_opcodes", 1)
    opcodes = {int(opcode, 16): int(row) for opcode, row in
               re.findall(r"\[(0x[0-9a-f]+)\] = (\d+),", index)}
    rows = [dict((int(kind), int(word, 16)) for kind, word in
                 re.findall(r"\[(\d+)\] = UINT32_C\((0x[0-9a-f]+)\)", body))
            for body in re.findall(r"\{\s*([^{}]*)\}", bodies, re.S)]
    require(len(rows) == len(opcodes) + 1 and not rows[0], "Unexpected AT&T SIMD register table")
    require(set(opcodes.values()) == set(range(1, len(rows))), "Invalid AT&T register select")
    avx2 = 1 << 28
    for row in rows:
        narrow, wide = row.get(0, 0), row.get(1, 0)
        require(not narrow & avx2 and wide & ~avx2 == narrow,
                "A VEX register encoding differs in more than its AVX2 group")
    f3 = {opcode: rows[i][3] for opcode, i in opcodes.items() if 3 in rows[i]}
    require(set(f3) == {0x6f}, "Expected only the F3 MOVDQU register plan")

    def slot(opcode):
        return (opcode ^ opcode >> 2 ^ opcode >> 6) & 63

    slots = {slot(opcode): (opcode, row) for opcode, row in opcodes.items()}
    require(len(slots) == len(opcodes), "SIMD register opcode hash collision")
    for opcode in range(256):
        key, row = slots.get(slot(opcode), (0, 0))
        retained = rows[row] if key == opcode else rows[0]
        old = rows[opcodes.get(opcode, 0)]
        shared = retained.get(1, 0)
        expanded = shared & ~avx2, shared, retained.get(2, 0), f3.get(opcode, 0)
        require(all(old.get(kind, 0) == word for kind, word in enumerate(expanded)),
                f"Compact register plans changed opcode 0x{opcode:02x}")

    def register_plan(word):
        if not word:
            return 0
        first_index = (word & 255) - 1
        require(0 <= first_index < len(forms), "Unknown raw register form")
        text, operands, access = forms[first_index]
        flags, permissions = accesses[access]
        count = (word >> 26) & 3
        require(len(operands) == count and int(flags, 16) == 0 and
                ((word >> 20) & 255) in (0x82, 0xc6),
                "Unexpected register operand order or flags")
        return compact_plan(word, text, pool, tuple(reversed(permissions[:count])))

    result = ["/* Derived from the canonical legacy and VEX register records and permissions. */",
              "static const uint16_t att_simd_register_index[64] X86_ATT_READ_DATA = {"]
    for i, (opcode, row) in sorted(slots.items()):
        result.append(f"\t[{i}] = 0x{(opcode << 8) | row:04x},")
    result += ["};", "", "struct X86ATTRegisterPlans { uint32_t vex, sse; };",
               "static const struct X86ATTRegisterPlans att_simd_opcodes[] X86_ATT_READ_DATA = {",
               "\t{ 0 },"]
    for row in rows[1:]:
        result.append(f"\t{{ UINT32_C(0x{register_plan(row.get(1, 0)):08x}), UINT32_C(0x{register_plan(row.get(2, 0)):08x}) }},")
    result += ["};", f"#define X86_ATT_F3_MOVDQU UINT32_C(0x{register_plan(f3[0x6f]):08x})", ""]
    return "\n".join(result)


def packed_opcode_access_rows(accesses):
    flags_values = list(dict.fromkeys(flags for flags, _ in accesses))
    require(int(flags_values[0], 16) == 0,
            "The zero flag index must encode no flag effects")
    require(len(flags_values) <= 256, "Opcode flag index exceeds one byte")
    rows = ["/* Derived from the canonical opcode access rows. */",
            "static const uint64_t x86_access_flags[] X86_ACCESS_ROW_DATA = {"]
    rows.extend(f"\tUINT64_C({flags})," for flags in flags_values)
    rows += ["};", "",
             "static const struct X86OpcodeAccess x86_access_rows[] X86_ACCESS_ROW_DATA = {"]
    # The Intel resolver rejects unmapped opcodes before indexing.
    # AT&T still copies the zero row when no mapping exists.
    for flags, values in accesses[1:]:
        require(all(value in (0, 1, 2, 3, 128) for value in values), "Unexpected opcode permissions")
        row = ", ".join(map(str, values))
        rows.append(f"\t{{ {flags_values.index(flags)}, {{ {row} }} }},")
    rows += ["};", "", "#ifdef X86_ATT_ORDER_ROW_DATA",
             "static const struct X86ATTAccess x86_att_access_order[]",
             "\tX86_ATT_ORDER_ROW_DATA = {"]
    for flags, values in accesses:
        require(0 in values, "Missing terminator in opcode permissions")
        count = values.index(0)
        require(not any(values[count:]), "Nonzero permission after the terminator")
        reversed_access = [value if value != 128 else 0 for value in reversed(values[:count])]
        reversed_access += [0] * (len(values) - 1 - count)
        row = ", ".join(map(str, reversed_access))
        rows.append(f"\t{{ {{ {row} }}, {flags_values.index(flags)} }},")
    return "\n".join(rows + ["};", "#endif", ""])


def generate(x86):
    writer = (x86 / "X86GenAsmWriter.inc").read_text()
    names, words, rules = writer_rows(writer)
    strings = string_bytes(writer)
    sized = list(SIZED_APPEND.finditer(writer))
    require(len(sized) == 1, "Expected one canonical sized mnemonic append")
    off_mask, size_shift, size_mask = map(int, sized[0].groups())

    authority = (x86 / "X86GenOpcodeAccess.inc").read_text()
    accesses = [(row[1], tuple(map(int, row[2].split(", ")))) for row in ACCESS.finditer(authority)]
    index_body = authority.split("opcode_access_index[] X86_ACCESS_DATA = {", 1)[1].split("};", 1)[0]
    indexes = list(map(int, re.findall(r"\d+", index_body)))
    require(len(indexes) == len(names), "AT&T writer and permission opcodes disagree")
    mapping = (x86 / "X86Mapping.c").read_text()
    implicit = set()
    for array in ("insn_regs_att", "insn_regs_att_extra", "insn_regs_intel2"):
        block = mapping.split(array + "[] = {", 1)[1].split("\n};", 1)[0]
        implicit.update(re.findall(r"\{\s*X86_(\w+),", block))
    att = (x86 / "X86ATTInstPrinter.c").read_text()
    special = set(re.findall(r"case X86_(\w+):", att)) | {"UD1", "CALLpcrel32"}
    printer = (x86 / "X86PrinterAccess.c").read_text()
    alu = printer.split("} att_alu_plans[]", 1)[1].split("};", 1)[0]
    plans = re.findall(r"X86_INS_\w+,\s*X86_(\w+),", alu)
    require(plans and all(indexes[names.index(name)] for name in plans),
            "AT&T ALU plan without an operand access row")
    features = (x86 / "X86FeatureExtension.h").read_text()
    feature_start = int(re.search(r"#define X86_FEATURE_OPCODE_BASE (0x[0-9a-f]+)U", features)[1], 16)

    forms = []
    register_opcodes = []
    memory_forms = []
    selected = set()
    for index, (name, code) in enumerate(zip(names, words)):
        memory = name in MEMORY
        if not memory and not VECTOR.fullmatch(name) and name not in SCALAR:
            continue
        require(name not in implicit | special and index < feature_start, f"{name} uses a special printer")
        steps = writer_actions(code, rules)
        if memory:
            layout, count = memory_layout(steps)
        else:
            operands = operand_order(steps)
            count = len(operands)
        access = indexes[index]
        flags, permissions = accesses[access]
        require(access and permissions.index(0) == count, f"{name} has a different access count")
        require(int(flags, 16) < (1 << 48), f"{name} requires extended EFLAGS bits")
        offset = (code & off_mask) - 1
        length = (code >> size_shift) & size_mask
        text = strings[offset:offset + length]
        require(4 <= length <= 16 and re.fullmatch(rb"[a-z0-9]+\t", text)
                and strings[offset + length] == 0, f"{name} has an unexpected mnemonic")
        require(count > 1 or length <= 8, f"{name} exceeds the single-register copy bound")
        selected.add(name)
        if memory:
            require(int(flags, 16) == 0 and all(0 < a < 4 for a in permissions[:count]),
                    f"{name} uses custom operand access")
            packed = sum(value << (2 * i) for i, value in enumerate(reversed(permissions[:count])))
            memory_forms.append((index, text.decode(), layout, packed))
            continue
        form = text.decode(), operands, access
        if form not in forms:
            forms.append(form)
            register_opcodes.append([])
        form_index = forms.index(form)
        register_opcodes[form_index].append(index)
        indexes[index] = len(accesses) + form_index
    require(SCALAR <= selected and len(forms) > len(SCALAR), "Missing register forms")
    require(MEMORY <= selected, "Missing AT&T address forms")
    require(len(accesses) + len(forms) <= 256, "Register form index exceeds one byte")

    rows = ["/* Derived from the full AT&T writer and canonical operand access rows. */"]
    tables = ["/* Derived from the full AT&T writer and canonical operand access rows. */",
              f"#define X86_ATT_REGISTER_FIRST {len(accesses)}",
              "static const uint8_t opcode_access_index[] X86_ACCESS_DATA = {"]
    for start in range(0, len(indexes), 16):
        tables.append("\t" + ", ".join(map(str, indexes[start:start + 16])) + ",")
    tables += ["};", "", "static const uint8_t att_register_operands[] X86_ACCESS_DATA = {"]
    names = {}
    pool_size = 0
    for name, operands, access in forms:
        if name not in names:
            names[name] = pool_size
            pool_size += len(name)
        require(names[name] < 1 << 11, "Register mnemonic pool exceeds its offset field")
        mnemonic = names[name] << 5 | len(name)
        flags, permissions = accesses[access]
        joined = ", ".join(map(str, permissions))
        rows.append(f"\t{{ UINT64_C({flags}), {{ {joined} }}, {mnemonic} }},")
        recipe = len(operands) << 6
        for position, operand in enumerate(operands):
            recipe |= operand << (2 * position)
        tables.append(f"\t0x{recipe:02x},")
    # The printer uses an eight- or sixteen-byte copy into the stream.
    tables += ["};", "", f"static const char att_register_mnemonics[{pool_size + 16}] X86_ACCESS_DATA ="]
    tables += ["\t" + json.dumps(name) for name in names]
    tables[-1] += ";"
    resolved, pool, output = output_rows(register_opcodes, forms, memory_forms, len(indexes))
    registers = compact_register_plans(
        (x86 / "X86GenATT32VexRegister.inc").read_text(), forms, accesses, pool)
    memory = compact_memory_plans(
        (x86 / "X86GenATT32SimdMemory.inc").read_text(), output, pool, len(forms) + 1)
    return {"X86GenPackedOpcodeAccess.inc": packed_opcode_access_rows(accesses),
            "X86GenATTAccessRows.inc": "\n".join(rows + [""]),
            "X86GenATTVectorRows.inc": "\n".join(tables + [""]),
            "X86GenATTResolvedOutput.inc": resolved,
            "X86GenATT32CompactRegister.inc": registers + "\n" + memory}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    x86 = ROOT / "arch" / "X86"
    for filename, text in generate(x86).items():
        path = x86 / filename
        if args.check:
            require(path.read_text() == text, f"Regenerate {path.relative_to(ROOT)}")
        else:
            path.write_text(text)


if __name__ == "__main__":
    main()
