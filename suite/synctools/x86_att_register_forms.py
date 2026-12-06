#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Project common PE32 register forms from the canonical AT&T writer."""

import argparse
import json
import re
from pathlib import Path

from x86_mnemonic_sizes import ROW, SIZED_APPEND, TABLE, require, string_bytes
from x86_printer_dispatch import fragments

ROOT = Path(__file__).resolve().parents[2]
ACCESS = re.compile(r"\{ UINT64_C\((0x[0-9a-f]+)\), \{ ([0-9, ]+) \}, 0 \},")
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


def operand_order(code, rules):
    actions = []
    for off, mask, options in rules:
        actions.extend(options[(code >> off) & mask])
        if actions[-1] == "return;":
            break
    require(actions[-1] == "return;", "AT&T writer did not terminate")
    steps = actions[:-1]
    operands = []
    for index, step in enumerate(steps):
        if index % 2:
            require(step == 'SStream_concat0(O, ", ");', f"Unexpected operand separator {step}")
        else:
            parsed = OPERAND.fullmatch(step)
            require(parsed is not None, f"Unexpected action {step}")
            operands.append(int(parsed[1]))
    require(len(steps) % 2 and tuple(operands) in PATHS, "Unexpected AT&T operand order")
    return tuple(operands)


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
    features = (x86 / "X86FeatureExtension.h").read_text()
    feature_start = int(re.search(r"#define X86_FEATURE_OPCODE_BASE (0x[0-9a-f]+)U", features)[1], 16)

    forms = []
    selected = set()
    for index, (name, code) in enumerate(zip(names, words)):
        if not VECTOR.fullmatch(name) and name not in SCALAR:
            continue
        require(name not in implicit | special and index < feature_start, f"{name} uses a special printer")
        operands = operand_order(code, rules)
        access = indexes[index]
        require(access and accesses[access][1].index(0) == len(operands), f"{name} has a different access count")
        offset = (code & off_mask) - 1
        length = (code >> size_shift) & size_mask
        text = strings[offset:offset + length]
        require(4 <= length <= 16 and re.fullmatch(rb"[a-z0-9]+\t", text)
                and strings[offset + length] == 0, f"{name} has an unexpected mnemonic")
        require(len(operands) > 1 or length <= 8, f"{name} exceeds the single-register copy bound")

        form = text.decode(), operands, access
        if form not in forms:
            forms.append(form)
        indexes[index] = len(accesses) + forms.index(form)
        selected.add(name)
    require(SCALAR <= selected and len(selected) > len(SCALAR), "Missing register forms")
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
    return {"X86GenATTAccessRows.inc": "\n".join(rows + [""]),
            "X86GenATTVectorRows.inc": "\n".join(tables + [""])}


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
