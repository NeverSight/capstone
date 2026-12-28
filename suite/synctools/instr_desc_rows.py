#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Store the generated instruction descriptors without pointers.

LLVM's generator writes a pointer to its operands into every descriptor. All
of those must be relocated whenever a position independent library or program
starts. A row that counts from the operands behind the table needs nothing.
"""

import argparse
from pathlib import Path
import re

from operand_writeback import require

ROOT = Path(__file__).resolve().parents[2]
TABLE = re.compile(r"^typedef struct (\w+)InstrTable \{$", re.M)
POINTER = r"&%sDescs\.OperandInfo\[(\d+)\]"
ROW = re.compile(r"^  \{ (\d+), (\d+) \},  // Inst #(\d+) = \w+$", re.M)


def pointer_free(text):
    """The source with its descriptors stored as MCInstrDescRow, checked."""
    table = TABLE.search(text)
    if not table:
        return text
    arch = table[1]
    text = text.replace("  MCInstrDesc Insts[", "  MCInstrDescRow Insts[")
    text = re.sub(POINTER % arch, r"\1", text)
    members = re.search(
        r"  MCInstrDescRow Insts\[(\d+)\];\n  MCOperandInfo OperandInfo\[(\d+)\];", text
    )
    require(members, f"{arch} operands do not follow the descriptors")
    count, operands = int(members[1]), int(members[2])
    rows = text.split(f"static const {arch}InstrTable {arch}Descs = {{\n  {{\n", 1)[
        1
    ].split("\n  }, {\n", 1)[0]
    found = [tuple(map(int, row)) for row in ROW.findall(rows)]
    require(len(found) == rows.count("\n") + 1, f"{arch} descriptor layout changed")
    require(
        [opcode for _, _, opcode in found] == list(range(count - 1, -1, -1)),
        f"{arch} descriptors are not in reverse opcode order",
    )
    for length, offset, opcode in found:
        require(
            length < 1 << 8 and offset < 1 << 16 and offset + length <= operands,
            f"{arch} descriptor {opcode} does not fit its row",
        )
    return text


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Check the descriptors")
    args = parser.parse_args()
    converted = 0
    for path in sorted(ROOT.glob("arch/*/*GenInstrInfo.inc")):
        text = path.read_text()
        expected = pointer_free(text)
        converted += bool(TABLE.search(text))
        if args.check:
            require(text == expected, "Regenerate " + str(path.relative_to(ROOT)))
        elif text != expected:
            path.write_text(expected)
    require(converted, "No instruction descriptors found")


if __name__ == "__main__":
    main()
