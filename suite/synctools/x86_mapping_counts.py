#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Project implicit register and group counts from the x86 mapping tables."""

import argparse
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]
ENTRY = re.compile(
    r"\{\s*(X86_\w+),\s*(X86_INS_\w+),\s*\d+,\s*"
    r"#ifndef CAPSTONE_DIET\s*"
    r"\{([^{}]*)\},\s*\{([^{}]*)\},\s*\{([^{}]*)\},\s*([01]),\s*([01])"
    r"\s*#endif\s*\},"
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def entries(text):
    text = re.sub(r"/\*.*?\*/|//[^\n]*", "", text, flags=re.S)
    rows = list(ENTRY.finditer(text))
    require(rows and not ENTRY.sub("", text).strip(), "Unexpected x86 mapping syntax")
    return rows


def implicit_repair_ids(source):
    """Derive candidate IDs from the guarded public-ID switches themselves."""
    source = re.sub(r"/\*.*?\*/|//[^\n]*", "", source, flags=re.S)
    guards = list(
        re.finditer(
            r"if\s*\(\s*!\(\s*x86_mapping_counts\[i\]\s*&\s*"
            r"X86_MAPPING_IMPLICIT_REPAIR\s*\)\s*\)\s*"
            r"goto\s+implicit_registers_done\s*;",
            source,
        )
    )
    labels = list(re.finditer(r"\bimplicit_registers_done\s*:", source))
    require(
        len(guards) == len(labels) == 1 and guards[0].end() < labels[0].start(),
        "Unexpected implicit-register repair guard",
    )
    remaining = source[guards[0].end() : labels[0].start()].strip()
    require(
        "#" not in remaining, "Conditional repair cases need an explicit projection"
    )
    require(
        not re.search(r'["\']', remaining),
        "Quoted repair literals need explicit parsing",
    )
    result = set()
    while remaining:
        switch = re.match(r"switch\s*\(\s*insn->id\s*\)\s*\{", remaining)
        require(switch is not None, "Only public-ID switches may be skipped")
        depth = 1
        end = switch.end()
        while end < len(remaining) and depth:
            depth += (remaining[end] == "{") - (remaining[end] == "}")
            end += 1
        require(depth == 0, "Unbalanced implicit-register repair switch")
        body = remaining[switch.end() : end - 1]
        levels = []
        depth = 0
        for character in body:
            levels.append(depth)
            depth += (character == "{") - (character == "}")
        cases = [
            match
            for match in re.finditer(r"\b(case\s+([^:]+)|default)\s*:", body)
            if levels[match.start()] == 0
        ]
        require(
            cases and not body[: cases[0].start()].strip(),
            "Unexpected statements before repair cases",
        )
        defaults = 0
        for index, case in enumerate(cases):
            if case[2] is not None:
                identifier = case[2].strip()
                require(
                    re.fullmatch(r"X86_INS_\w+", identifier),
                    "Repair cases must use public instruction IDs",
                )
                result.add(identifier)
            else:
                defaults += 1
                stop = cases[index + 1].start() if index + 1 < len(cases) else len(body)
                require(
                    re.fullmatch(r"\s*break\s*;\s*", body[case.end() : stop]),
                    "Implicit-register repair defaults must do no work",
                )
        require(defaults == 1, "Each repair switch must have an empty default")
        remaining = remaining[end:].strip()
    require(result, "Missing implicit-register repair cases")
    return result


def generate(directory, suffix):
    source = (directory / f"X86MappingInsn{suffix}.inc").read_text()
    repairs = implicit_repair_ids((directory / "X86Mapping.c").read_text())
    enum = dict(
        (name, int(value))
        for name, value in re.findall(
            r"\b(X86_\w+)\s*=\s*(\d+)",
            (directory / f"X86GenInstrInfo{suffix}.inc").read_text(),
        )
    )
    lines = ["static const uint16_t x86_mapping_counts[] = {"]
    header = re.sub(
        r"/\*.*?\*/|//[^\n]*", "", (directory / "X86Mapping.h").read_text(), flags=re.S
    )
    capacities = []
    for field in ("regs_use", "regs_mod", "groups"):
        match = re.search(field + r"\s*\[\s*(\d+)\s*\]", header)
        require(match is not None, "Mapping array layout changed")
        capacities.append(int(match[1]))
    require(
        capacities[0] <= 32 and capacities[1] <= 32 and capacities[2] <= 16,
        "Mapping counts exceed packed widths",
    )
    previous = -1
    rows = entries(source)
    for row in rows:
        family = re.fullmatch(r"X86_(VPCMPU?[BWDQ])Z\w+", row[1])
        if family:
            require(
                row[2] == "X86_INS_" + family[1],
                "Packed integer predicates must preserve element width and signedness",
            )
        name = row[1]
        require(
            name in enum and enum[name] > previous,
            "Mapping IDs must follow the instruction enum",
        )
        previous = enum[name]
        counts = []
        for body, capacity, prefix in zip(
            row.groups()[2:5], capacities, ("X86_REG_", "X86_REG_", "X86_GRP_")
        ):
            tokens = [value.strip() for value in body.split(",") if value.strip()]
            require(len(tokens) <= capacity, "Mapping list exceeds its storage")
            require(
                all(
                    value == "0" or re.fullmatch(prefix + r"\w+", value)
                    for value in tokens
                ),
                "Unknown mapping list element",
            )
            require(
                "0" in tokens or len(tokens) < capacity, "Unterminated mapping list"
            )
            counts.append(tokens.index("0") if "0" in tokens else len(tokens))
        read, write, group = counts
        # Fixed fields are checked against the owning array capacities above.
        value = read | (write << 5) | (group << 10)
        repair = row[2] in repairs
        # MOVSD/CMPSD also name SSE forms with no implicit string registers.
        # Classify the internal opcode before enabling string-only repairs.
        if row[2] in ("X86_INS_MOVSD", "X86_INS_CMPSD") and name not in (
            "X86_MOVSL",
            "X86_CMPSL",
        ):
            require(read == write == 0, "Unexpected shared-ID implicit registers")
            repair = False
        if repair:
            value |= 1 << 14
        if row[2] in ("X86_INS_VZEROALL", "X86_INS_VZEROUPPER"):
            require(write == 16, "Unexpected VZERO write count")
            value |= 1 << 15
        lines.append(f"\t{value}, // {name}")
    return "\n".join(lines + ["};", ""])



def public_enum(header, name):
    text = re.sub(r"/\*.*?\*/|//[^\n]*", "", header, flags=re.S)
    enum = re.search(r"typedef enum " + name + r"\s*\{([^{}]*)\}\s*" + name, text)
    require(enum is not None, f"Missing {name}")
    values = {}
    current = -1
    for entry in enum[1].split(","):
        if not entry.strip():
            continue
        match = re.fullmatch(r"\s*(X86_\w+)\s*(?:=\s*(\d+))?\s*", entry)
        require(match is not None, f"Unexpected item in {name}: {entry}")
        current = int(match[2]) if match[2] is not None else current + 1
        values[match[1]] = current
    return values


def generate_common_implicit(directory, header_path):
    header = header_path.read_text()
    public = public_enum(header, "x86_insn")
    registers = public_enum(header, "x86_reg")
    groups = public_enum(header, "x86_insn_group")
    require(
        public["X86_INS_ENDING"] <= 2048
        and registers["X86_REG_ENDING"] <= 512
        and groups["X86_GRP_ENDING"] <= 256,
        "Common x86 detail fields exceed record widths",
    )
    require(registers["X86_REG_INVALID"] == 0, "Invalid register must encode as zero")
    mapper = (directory / "X86Mapping.c").read_text()
    repairs = implicit_repair_ids(mapper)
    operand_repairs = re.search(r"switch \(insns\[i\]\.id\) \{(.*?)\n\t\t\t\}", mapper, re.S)
    require(operand_repairs is not None, "Missing operand-dependent group repair")
    skip = set(re.findall(r"case (X86_\w+):", operand_repairs[1]))
    require(skip, "Missing opcodes for the operand-dependent group repair")
    # The legacy timestamp registers and VZERO write counts differ by mode.
    skip.update(("X86_RDTSC", "X86_RDTSCP"))
    repairs.update(("X86_INS_VZEROALL", "X86_INS_VZEROUPPER"))

    def values(body, enum):
        items = [item.strip() for item in body.split(",") if item.strip()]
        values = [0 if item == "0" else enum[item] for item in items]
        while values and values[-1] == 0:
            values.pop()
        require(all(values), "Nonzero entries after a mapping terminator")
        return values

    lines = [
        "/* SPDX-License-Identifier: BSD-3-Clause */",
        "/* Generated by suite/synctools/x86_mapping_counts.py; do not edit. */",
        "/* Low to high: ID (11), groups (32), group count (3), two registers (9 each). */",
        "static const uint64_t x86_common_implicit_details[] DETAIL_DATA = {",
    ]
    for row in entries((directory / "X86MappingInsn.inc").read_text()):
        name, public_id, reads, writes, kinds, branch, indirect = row.groups()
        if name in skip or public_id in repairs or public[public_id] == 0:
            continue
        reads = values(reads, registers)
        writes = values(writes, registers)
        kinds = values(kinds, groups)
        if len(reads) > 1 or len(writes) > 1:
            continue
        if branch == "1" or indirect == "1":
            # The mapper translates the implicit instruction pointer by mode.
            if registers["X86_REG_EIP"] in reads + writes:
                continue
            kinds.append(groups["X86_GRP_JUMP"])
        if len(kinds) > 4:
            continue
        packed = (public[public_id] | (len(kinds) << 43) |
                  ((reads[0] if reads else 0) << 46) | ((writes[0] if writes else 0) << 55))
        for index, group in enumerate(kinds):
            packed |= group << (11 + 8 * index)
        lines.append(f"\t[{name}] = UINT64_C(0x{packed:x}),")
    return "\n".join(lines + ["};", ""])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    directory = ROOT / "arch/X86"
    text = (
        "/* SPDX-License-Identifier: BSD-3-Clause */\n"
        "/* Generated by suite/synctools/x86_mapping_counts.py; do not edit. */\n"
        "/* Fields: reads [0:4], writes [5:9], groups [10:13], implicit repair [14], legacy write limit [15]. */\n"
        "#define X86_MAPPING_IMPLICIT_REPAIR (1U << 14)\n"
        "#define X86_MAPPING_LEGACY_WRITE_LIMIT (1U << 15)\n\n"
        "#ifdef CAPSTONE_X86_REDUCE\n"
        + generate(directory, "_reduce")
        + "#else\n"
        + generate(directory, "")
        + "#endif\n"
    )
    outputs = {
        "X86GenMappingCounts.inc": text,
        "X86GenImplicitDetail64.inc": generate_common_implicit(
            directory, ROOT / "include/capstone/x86.h"
        ),
    }
    for name, output in outputs.items():
        target = directory / name
        if args.check:
            require(
                target.exists() and target.read_text() == output,
                f"Stale {target}; rerun {Path(__file__).name}",
            )
        else:
            target.write_text(output)


if __name__ == "__main__":
    main()
