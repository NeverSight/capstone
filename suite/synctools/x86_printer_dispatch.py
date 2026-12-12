#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Project short x86 Intel printer paths from the existing fragment tables.

Run after x86_mnemonic_sizes.py when regenerating X86GenAsmWriter1.inc.
The original tables and fragment bodies remain the instruction authority.
"""

import argparse
import ast
from collections import Counter
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]
INCLUDE = '#include "X86GenPrinterQuick.inc"\n'
TABLE_INCLUDE = (
    "#define CAPSTONE_X86_QUICK_PRINTER_TABLE\n"
    + INCLUDE
    + "#undef CAPSTONE_X86_QUICK_PRINTER_TABLE\n"
)
PRECHECKED_BEGIN = (
    "#if defined(CAPSTONE_SSTREAM_PRECHECKED)\n"
    "#define CAPSTONE_X86_PRECHECKED_PRINT\n"
    + INCLUDE
    + "#undef CAPSTONE_X86_PRECHECKED_PRINT\n"
    "#else\n"
)
PRECHECKED_END = "#endif // CAPSTONE_SSTREAM_PRECHECKED\n"
FRAGMENT = re.compile(
    r"switch \(\(uint32_t\)\(\(Bits >> (\d+)\) & (\d+)\)\) \{(.*?)\n  \}",
    re.S,
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def without_comments(text):
    tokens = re.compile(r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"', re.S)
    return tokens.sub(lambda m: m[0] if m[0].startswith('"') else "", text)


def original_writer(text):
    wrapped = text.startswith(PRECHECKED_BEGIN)
    require(
        text.count(PRECHECKED_BEGIN) == int(wrapped)
        and text.count(PRECHECKED_END) == int(wrapped),
        "Incomplete prechecked-printer wrapper",
    )
    if wrapped:
        require(text.endswith(PRECHECKED_END), "Trailing prechecked-printer content")
        text = text[len(PRECHECKED_BEGIN) : -len(PRECHECKED_END)]
    table_count = text.count(TABLE_INCLUDE)
    require(table_count <= 1, "Duplicate quick-printer table include")
    text = text.replace(TABLE_INCLUDE, "")
    require(text.count(INCLUDE) == table_count, "Incomplete quick-printer includes")
    return text.replace(INCLUDE, "")


def fragments(text):
    """Accept only unconditional helper calls and the existing terminal forms."""
    result = []
    for match in FRAGMENT.finditer(text):
        body = without_comments(match[3])
        require(re.match(r"\s*default:\s*case 0:", body), "Unexpected fragment default")
        cases = {}
        cursor = body.index("case 0:")
        for case in re.finditer(r"case (\d+):\s*(.*?)(?=\n  case \d+:|\Z)", body, re.S):
            require(
                not body[cursor : case.start()].strip(), "Unowned fragment statement"
            )
            number = int(case[1])
            require(number not in cases, "Duplicate fragment case")
            lines = [line.strip() for line in case[2].splitlines() if line.strip()]
            require(lines and lines[-1] == "break;", "Missing fragment break")
            lines.pop()
            require(lines, "Empty fragment body")
            for index, line in enumerate(lines):
                if line == "return;":
                    require(index == len(lines) - 1, "Nonterminal fragment return")
                    continue
                call = re.fullmatch(r"(\w+)\((.*)\);", line)
                require(call, f"Unsupported fragment statement: {line}")
                function, args = call.groups()
                if function == "SStream_concat0":
                    valid = re.fullmatch(r'O, "(?:\\.|[^"\\])*"', args)
                elif function.startswith("print"):
                    valid = re.fullmatch(r"MI, \d+, O", args)
                elif function.startswith("op_add"):
                    valid = re.fullmatch(r"MI(?:, (?:\d+|X86_\w+))?", args)
                else:
                    valid = False
                require(valid, f"Unsupported fragment call: {line}")
            cases[number] = tuple(lines)
            cursor = case.end()
        require(not body[cursor:].strip(), "Trailing fragment statement")
        require(set(cases) == set(range(len(cases))), "Noncontiguous fragment cases")
        result.append((int(match[1]), int(match[2]), cases))
    require(result, "Missing operand fragments")
    require(
        without_comments(FRAGMENT.sub("", text)).strip() == "}",
        "Unowned printer control flow",
    )
    return result


def path_extent(path, prefix_length):
    """Conservative bytes appended after X86_lockrep; see the Intel helpers.

    A scalar needs at most 32 bytes (sign + 20 digits, or a register/token).
    A memory helper needs at most 192: segment/base/index/displacement scalars,
    scale and separators total at most 159, plus at most 12 qualifier bytes.
    New helpers must establish a bound before entering the prechecked printer.
    """
    scalar = {
        "printOperand",
        "printU8Imm",
        "printPCRelImm",
        "printSSEAVXCC",
        "printXOPCC",
        "printRoundingControl",
    }
    memory = {
        "printi8mem",
        "printi16mem",
        "printi32mem",
        "printi64mem",
        "printi128mem",
        "printi256mem",
        "printi512mem",
        "printf32mem",
        "printf64mem",
        "printf80mem",
        "printf128mem",
        "printf256mem",
        "printf512mem",
        "printanymem",
        "printopaquemem",
        "printMemOffs8",
        "printMemOffs16",
        "printMemOffs32",
        "printMemOffs64",
        "printSrcIdx8",
        "printSrcIdx16",
        "printSrcIdx32",
        "printSrcIdx64",
        "printDstIdx8",
        "printDstIdx16",
        "printDstIdx32",
        "printDstIdx64",
    }
    detail = {
        "op_addReg",
        "op_addImm",
        "op_addAvxBroadcast",
        "op_addAvxZeroOpmask",
        "op_addAvxSae",
    }
    length = prefix_length
    for line in path:
        if line == "return;":
            continue
        call = re.fullmatch(r"(\w+)\((.*)\);", line)
        require(call, f"Unbounded printer statement: {line}")
        function, args = call.groups()
        if function == "SStream_concat0":
            require(args.startswith('O, "'), "Unbounded printer string")
            length += len(ast.literal_eval(args[3:]).encode("ascii"))
        elif function in scalar:
            length += 32
        elif function in memory:
            length += 192
        else:
            require(function in detail, f"Unbounded printer helper: {function}")
    return length


def prechecked_writer(text, names, values, paths, quick, indices, sized):
    """Keep the bounded prefix append before a frameless recipe tail transfer."""
    signature = "static void printInstruction(MCInst *MI, SStream *O)\n{\n"
    require(text.count(signature) == 1, "Unexpected printer function boundary")
    header, body = text.split(signature)
    declaration = "  unsigned int opcode = MCInst_getOpcode(MI);"
    require(body.count(declaration) == 1, "Unexpected opcode declaration")
    tables, body = body.split(declaration)
    import x86_mnemonic_sizes as mnemonic

    tables = re.sub(r"(?m)^[ \t]+$", "", mnemonic.TABLE.sub("", tables))
    require(body.count("  // Fragment 0") == 1, "Unexpected fragment boundary")
    # LEA and BND share unqualified-memory helpers but few opcode rows.
    # Keep every bounded short form in this instantiation before delegating.
    quick = quick + [
        path
        for path in dict.fromkeys(paths)
        if path not in indices
        and len(path) <= 6
        and any(line.startswith("printanymem(") for line in path)
    ]
    indices = {path: index + 1 for index, path in enumerate(quick)}
    string_mask, length_shift, length_mask = map(int, sized.groups())
    offset_bits = string_mask.bit_length()
    recipe_shift = offset_bits + length_mask.bit_length()
    require(
        recipe_shift + len(quick).bit_length() <= 32, "Recipe record exceeds uint32_t"
    )

    strings = mnemonic.string_bytes(text)
    for path, value in zip(paths, values):
        offset = (value & string_mask) - 1
        length = (value >> length_shift) & length_mask
        if path in indices and length:
            require(
                length >= 3 and 0 <= offset < len(strings) - length
                and strings[offset + length] == 0,
                "Prechecked Intel mnemonic lacks the minimum size or terminator",
            )
    result = header + tables
    for index, path in enumerate(quick, 1):
        result += f"\nstatic void X86Recipe{index}(MCInst *MI, SStream *O)\n{{\n"
        result += "".join("  " + line + "\n" for line in path) + "}\n"
    result += "\ntypedef void (*X86RecipeHandler)(MCInst *, SStream *);\n"
    result += "static const X86RecipeHandler X86RecipeHandlers[] = {\n  NULL,\n"
    result += "".join(f"  X86Recipe{index},\n" for index in range(1, len(quick) + 1))
    result += "};\nstatic const uint32_t X86RecipeRecords[] = {\n"
    for name, value, path in zip(names, values, paths):
        record = (
            (value & string_mask)
            | (((value >> length_shift) & length_mask) << offset_bits)
            | (indices.get(path, 0) << recipe_shift)
        )
        result += f"  {record}U, // {name}\n"
    result += "};\n\nstatic void printInstruction(MCInst *MI, SStream *O)\n{\n"
    result += declaration + "\n"
    result += "  uint32_t record = X86RecipeRecords[opcode];\n"
    result += f"  unsigned recipe = record >> {recipe_shift};\n"
    result += (
        "  if (!recipe) {\n"
        "    X86_Intel_printInstructionGeneral(MI, O);\n"
        "    return;\n"
        "  }\n"
    )
    result += (
        "#ifdef X86_PRECHECKED_MNEMONIC_COPY\n"
        "  /* Copy the short token and its NUL without changing the tail. */\n"
        f"  size_t length = (record >> {offset_bits}) & {length_mask};\n"
        "  if (length) {\n"
        f"    const char *name = AsmStrs + (record & {string_mask}) - 1;\n"
        "    char *out = O->buffer + O->index;\n"
        "    if (length >= 7) {\n"
        "      if (length < 15) {\n"
        "        memcpy(out, name, 8);\n"
        "        memcpy(out + length - 7, name + length - 7, 8);\n"
        "      } else {\n"
        "        SStream_concat0_n(O, name, length);\n"
        "        length = 0;\n"
        "      }\n"
        "    } else {\n"
        "      memcpy(out, name, 4);\n"
        "      memcpy(out + length - 3, name + length - 3, 4);\n"
        "    }\n"
        "    O->index += length;\n"
        "  }\n"
        "#else\n"
        f"  SStream_concat0_n(O, AsmStrs + (record & {string_mask}) - 1, "
        f"(size_t)((record >> {offset_bits}) & {length_mask}));\n"
        "#endif\n"
    )
    result += "  X86RecipeHandlers[recipe](MI, O);\n}\n"
    return result


def diet_broadcasts(paths, values, string_mask, strings):
    """Recover static memory broadcast counts from the canonical printer actions."""
    kinds = {None: 0, "2": 1, "4": 2, "8": 3, "16": 4}
    broadcasts = []
    for path, value in zip(paths, values):
        offset = (value & string_mask) - 1
        prefix = strings[offset:strings.index(b"\0", offset)].decode("ascii") if offset >= 0 else ""
        counts = set(re.findall(r"\{1to(\d+)\}", prefix + "".join(path)))
        require(len(counts) <= 1 and counts <= kinds.keys(), "Unexpected broadcast decorator")
        broadcasts.append(kinds[next(iter(counts), None)])

    # A page shared by instructions without broadcast needs just one index.
    width = 32
    broadcasts.extend([0] * (-len(broadcasts) % width))
    pages = {}
    indices = []
    for start in range(0, len(broadcasts), width):
        page = tuple(broadcasts[start:start + width])
        indices.append(pages.setdefault(page, len(pages)))
    require(len(pages) <= 256, "DIET broadcast page index overflow")
    lines = ["static const uint8_t x86_diet_broadcast_pages[][32] = {"]
    lines.extend("\t{ " + ", ".join(map(str, page)) + " }," for page in pages)
    lines += ["};", "static const uint8_t x86_diet_broadcast_index[] = {"]
    lines.extend("\t" + ", ".join(map(str, indices[i:i + 16])) + ","
                 for i in range(0, len(indices), 16))
    # Encode the output explicitly, independently of enum numeric values.
    lines += ["};", "static const x86_avx_bcast x86_diet_broadcast_kinds[] = {",
              "\tX86_AVX_BCAST_INVALID, X86_AVX_BCAST_2, X86_AVX_BCAST_4,",
              "\tX86_AVX_BCAST_8, X86_AVX_BCAST_16,", "};", ""]
    return "\n".join(lines)


def generate(text, enum_text):
    # Reuse the original table owner's enum, bounds and packed-bit validation.
    import x86_mnemonic_sizes as mnemonic

    text = original_writer(text)
    require(
        mnemonic.generate(text, enum_text, True) == text,
        "Run x86_mnemonic_sizes.py first",
    )
    arrays = list(mnemonic.TABLE.finditer(text))
    names = None
    values = None
    setup = ["unsigned int opcode = MCInst_getOpcode(MI);", "uint64_t Bits = 0;"]
    for array in arrays:
        rows = list(mnemonic.ROW.finditer(array[3]))
        row_names = [re.search(r"// (\w+)", row[3])[1] for row in rows]
        if names is None:
            names = row_names
            values = [0] * len(rows)
        require(names == row_names, "Mismatched opcode rows")
        shift = re.search(
            r"Bits \|= \(uint64_t\)" + array[2] + r"\[opcode\] << (\d+);", text
        )
        require(shift, "Missing opcode chunk shift")
        setup.append(f"Bits |= (uint64_t){array[2]}[opcode] << {int(shift[1])};")
        for index, row in enumerate(rows):
            values[index] |= int(row[2]) << int(shift[1])
    require(names, "Missing opcode table")
    start = text.find("  // Fragment 0")
    require(start >= 0, "Missing fragment boundary")
    setup.extend(
        ["#ifndef CAPSTONE_DIET", mnemonic.SIZED_APPEND.search(text)[0], "#endif"]
    )
    # Precomputed paths require the same unmodified table selector and bits.
    actual_setup = without_comments(text[arrays[-1].end() : start])
    require(
        re.sub(r"\s+", "", actual_setup) == re.sub(r"\s+", "", "\n".join(setup)),
        "Unsupported opcode or fragment-bit setup",
    )
    commands = fragments(text[start:])
    paths = []
    for value in values:
        path = []
        for shift, mask, cases in commands:
            selected = (value >> shift) & mask
            require(selected in cases, "Opcode selects an absent fragment")
            path.extend(cases[selected])
            if path[-1] == "return;":
                break
        else:
            raise ValueError("Opcode has no terminal return")
        paths.append(tuple(path))
    sized = mnemonic.SIZED_APPEND.search(text)
    maximum = max(
        path_extent(path, (value >> int(sized[2])) & int(sized[3]))
        for path, value in zip(paths, values)
    )
    frequency = Counter(paths)
    # Bound extra code to short paths shared by at least sixteen opcodes.
    quick = [
        path
        for path in dict.fromkeys(paths)
        if len(path) <= 6 and frequency[path] >= 16
    ]
    require(len(quick) < 256, "Quick-printer selector exceeds uint8_t")
    indices = {path: index + 1 for index, path in enumerate(quick)}
    table = "  static const uint8_t QuickRecipe[] = {\n"
    table += "".join(
        f"    {indices.get(path, 0)}, // {name}\n" for path, name in zip(paths, names)
    )
    table += "  };\n"
    dispatch = "  switch (QuickRecipe[opcode]) {\n  default: break;\n"
    for index, path in enumerate(quick, 1):
        dispatch += f"  case {index}:\n" + "".join(
            "    " + line + "\n" for line in path
        )
    dispatch += "  }\n"
    projection = (
        "/* Generated by suite/synctools/x86_printer_dispatch.py. */\n"
        "#if defined(CAPSTONE_X86_PRINTER_EXTENT)\n"
        + f"enum {{ X86_PRINTER_MAX_LENGTH = {maximum} }};\n"
        + "typedef char X86PrinterExtentFits[\n"
        + "    X86_PRINTER_MAX_LENGTH < SSTREAM_BUF_LEN ? 1 : -1];\n"
        + "#elif defined(CAPSTONE_X86_DIET_BROADCAST)\n"
        + diet_broadcasts(paths, values, int(sized[1]), mnemonic.string_bytes(text))
        + "#elif defined(CAPSTONE_X86_QUICK_PRINTER_TABLE)\n"
        + table
        + "#elif defined(CAPSTONE_X86_PRECHECKED_PRINT)\n"
        + prechecked_writer(text, names, values, paths, quick, indices, sized)
        + "#else\n"
        + dispatch
        + "#endif\n"
    )
    first = text.rfind("\n", 0, arrays[0].start()) + 1
    output = text[:first] + TABLE_INCLUDE + text[first:start] + INCLUDE + text[start:]
    output = PRECHECKED_BEGIN + output + PRECHECKED_END
    return output, projection


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    directory = ROOT / "arch/X86"
    writer = directory / "X86GenAsmWriter1.inc"
    projection = directory / "X86GenPrinterQuick.inc"
    enum = (directory / "X86GenInstrInfo.inc").read_text()
    output, generated = generate(writer.read_text(), enum)
    require(
        generate(output, enum) == (output, generated),
        "Non-idempotent printer projection",
    )
    for path, expected in [(writer, output), (projection, generated)]:
        if args.check:
            require(
                path.exists() and path.read_text() == expected,
                f"Stale {path}; rerun {Path(__file__).name}",
            )
        elif not path.exists() or path.read_text() != expected:
            path.write_text(expected)


if __name__ == "__main__":
    main()
