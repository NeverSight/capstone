#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause

"""Specialize operand reading and translation from x86 descriptors."""

import argparse
from collections import defaultdict
from pathlib import Path
import re

import x86_disassembler_tables as tables

ROOT = Path(__file__).resolve().parents[2]
X86 = ROOT / "arch" / "X86"
OUTPUT = X86 / "X86GenOperandRead.inc"
TRANSLATE_OUTPUT = X86 / "X86GenOperandTranslate.inc"
SCAN_OUTPUT = X86 / "X86GenOperandScan.inc"
TERMINAL_OUTPUT = X86 / "X86GenLegacyTerminal.inc"
TERMINAL_UID_BITS = 14
TERMINAL_OPERAND_BITS = 10
TERMINAL_HANDLER_SHIFT = TERMINAL_UID_BITS + TERMINAL_OPERAND_BITS
TERMINAL_BITS = 31
TERMINAL_SPLIT = 1 << 62
TERMINAL_INDEXED = 1 << 63
# Row name, primary attributes, 16-bit mode, operand-size override.
TERMINAL_ROWS = (
    ("X86_TERMINAL_32", 0, False, False),
    ("X86_TERMINAL_64", 1, False, False),
    ("X86_TERMINAL_64_REXW", 9, False, False),
    ("X86_TERMINAL_32_OPSIZE", 16, False, True),
    ("X86_TERMINAL_32_ADSIZE", 32, False, False),
    ("X86_TERMINAL_32_OPSIZE_ADSIZE", 48, False, True),
    ("X86_TERMINAL_64_OPSIZE", 17, False, True),
    ("X86_TERMINAL_64_ADSIZE", 33, False, False),
    ("X86_TERMINAL_64_OPSIZE_ADSIZE", 49, False, True),
    ("X86_TERMINAL_64_REXW_OPSIZE", 25, False, True),
    ("X86_TERMINAL_16", 0, True, False),
    ("X86_TERMINAL_16_OPSIZE", 0, True, True),
    ("X86_TERMINAL_16_ADSIZE", 32, True, False),
    ("X86_TERMINAL_16_OPSIZE_ADSIZE", 32, True, True),
)

# These scalar immediate types cannot split an immediate into registers.
# Register-immediates and opcode-changing predicates stay with the generic reader.
TYPES = {
    "TYPE_R8",
    "TYPE_R16",
    "TYPE_R32",
    "TYPE_R64",
    "TYPE_Rv",
    "TYPE_M",
    "TYPE_REL",
    "TYPE_RELv",
    "TYPE_IMM",
    "TYPE_UIMM8",
    "TYPE_MOFFS",
}
IMMEDIATES = {
    "ENCODING_IB": "1",
    "ENCODING_IW": "2",
    "ENCODING_ID": "4",
    "ENCODING_IO": "8",
    "ENCODING_Iv": "insn->immediateSize",
    "ENCODING_Ia": "insn->addressSize",
}
REGISTERS = {
    "ENCODING_RB": "1",
    "ENCODING_RW": "2",
    "ENCODING_RD": "4",
    "ENCODING_RO": "8",
    "ENCODING_Rv": "0",
}
ENCODINGS = {"ENCODING_REG", "ENCODING_RM"} | IMMEDIATES.keys() | REGISTERS.keys()


def read_sets(path, *, include_duplicates=False):
    text = path.read_text(encoding="utf-8")
    body = text.split(
        "static const struct OperandSpecifier x86OperandSets[][6] = {", 1
    )[1].split("\n};", 1)[0]
    rows = re.findall(r"\{ /\* (\d+) \*/(.*?)\n  \}", body, re.S)
    if not rows:
        raise ValueError(f"No operand sets in {path}")
    result = []
    for expected, (index, row) in enumerate(rows):
        if int(index) != expected:
            raise ValueError(f"Non-contiguous operand sets in {path}: {index}")
        operands = re.findall(r"\{ (ENCODING_\w+), (TYPE_\w+) \}", row)
        if len(operands) != 6:
            raise ValueError(f"Expected six operands in {path}, set {index}")
        active = []
        ended = False
        for encoding, operand_type in operands:
            if encoding == "ENCODING_NONE":
                ended = True
            elif ended:
                raise ValueError(f"Non-trailing padding in {path}, set {index}")
            elif encoding != "ENCODING_DUP" or include_duplicates:
                # DUP does not read bytes or change state; translation still
                # expands it through the original operand descriptor.
                active.append((encoding, operand_type))
        result.append(tuple(active))
    return result


RM_ENCODINGS = {"ENCODING_RM"} | {f"ENCODING_RM_CD{n}" for n in (2, 4, 8, 16, 32, 64)}
VSIB_ENCODINGS = {"ENCODING_VSIB"} | {
    f"ENCODING_VSIB_CD{n}" for n in (2, 4, 8, 16, 32, 64)
}
VECTOR_ENCODINGS = (
    RM_ENCODINGS - {"ENCODING_RM"}
    | VSIB_ENCODINGS
    | {"ENCODING_VVVV", "ENCODING_WRITEMASK"}
)


def read_specializations(suffix, *, scalar_limit=2):
    for index, operands in enumerate(
        read_sets(X86 / f"X86GenDisassemblerTables{suffix}.inc")
    ):
        vector = any(t in VECTOR_TYPES or e in VECTOR_ENCODINGS for e, t in operands)
        if (
            len(operands) <= (4 if vector else scalar_limit)
            and sum(e in IMMEDIATES for e, _ in operands) <= 2
            and all(
                encoding in (ENCODINGS | VECTOR_ENCODINGS)
                and operand_type in (TYPES | VECTOR_TYPES)
                and (encoding not in IMMEDIATES or operand_type in TYPES)
                for encoding, operand_type in operands
            )
        ):
            yield index, operands


def read_operand_calls(operands, *, materialize=True):
    calls = []
    has_modrm = False
    for encoding, operand_type in operands:
        if not materialize:
            tables.require(
                encoding in ENCODINGS
                and operand_type in TYPES | {"TYPE_XMM", "TYPE_MM64"},
                "Compact readers require ordinary legacy operands",
            )
        if encoding in ({"ENCODING_REG"} | RM_ENCODINGS) and not has_modrm:
            reader = "readModRM" if materialize else "readModRMScan"
            calls.append(f"(!insn->consumedModRM && {reader}(insn))")
            has_modrm = True
        if encoding == "ENCODING_REG":
            if materialize:
                calls.append(f"fixupRegisterOperand(insn, {operand_type})")
        elif encoding in RM_ENCODINGS:
            if materialize:
                calls.append(f"fixupRMOperand(insn, {operand_type}, {encoding})")
        elif encoding in VSIB_ENCODINGS:
            calls.append(
                f"readVSIBOperand(insn, {operand_type}, {encoding}, hasVVVV, &needVVVV)"
            )
            has_modrm = True
        elif encoding == "ENCODING_VVVV":
            calls.append(f"readVVVVOperand(insn, {operand_type}, hasVVVV, &needVVVV)")
        elif encoding == "ENCODING_WRITEMASK":
            calls.append("readMaskRegister(insn)")
        elif encoding == "ENCODING_Ia":
            calls.append(
                f"readMemoryOffset(insn, {'true' if materialize else 'false'})"
            )
        elif encoding in IMMEDIATES:
            reader = (
                f"readImmediate(insn, {IMMEDIATES[encoding]})"
                if materialize
                else f"readImmediateImpl(insn, {IMMEDIATES[encoding]}, false)"
            )
            calls.append(reader)
        elif materialize:
            calls.append(f"readOpcodeRegister(insn, {REGISTERS[encoding]})")
    return calls


def emit_switch(suffix):
    groups = defaultdict(list)
    for index, operands in read_specializations(suffix):
        groups[operands].append(index)

    lines = ["switch (insn->spec->operands) {"]
    for operands, indices in groups.items():
        lines.extend(f"case {index}:" for index in indices)
        calls = read_operand_calls(operands)
        if calls:
            lines.append("\tif (" + " ||\n\t    ".join(calls) + ")")
            lines.append("\t\treturn -1;")
        lines.append("\treturn needVVVV ? -1 : 0;")
    lines.extend(["default:", "\tbreak;", "}"])
    return "\n".join(lines)


def resolve_duplicates(operands):
    def resolve(index, visited=()):
        if index < 0 or index >= len(operands) or index in visited:
            raise ValueError("Invalid duplicate operand reference")
        encoding, operand_type = operands[index]
        if encoding == "ENCODING_DUP":
            if not re.fullmatch(r"TYPE_DUP[0-5]", operand_type):
                raise ValueError(f"Invalid duplicate type: {operand_type}")
            return resolve(int(operand_type[len("TYPE_DUP") :]), visited + (index,))
        return encoding, operand_type

    return tuple(resolve(index) for index in range(len(operands)))


VECTOR_TYPES = {
    "TYPE_XMM",
    "TYPE_YMM",
    "TYPE_ZMM",
    "TYPE_MM64",
    "TYPE_VK",
    "TYPE_MVSIBX",
    "TYPE_MVSIBY",
    "TYPE_MVSIBZ",
}


def translation_operand(operand):
    encoding, operand_type = operand
    if encoding in (RM_ENCODINGS - {"ENCODING_RM"}) | VSIB_ENCODINGS:
        encoding = "ENCODING_RM"
    return encoding, operand_type


def translation_specializations(suffix):
    for index, operands in enumerate(
        read_sets(
            X86 / f"X86GenDisassemblerTables{suffix}.inc", include_duplicates=True
        )
    ):
        # Translation emits duplicates in their original positions, including
        # forward references. Selected immediate types cannot change the opcode.
        operands = tuple(translation_operand(op) for op in resolve_duplicates(operands))
        vector = any(
            t in VECTOR_TYPES or e in {"ENCODING_VVVV", "ENCODING_WRITEMASK"}
            for e, t in operands
        )
        if (
            len(operands) <= (5 if vector else 3)
            and sum(encoding in IMMEDIATES for encoding, _ in operands) <= 2
            and all(
                encoding in (ENCODINGS | {"ENCODING_VVVV", "ENCODING_WRITEMASK"})
                and operand_type in (TYPES | VECTOR_TYPES)
                and (encoding not in IMMEDIATES or operand_type in TYPES)
                for encoding, operand_type in operands
            )
        ):
            yield index, operands


def translation_body(operands, *, emit_operands="emitOperands", failure_result="true"):
    lines = []
    for index, (encoding, operand_type) in enumerate(operands):
        if encoding in {"ENCODING_VVVV", "ENCODING_WRITEMASK"}:
            continue
        lines.append(
            f"\tstatic const OperandSpecifier op{index} = "
            f"{{ {encoding}, {operand_type} }};"
        )
    for index, (encoding, _) in enumerate(operands):
        if encoding == "ENCODING_VVVV":
            lines.append(f"\ttranslateRegister(mcInst, insn->vvvv, {emit_operands});")
            continue
        if encoding == "ENCODING_WRITEMASK":
            lines.extend(
                [
                    f"\tif (translateMaskRegister(mcInst, insn->writemask, {emit_operands}))",
                    f"\t\treturn {failure_result};",
                ]
            )
            continue
        if encoding in IMMEDIATES:
            lines.extend(
                [
                    "\ttranslateImmediate(",
                    "\t\tmcInst, insn->immediates[insn->numImmediatesTranslated++],",
                    f"\t\t&op{index}, insn, {emit_operands});",
                ]
            )
            continue
        function = (
            "translateRegRegister"
            if encoding == "ENCODING_REG"
            else (
                "translateRM"
                if encoding == "ENCODING_RM"
                else "translateOpcodeRegister"
            )
        )
        lines.extend(
            [
                f"\tif ({function}(mcInst, &op{index}, insn, {emit_operands}))",
                f"\t\treturn {failure_result};",
            ]
        )
    return lines


def emit_translation(suffix):
    groups = defaultdict(list)
    for index, operands in translation_specializations(suffix):
        groups[operands].append(index)

    lines = ["switch (insn->spec->operands) {"]
    for operands, indices in groups.items():
        lines.extend(f"case {index}:" for index in indices)
        lines.append("{")
        lines.extend(translation_body(operands))
        lines.extend(["\treturn false;", "}"])
    lines.extend(["default:", "\tbreak;", "}"])
    return "\n".join(lines)


def emit_scan(suffix):
    translations_by_index = dict(translation_specializations(suffix))
    groups = defaultdict(list)
    for index, operands in read_specializations(suffix):
        # Bound the fused code to scalar and three-operand VEX shapes.
        scalar = all(
            encoding in ENCODINGS and operand_type in TYPES
            for encoding, operand_type in operands
        )
        vex = (
            len(operands) == 3
            and {encoding for encoding, _ in operands}
            in (
                {"ENCODING_REG", "ENCODING_VVVV", "ENCODING_RM"},
                {"ENCODING_REG", "ENCODING_VVVV", "ENCODING_VSIB"},
            )
            and all(
                operand_type
                in TYPES | {"TYPE_XMM", "TYPE_YMM", "TYPE_MVSIBX", "TYPE_MVSIBY"}
                for _, operand_type in operands
            )
        )
        if index in translations_by_index and (scalar or vex):
            # DUP is absent from the read sequence but remains significant to
            # translation order and multiplicity. Both sequences identify a case.
            groups[(operands, translations_by_index[index])].append(index)

    lines = ["switch (insn->spec->operands) {"]
    for (reads, translations), indices in groups.items():
        lines.extend(f"case {index}:" for index in indices)
        lines.append("{")
        # A selection miss goes directly to the generic reader's own setup.
        lines.extend(
            [
                "\tint hasVVVV, needVVVV;",
                "",
                "\tinsn->operands = &x86OperandSets[insn->spec->operands][0];",
                "\thasVVVV = !readVVVV(insn);",
                "\tneedVVVV = hasVVVV && (insn->vvvv != 0);",
            ]
        )
        calls = read_operand_calls(reads)
        if calls:
            lines.append("\tif (" + " ||\n\t    ".join(calls) + ")")
            lines.append("\t\treturn X86_SCAN_INVALID;")
        lines.extend(
            [
                "\tif (needVVVV || finishDecodedInstruction(insn, true))",
                "\t\treturn X86_SCAN_INVALID;",
                "\t*size = (uint16_t)insn->length;",
                "\tif (beginTranslation(mcInst, insn))",
                "\t\treturn X86_SCAN_INVALID;",
            ]
        )
        lines.extend(
            translation_body(
                translations, emit_operands="false", failure_result="X86_SCAN_INVALID"
            )
        )
        lines.extend(["\treturn X86_SCAN_COMPLETE;", "}"])
    lines.extend(["default:", "\tbreak;", "}"])
    return "\n".join(lines)


def ud_opcode(suffix, name):
    return int(
        re.search(
            rf"X86_{name}\s*=\s*(\d+)", (X86 / f"X86GenInstrInfo{suffix}.inc").read_text()
        )[1]
    )


def instruction_specifiers(source):
    matches = re.findall(
        r"static const struct InstructionSpecifier x86DisassemblerInstrSpecifiers"
        r"\[(\d+)\] = \{(.*?)\n\};",
        source,
        re.S,
    )
    tables.require(len(matches) == 1, "Expected one instruction specifier table")
    bound, body = matches[0]
    entries = tables.scan_entries(
        tables.uncomment(body),
        re.compile(r"\s*\{\s*(\d+)\s*,\s*\}\s*,"),
        "instruction specifier",
    )
    tables.require(len(entries) == int(bound), "Instruction specifier count changed")
    return [tables.integer_value(value, "operand set") for (value,) in entries]


def equivalents16(suffix):
    lookup16 = (X86 / f"X86Lookup16{suffix}.inc").read_text()
    pair_body = lookup16.split(
        "static const x86_op_id_pair x86_16_bit_eq_tbl[] = {", 1
    )[1].split("};", 1)[0]
    pairs = [
        tuple(tables.integer_value(value, "16-bit equivalence pair") for value in pair)
        for pair in tables.scan_entries(
            tables.uncomment(pair_body),
            re.compile(r"\s*\{\s*(\d+),\s*(\d+)\s*\}\s*,"),
            "16-bit equivalence pair",
        )
    ]
    lookup_body = lookup16.split("static const uint16_t x86_16_bit_eq_lookup[] = {", 1)[
        1
    ].split("};", 1)[0]
    lookup = tables.numeric_values(
        tables.uncomment(lookup_body), "16-bit equivalence index"
    )
    equivalent = set()
    # Follow the actual lookup ranges, just as is16BitEquivalent does.
    for uid, first in enumerate(lookup):
        tables.require(first <= len(pairs), "16-bit equivalence index out of bounds")
        if first:
            i = first - 1
            while i < len(pairs) and pairs[i][0] == uid:
                equivalent.add(pairs[i])
                i += 1
    return equivalent


def packed_terminal(terminal):
    uid, operands, handler = terminal
    tables.require(0 <= uid < (1 << TERMINAL_UID_BITS), "Terminal UID exceeds storage")
    tables.require(
        0 <= operands < (1 << TERMINAL_OPERAND_BITS),
        "Terminal operand set exceeds storage",
    )
    tables.require(
        0 <= handler < (1 << (TERMINAL_BITS - TERMINAL_HANDLER_SHIFT)),
        "Terminal handler exceeds storage",
    )
    return uid | (operands << TERMINAL_UID_BITS) | (handler << TERMINAL_HANDLER_SHIFT)


def packed_terminal_decision(first, kind, words, kinds):
    if not first:
        return 0
    if kind == "MODRM_ONEENTRY":
        return words[first]
    if kind == "MODRM_SPLITRM":
        return words[first] | (words[first + 1] << TERMINAL_BITS) | TERMINAL_SPLIT
    tables.require(first <= tables.OFFSET_MASK, "Terminal offset exceeds storage")
    return TERMINAL_INDEXED | (kinds[kind] << tables.TYPE_SHIFT) | first


def public_instruction_values():
    header = (ROOT / "include/capstone/x86.h").read_text()
    body = header.split("typedef enum x86_insn {", 1)[1].split("} x86_insn;", 1)[0]
    public = {}
    value = -1
    for name, assigned in tables.scan_entries(
        tables.uncomment(body),
        re.compile(r"\s*(X86_INS_\w+)(?:\s*=\s*(0x[0-9a-fA-F]+|\d+))?\s*,"),
        "public instruction ID",
    ):
        value = int(assigned, 0) if assigned is not None else value + 1
        tables.require(name not in public, "Duplicate public instruction ID")
        public[name] = value
    tables.require(public["X86_INS_INVALID"] == 0, "Invalid public ID changed")
    return public


def public_instruction_ids(suffix):
    public = public_instruction_values()
    source = (X86 / f"X86GenInstrInfo{suffix}.inc").read_text()
    body = source.split("enum {", 1)[1].split("};", 1)[0]
    internal = {
        name: int(value)
        for name, value in tables.scan_entries(
            tables.uncomment(body),
            re.compile(r"\s*(X86_\w+)\s*=\s*(\d+)\s*(?:,|$)"),
            "internal instruction ID",
        )
    }
    mapping = {}
    source = tables.uncomment((X86 / f"X86MappingInsn{suffix}.inc").read_text())
    for name, public_name in re.findall(
        r"\{\s*(X86_\w+)\s*,\s*(X86_INS_\w+)\s*,", source
    ):
        uid, mapid = internal[name], public[public_name]
        tables.require(uid not in mapping, "Duplicate mapped instruction ID")
        tables.require(
            0 < mapid < (1 << TERMINAL_UID_BITS), "Public ID exceeds terminal storage"
        )
        mapping[uid] = mapid
    return mapping


def emit_terminal_tables(name, words, rows, kinds):
    alignment = " X86_DECODE_ALIGN" if name == "LegacyPublic" else ""
    lines = [f"static const uint32_t x86{name}Terminals[]{alignment} = {{"]
    lines += [
        "\t" + ", ".join(f"0x{word:08x}u" for word in words[start : start + 8]) + ","
        for start in range(0, len(words), 8)
    ]
    lines += [
        "};",
        f"static const uint64_t x86{name}Decisions[X86_TERMINAL_ROW_COUNT][2][256]{alignment} = {{",
    ]
    for row_maps in rows:
        lines.append("{")
        for row in row_maps:
            lines.append("{")
            values = []
            for first, kind in row:
                word = packed_terminal_decision(first, kind, words, kinds)
                values.append(f"UINT64_C(0x{word:016x})" if word else "0")
            lines += [
                "\t" + ", ".join(values[start : start + 4]) + ","
                for start in range(0, 256, 4)
            ]
            lines.append("},")
        lines.append("},")
    return lines + ["};", ""]


def scalar_terminal_form(operands, modrm):
    """Prove that checked ordinary-legacy reads produce legal scan operands.

    REX extends GPR and XMM indices only to 15; MMX masks them to three bits.
    These register classes need no additional validation. Sixteen-bit
    addressing cannot have REX.
    Every successfully read legacy address has a valid base/index. Explicitly
    exclude operand classes that require a further check or change the opcode.
    """
    gprs = {"TYPE_R8", "TYPE_R16", "TYPE_R32", "TYPE_R64", "TYPE_Rv"}
    registers = gprs | {"TYPE_XMM", "TYPE_MM64"}
    immediates = {"TYPE_REL", "TYPE_RELv", "TYPE_IMM", "TYPE_UIMM8"}
    for encoding, operand_type in operands:
        if encoding == "ENCODING_RM":
            if operand_type not in registers | {"TYPE_M"}:
                return False
            if (operand_type == "TYPE_M") == (modrm >= 0xC0):
                return False
        elif encoding == "ENCODING_REG":
            if operand_type not in registers:
                return False
        elif encoding in REGISTERS:
            if operand_type not in gprs:
                return False
        elif encoding == "ENCODING_Ia":
            if operand_type != "TYPE_MOFFS":
                return False
        elif encoding in IMMEDIATES:
            if operand_type not in immediates:
                return False
        else:
            return False
    return True


def legacy_terminal_model(suffix, *, public=False, contexts_to_project=TERMINAL_ROWS):

    common = (X86 / "X86DisassemblerDecoderCommon.h").read_text()
    contexts, kinds, names = tables.parse_common(common)
    source = (X86 / f"X86GenDisassemblerTables{suffix}.inc").read_text()
    ids = tables.parse_ids(source, contexts)
    maps = tables.parse_maps(
        (X86 / f"X86GenDisassemblerTables{suffix}2.inc").read_text(),
        names[:4] if suffix else names,
        len(contexts),
    )
    specifiers = instruction_specifiers(source)
    reads = dict(read_specializations(suffix, scalar_limit=3 if public else 2))
    translations = dict(translation_specializations(suffix))
    selected = {
        i: (ops, translations[i])
        for i, ops in reads.items()
        if i in translations
        and all(
            e in ENCODINGS
            and t in (TYPES | {"TYPE_XMM", "TYPE_MM64"} if public else TYPES)
            for e, t in ops
        )
    }
    if public:
        # Expand descriptor coverage without adding a new reader sequence to
        # the hot scan dispatch. Uncommon new sequences retain generic decoding.
        raw_groups, _, _, _, _, _ = legacy_terminal_model(suffix)
        existing_reads = {
            tuple(read_operand_calls(ops, materialize=False)) for ops, _ in raw_groups
        }
        selected = {
            i: shape
            for i, shape in selected.items()
            if tuple(read_operand_calls(shape[0], materialize=False)) in existing_reads
        }
    ud_opcodes = (ud_opcode(suffix, "UD0"), ud_opcode(suffix, "UD1"))
    groups = {}
    public_reader_shapes = {}
    terminals = [(0, 0, 0)]
    sequences = {}
    rows = []
    selected_counts = []
    # Match the primary and secondary contexts of getIDForMode.
    context_body = (
        source.split("static const uint8_t x86DisassemblerContexts[", 1)[1]
        .split("\n};", 1)[0]
        .split("{", 1)[1]
    )
    context_values = tables.comma_values(
        tables.uncomment(context_body), "attribute contexts"
    )
    # Keep the runtime row selector tied to the attribute definitions. A change
    # to these attributes must update the selector and generator together.
    attributes = dict(re.findall(r"ENUM_ENTRY\((ATTR_\w+),\s*([^\n]+?)\)", common))
    tables.require(
        [
            attributes.get(name)
            for name in (
                "ATTR_NONE",
                "ATTR_64BIT",
                "ATTR_REXW",
                "ATTR_OPSIZE",
                "ATTR_ADSIZE",
            )
        ]
        == ["0x00", "(0x1 << 0", "(0x1 << 3", "(0x1 << 4", "(0x1 << 5"],
        "Terminal attribute values changed",
    )
    tables.require(
        [context_values[i] for i in (0, 1, 9, 16, 32, 48)]
        == [
            "IC",
            "IC_64BIT",
            "IC_64BIT_REXW",
            "IC_OPSIZE",
            "IC_ADSIZE",
            "IC_OPSIZE_ADSIZE",
        ],
        "Terminal attribute contexts changed",
    )
    if contexts_to_project != TERMINAL_ROWS:
        tables.require(
            [context_values[i] for i in (5, 13, 3, 11)]
            == ["IC_64BIT_XD", "IC_64BIT_REXW_XD", "IC_64BIT_XS", "IC_64BIT_REXW_XS"],
            "Mandatory SSE attribute contexts changed",
        )
    equivalent = equivalents16(suffix)
    for _, attr_mask, mode16, has_op_size in contexts_to_project:
        context_name = context_values[attr_mask]
        row_maps = []
        for name, indices, source_rows in maps[:2]:
            number = indices[contexts.index(context_name)]
            source_row = (
                source_rows[number - 1] if number else (("MODRM_ONEENTRY", 0),) * 256
            )
            if mode16:
                second_number = indices[contexts.index(context_values[attr_mask | 16])]
                second_row = (
                    source_rows[second_number - 1]
                    if second_number
                    else (("MODRM_ONEENTRY", 0),) * 256
                )
            row = []
            for opcode, (kind, offset) in enumerate(source_row):
                count = {
                    "MODRM_ONEENTRY": 1,
                    "MODRM_SPLITRM": 2,
                    "MODRM_SPLITREG": 16,
                    "MODRM_SPLITMISC": 72,
                    "MODRM_FULL": 256,
                }[kind]
                uids = tuple(ids[offset : offset + count])
                tables.require(len(uids) == count, "Incomplete terminal sequence")
                if mode16:
                    second_kind, second_offset = second_row[opcode]
                    # Equal kinds preserve both lookups' ordered reads: either
                    # neither reads ModR/M, or the second reuses the first read.
                    # A secondary read that could fail independently stays in
                    # getIDForMode, as do its address-size repairs.
                    if (
                        kind != second_kind
                        or (
                            name == names[0]
                            and (opcode == 0xE3 or 0xA0 <= opcode <= 0xA3)
                        )
                        or (name == names[1] and opcode == 0xAE)
                    ):
                        row.append((0, "MODRM_ONEENTRY"))
                        continue
                    other_uids = ids[second_offset : second_offset + count]
                    tables.require(
                        len(other_uids) == count,
                        "Incomplete secondary terminal sequence",
                    )
                    uids = tuple(
                        b if not has_op_size and (a, b) in equivalent else a
                        for a, b in zip(uids, other_uids)
                    )
                if (
                    # UD1 and the full UD0 profile have runtime operands.
                    any(uid in uids for uid in ud_opcodes)
                    or not any(uids)
                    or any(uid and specifiers[uid] not in selected for uid in uids)
                ):
                    row.append((0, "MODRM_ONEENTRY"))
                    continue
                # Prove both reader and translator requirements for every
                # selected ModR/M, including duplicates. A future descriptor
                # that needs another validation keeps the generic path.
                safe = True
                for modrm in range(256):
                    uid = uids[tables.source_id(range(256), kind, 0, modrm)]
                    if uid:
                        read_ops, translate_ops = selected[specifiers[uid]]
                        safe &= scalar_terminal_form(read_ops + translate_ops, modrm)
                if not safe:
                    row.append((0, "MODRM_ONEENTRY"))
                    continue
                key = (kind, uids)
                if key not in sequences:
                    sequences[key] = len(terminals)
                    for uid in uids:
                        operands = specifiers[uid]
                        shape = selected.get(operands)
                        # Translation legality was proved above for this
                        # descriptor. Only ordered reads remain in a
                        # terminal handler; DUP expansion needs no handler.
                        if public and shape is not None:
                            calls = tuple(
                                read_operand_calls(shape[0], materialize=False)
                            )
                            shape = public_reader_shapes.setdefault(
                                calls, (shape[0], ())
                            )
                        if uid and shape not in groups:
                            groups[shape] = len(groups) + 1
                        terminals.append((uid, operands, groups[shape] if uid else 0))
                first = sequences[key]
                row.append((first, kind))
                # Exhaust every ModR/M selection, including invalid IDs. The
                # decision kind separately retains the ordered read requirement.
                for modrm in range(256):
                    delta = tables.source_id(range(256), kind, 0, modrm)
                    expected = tables.source_id(ids, kind, offset, modrm)
                    if mode16:
                        second = tables.source_id(
                            ids, second_kind, second_offset, modrm
                        )
                        if not has_op_size and (expected, second) in equivalent:
                            expected = second
                    tables.require(
                        terminals[first + delta][0] == expected,
                        "Terminal ID mismatch",
                    )
                    tables.require(
                        terminals[first + delta][1]
                        == specifiers[terminals[first + delta][0]],
                        "Terminal descriptor mismatch",
                    )
            selected_counts.append(sum(bool(first) for first, _ in row))
            row_maps.append(row)
        rows.append(row_maps)
    words = [packed_terminal(t) for t in terminals]
    reverse_kinds = {value: key for key, value in kinds.items()}
    for row_maps in rows:
        for row in row_maps:
            for first, kind in row:
                if not first:
                    continue
                word = packed_terminal_decision(first, kind, words, kinds)
                tables.require(
                    bool(word & (TERMINAL_INDEXED | TERMINAL_SPLIT))
                    == (kind != "MODRM_ONEENTRY"),
                    "Terminal read requirement changed",
                )
                for modrm in range(256):
                    expected = terminals[
                        first + tables.source_id(range(256), kind, 0, modrm)
                    ]
                    if word & TERMINAL_INDEXED:
                        offset = word & tables.OFFSET_MASK
                        packed_kind = reverse_kinds[
                            (word >> tables.TYPE_SHIFT) & tables.TYPE_MASK
                        ]
                        result = words[
                            offset + tables.source_id(range(256), packed_kind, 0, modrm)
                        ]
                    else:
                        shift = (
                            TERMINAL_BITS
                            if word & TERMINAL_SPLIT and modrm >= 0xC0
                            else 0
                        )
                        result = (word >> shift) & ((1 << TERMINAL_BITS) - 1)
                    tables.require(
                        result == packed_terminal(expected), "Packed terminal changed"
                    )
    return groups, terminals, rows, selected_counts, words, kinds


def emit_public_legacy_handlers(groups):
    # Native scan callers retain a handler dispatch. Public iterator flags use
    # the same ordered readers, independently of raw-state handler numbering.
    patterns = {}
    handlers = {}
    for (reads, _), handler in groups.items():
        calls = tuple(read_operand_calls(reads, materialize=False))
        if calls not in patterns:
            patterns[calls] = len(patterns)
        handlers[handler] = patterns[calls]
    lines = [
        "X86_DECODE_INLINE int scanLegacyPublicOperands(struct InternalInstruction *insn,",
        "\t\tuint16_t *size, unsigned int handler)",
        "{",
        "\tswitch (handler) {",
    ]
    for calls, pattern in patterns.items():
        lines += [
            f"\tcase {handler}:" for handler, p in handlers.items() if p == pattern
        ]
        if calls:
            lines += [
                "\t\tif (" + " ||\n\t\t    ".join(calls) + ")",
                "\t\t\treturn X86_SCAN_INVALID;",
            ]
        lines.append("\t\tbreak;")
    lines += [
        "\tdefault:",
        "\t\treturn X86_SCAN_INVALID;",
        "\t}",
        "\tif (finishDecodedInstruction(insn, false))",
        "\t\treturn X86_SCAN_INVALID;",
        "\t*size = (uint16_t)insn->length;",
        "\treturn X86_SCAN_COMPLETE;",
        "}",
        "",
    ]
    return lines


def emit_full_legacy_handlers(groups):
    lines = []
    for (read_ops, translations), handler in groups.items():
        lines += [
            f"static int decodeLegacyFullShape{handler}(struct InternalInstruction *insn, MCInst *mcInst, uint16_t *size)",
            "{",
        ]
        calls = read_operand_calls(read_ops)
        if calls:
            lines += [
                "\tif (" + " ||\n\t    ".join(calls) + ")",
                "\t\treturn X86_SCAN_INVALID;",
            ]
        lines += [
            "\tif (finishDecodedInstruction(insn, false))",
            "\t\treturn X86_SCAN_INVALID;",
            "\t*size = (uint16_t)insn->length;",
            "\tif (beginTranslation(mcInst, insn))",
            "\t\treturn X86_SCAN_INVALID;",
        ]
        lines += translation_body(
            translations, emit_operands="true", failure_result="X86_SCAN_INVALID"
        )
        lines += ["\treturn X86_DECODE_OPERANDS_READY;", "}"]
    lines += [
        "static int (*const x86LegacyFullHandlers[])(struct InternalInstruction *, MCInst *, uint16_t *) = {",
        "\tNULL,",
    ]
    lines += [f"\tdecodeLegacyFullShape{handler}," for handler in groups.values()]
    lines += ["};", ""]
    return lines


def emit_terminal_selection(target, modrm, entries, invalid):
    return [
        "\tif (decision & X86_TERMINAL_INDEXED) {",
        "\t\tunsigned int index = decision & X86_DECISION_OFFSET_MASK;",
        "\t\tswitch ((decision >> X86_DECISION_TYPE_SHIFT) & X86_DECISION_TYPE_MASK) {",
        "\t\tcase MODRM_SPLITREG:",
        f"\t\t\tindex += regFromModRM({modrm}) + ({modrm} >= 0xc0 ? 8 : 0);",
        "\t\t\tbreak;",
        "\t\tcase MODRM_SPLITMISC:",
        f"\t\t\tindex += {modrm} >= 0xc0 ? ({modrm} & 0x3f) + 8 : regFromModRM({modrm});",
        "\t\t\tbreak;",
        "\t\tcase MODRM_FULL:",
        f"\t\t\tindex += {modrm};",
        "\t\t\tbreak;",
        "\t\tdefault:",
        f"\t\t\treturn {invalid};",
        "\t\t}",
        f"\t\t{target} = {entries};",
        "\t} else {",
        f"\t\tunsigned int shift = (decision & X86_TERMINAL_SPLIT) && {modrm} >= 0xc0 ?",
        "\t\t\tX86_TERMINAL_REGISTER_SHIFT : 0;",
        f"\t\t{target} = (decision >> shift) & X86_TERMINAL_MASK;",
        "\t}",
    ]


def terminal_immediate_bytes(tail, size, address_size):
    readers = {
        f"readImmediateImpl(insn, {width}, false)": width
        for width in IMMEDIATES.values()
    }
    total, immediate = 0, size
    for call in tail:
        if call == "readMemoryOffset(insn, false)":
            total += address_size
            immediate = 0
        else:
            width = readers[call]
            immediate = immediate if width == "insn->immediateSize" else int(width)
            tables.require(immediate > 0, "Invalid immediate extent")
            total += immediate
    return total


def emit_batch_primary(suffix):
    if suffix:
        return "/* The private batch entries use the full decoder. */"
    # F2 and F3 select a mandatory SSE context on the 0F map. Keep
    # their rows shared by the packed scanners.
    contexts = TERMINAL_ROWS + (
        ("X86_BATCH_64_F2", 5, False, False),
        ("X86_BATCH_64_REXW_F2", 13, False, False),
        ("X86_BATCH_64_F3", 3, False, False),
        ("X86_BATCH_64_REXW_F3", 11, False, False),
        ("X86_BATCH_32_F2", 4, False, False),
        ("X86_BATCH_32_F3", 2, False, False),
    )
    groups, terminals, rows, _, _, _ = legacy_terminal_model(
        suffix, public=True, contexts_to_project=contexts
    )
    mapping = public_instruction_ids(suffix)
    widths = {}
    modrm_call = "(!insn->consumedModRM && readModRMScan(insn))"
    for (ops, _), handler in groups.items():
        reads = read_operand_calls(ops, materialize=False)
        modrm = bool(reads and reads[0] == modrm_call)
        tail = reads[1:] if modrm else reads
        tables.require(modrm_call not in tail, "Expected leading ModR/M")
        widths[handler] = modrm, tail

    # Leave every prefix or escape with the existing classifier. REX bytes
    # encode INC/DEC in i386 mode and use ordinary primary descriptors.
    header = tables.uncomment((X86 / "X86FeatureExtension.h").read_text())
    flags = header.split("feature_prefix_flags[256]", 1)[1].split("{", 1)[1].split("}", 1)[0]
    flags = [int(v.strip(), 0) for v in flags.split(",") if v.strip()]
    rex = int(re.search(r"\bFEATURE_REX_PREFIX\s*=\s*(\d+)", header)[1])
    tables.require(len(flags) == 256 and flags[0x0F] != 0, "Invalid primary opcode classes")

    indexed = []
    group_bit = 1 << 31

    def opcode_plans(context, secondary):
        mode16 = context.startswith("X86_TERMINAL_16")
        legacy = mode16 or context in ("X86_TERMINAL_32", "X86_TERMINAL_32_OPSIZE",
                             "X86_BATCH_32_F2", "X86_BATCH_32_F3")
        direct = []
        index = next(i for i, row in enumerate(contexts) if row[0] == context)
        has_opsize = contexts[index][3]
        immediate_size = 2 if has_opsize != mode16 and "REXW" not in context else 4
        address_size = 2 if mode16 and "ADSIZE" not in context else 4 if legacy else 8
        extents = {handler: (reads_modrm, terminal_immediate_bytes(tail, immediate_size, address_size))
                   for handler, (reads_modrm, tail) in widths.items()}
        for opcode, (first, kind) in enumerate(rows[index][int(secondary)]):
            if secondary:
                # getIDForMode owns size-prefixed branch and state-save repairs.
                # Other escape maps and feature extensions use the full decoder.
                excluded = opcode in (0x00, 0x01, 0x0F, 0x38, 0x3A, 0xC7) or (
                    has_opsize and (opcode == 0xAE or 0x80 <= opcode <= 0x8F))
            else:
                excluded = flags[opcode] and not (legacy and flags[opcode] == rex)
            if excluded or not first:
                direct.append(0)
                continue
            values = []
            for modrm in range(256):
                uid, _, handler = tables.source_id(terminals, kind, first, modrm)
                if not uid:
                    values.append(0)
                    continue
                reads_modrm, tail = extents[handler]
                reads_modrm |= kind != "MODRM_ONEENTRY"
                fixed = 1 + int(reads_modrm) + tail
                tables.require(fixed <= 15 and mapping[uid] < (group_bit >> 8), "Primary plan overflow")
                values.append((mapping[uid] << 8) | (0x10 if reads_modrm else 0) | fixed)
            # MOVD/MOVQ have separate register and memory encodings. Keep the
            # REX.W MMX pair in its existing group even when both public IDs
            # are MOVQ, so unrelated batch groups retain their indices.
            mmx_move = secondary and context == "X86_TERMINAL_64_REXW" and opcode in (0x6E, 0x7E)
            if len(set(values)) == 1 and not mmx_move:
                direct.append(values[0])
                continue
            by_reg = []
            for register in (False, True):
                for reg in range(8):
                    outcomes = {v for mr, v in enumerate(values)
                                if (mr >= 0xC0) == register and (mr >> 3) & 7 == reg}
                    by_reg.append(outcomes.pop() if len(outcomes) == 1 else 0)
            if not any(by_reg):
                direct.append(0)
                continue
            if by_reg not in indexed:
                indexed.append(by_reg)
            direct.append(group_bit | indexed.index(by_reg))
            for mr, expected in enumerate(values):
                fast = by_reg[((mr >> 3) & 7) + (8 if mr >= 0xC0 else 0)]
                tables.require(not fast or fast == expected, "Primary group changed a terminal")
                if context == "X86_TERMINAL_64" and not secondary and opcode >= 0xFE:
                    tables.require(fast == expected, "Incomplete AMD64 FE/FF group")
        tables.require(len(direct) == 256, "Incomplete primary opcode map")
        if context == "X86_TERMINAL_64" and not secondary:
            # scanOther64 treats every miss on a bare FE/FF as final. No
            # excluded, unprojected or direct opcode may bypass the proof.
            tables.require(
                all(plan & group_bit for plan in direct[0xFE:]),
                "Expected grouped AMD64 FE/FF opcodes",
            )
        return direct

    lines = ["#define X86_BATCH_REG_GROUP UINT32_C(0x80000000)"]
    for name, context, secondary in (
        ("x86Batch32Primary", "X86_TERMINAL_32", False),
        ("x86Batch64Primary", "X86_TERMINAL_64", False),
        ("x86Batch64RexWPrimary", "X86_TERMINAL_64_REXW", False),
        ("x86Batch64Secondary", "X86_TERMINAL_64", True),
        ("x86Batch64RexWSecondary", "X86_TERMINAL_64_REXW", True),
        ("x86Batch64OpSizeSecondary", "X86_TERMINAL_64_OPSIZE", True),
        ("x86Batch64RexWOpSizeSecondary", "X86_TERMINAL_64_REXW_OPSIZE", True),
        ("x86Batch64F2Secondary", "X86_BATCH_64_F2", True),
        ("x86Batch64RexWF2Secondary", "X86_BATCH_64_REXW_F2", True),
        ("x86Batch64F3Secondary", "X86_BATCH_64_F3", True),
        ("x86Batch64RexWF3Secondary", "X86_BATCH_64_REXW_F3", True),
    ):
        direct = opcode_plans(context, secondary)
        repeat = name.endswith(("F2Secondary", "F3Secondary"))
        if repeat:
            small = []
            for plan in direct:
                if plan & group_bit:
                    ordinal = plan & ~group_bit
                    tables.require(ordinal < 256, "Repeat-prefix group index overflow")
                    small.append((ordinal + 1) << 5)
                else:
                    extent = plan & 0x1f
                    tables.require(plan == 0 or ((plan >> 8) < 2048 and extent & 15),
                                   "Repeat-prefix plan overflow")
                    small.append((plan >> 8) * 32 + extent)
            lines += ["#ifdef X86_COMPACT_REPEAT64_SCAN",
                      f"static const uint16_t {name}[256] X86_REPEAT64_SCAN_DATA = {{"]
            for start in range(0, 256, 8):
                lines.append("	" + ", ".join(f"0x{v:04x}" for v in small[start:start+8]) + ",")
            lines += ["};", "#else"]
        lines.append(f"static const uint32_t {name}[256] = {{")
        for start in range(0, 256, 8):
            lines.append("\t" + ", ".join(f"0x{v:08x}u" for v in direct[start:start+8]) + ",")
        lines.append("};")
        if repeat:
            lines.append("#endif")
    lines.append("static const uint32_t x86BatchRegGroups[][16] = {")
    for group in indexed or [[0] * 16]:
        lines.append("\t{ " + ", ".join(f"0x{v:08x}u" for v in group) + " },")
    lines += ["};", "#ifdef CAPSTONE_PE32_SECONDARY_SCAN"]
    indexed.clear()
    for name, context, secondary in (
        ("x86Batch32Secondary", "X86_TERMINAL_32", True),
        ("x86Batch32OpSizeSecondary", "X86_TERMINAL_32_OPSIZE", True),
        ("x86Batch32F2Secondary", "X86_BATCH_32_F2", True),
        ("x86Batch32F3Secondary", "X86_BATCH_32_F3", True),
    ):
        direct = opcode_plans(context, secondary)
        lines.append(f"static const uint32_t {name}[256] X86_PE32_SCAN_DATA = {{")
        for start in range(0, 256, 8):
            lines.append("\t" + ", ".join(f"0x{v:08x}u" for v in direct[start:start+8]) + ",")
        lines.append("};")
    lines.append("static const uint32_t x86Batch32LegacyGroups[][16] X86_PE32_SCAN_DATA = {")
    for group in indexed or [[0] * 16]:
        lines.append("\t{ " + ", ".join(f"0x{v:08x}u" for v in group) + " },")
    lines += ["};", "#endif", "#ifdef X86_LEGACY16_SCAN"]
    indexed.clear()
    # The primary map depends on operand size. On the 0F map, address
    # size selects the table and an operand override defers near Jcc.
    # Prove all eight projections before sharing storage.
    def maps16(secondary):
        return [
            opcode_plans("X86_TERMINAL_16" + prefix, secondary)
            for prefix in ("", "_OPSIZE", "_ADSIZE", "_OPSIZE_ADSIZE")
        ]

    primary = maps16(False)
    escaped = maps16(True)
    tables.require(primary[:2] == primary[2:], "Address-dependent 16-bit primary plan")
    for plain, overridden in zip(escaped[::2], escaped[1::2]):
        expected = plain.copy()
        expected[0x80:0x90] = [0] * 16
        tables.require(overridden == expected, "Operand-dependent 16-bit escape plan")

    # Only the address-override escape map admits additional opcodes.
    # Reserve bit three of the extent for those entries. A width of 8
    # or a disagreement between two nonzero plans invalidates the fold.
    for plain, overridden in zip(escaped[0], escaped[2]):
        tables.require(not plain or plain == overridden, "Conflicting 16-bit escape plan")

    # Use eleven bits for the public ID. Bit four says to read ModR/M.
    # A nonzero cell with no fixed bytes is a group, not an instruction.
    def pack16(plan):
        if plan & group_bit:
            group = plan & ~group_bit
            tables.require(group < 2048, "16-bit group index overflow")
            return (group << 5) | 0x10
        public_id = plan >> 8
        tables.require(not plan or (public_id < 2048 and plan & 7 and not plan & 0xe8),
                       "16-bit scan plan overflow")
        return (public_id << 5) | (plan & 31)

    maps = [[pack16(v) for v in row] for row in primary[:2]]
    maps.append([pack16(plan) | (8 if plan and not plain else 0)
                 for plain, plan in zip(escaped[0], escaped[2])])
    lines.append("static const uint16_t x86Legacy16Scan[3][256] X86_LEGACY16_SCAN = {")
    for direct in maps:
        lines.append("\t{")
        for start in range(0, 256, 8):
            lines.append("\t\t" + ", ".join(f"0x{v:04x}u" for v in direct[start:start+8]) + ",")
        lines.append("\t},")
    lines.append("};\nstatic const uint16_t x86Legacy16Groups[][16] X86_LEGACY16_SCAN = {")
    for group in indexed:
        lines.append("\t{ " + ", ".join(f"0x{pack16(v):04x}u" for v in group) + " },")
    # One byte gives both the ModR/M group slot and the 16-bit displacement.
    lines.append("};\nstatic const uint8_t x86Legacy16ModRM[256] X86_LEGACY16_SCAN = {")
    modrm = []
    for mr in range(256):
        mod, rm = mr >> 6, mr & 7
        displacement = (2 if rm == 6 else 0, 1, 2, 0)[mod]
        slot = ((mr >> 3) & 7) + (8 if mod == 3 else 0)
        modrm.append((slot << 2) | displacement)
    for start in range(0, 256, 16):
        lines.append("\t" + ", ".join(str(v) for v in modrm[start:start+16]) + ",")
    return "\n".join(lines + ["};", "#endif"])


def emit_terminal(suffix):
    groups, terminals, rows, selected_counts, words, kinds = legacy_terminal_model(
        suffix
    )
    public_groups, public_terminals, public_rows, public_counts, _, _ = (
        legacy_terminal_model(suffix, public=True)
    )
    # Select the actual r32/rm32 descriptors, including in reduced builds.
    # The imported UD rows themselves have no operand descriptors.
    sets = read_sets(
        X86 / f"X86GenDisassemblerTables{suffix}.inc", include_duplicates=True
    )
    ud_reg, ud_mem = (
        sets.index((("ENCODING_REG", "TYPE_R32"), ("ENCODING_RM", kind)))
        for kind in ("TYPE_R32", "TYPE_M")
    )
    lines = [
        f"static const struct InstructionSpecifier x86UDReg = {{ {ud_reg} }};",
        f"static const struct InstructionSpecifier x86UDMem = {{ {ud_mem} }};",
        "",
        f"/* {len(terminals)} raw terminals, {len(groups)} raw handlers; selected opcodes {selected_counts}. */",
        f"/* {len(public_terminals)} public terminals, {len(public_groups)} public handlers; selected opcodes {public_counts}. */",
        f"#define X86_TERMINAL_INDEXED UINT64_C(0x{TERMINAL_INDEXED:x})",
        f"#define X86_TERMINAL_SPLIT UINT64_C(0x{TERMINAL_SPLIT:x})",
        f"#define X86_TERMINAL_MASK UINT64_C(0x{(1 << TERMINAL_BITS) - 1:x})",
        f"#define X86_TERMINAL_REGISTER_SHIFT {TERMINAL_BITS}",
        f"#define X86_TERMINAL_UID_MASK 0x{(1 << TERMINAL_UID_BITS) - 1:x}u",
        f"#define X86_TERMINAL_OPERAND_SHIFT {TERMINAL_UID_BITS}",
        f"#define X86_TERMINAL_OPERAND_MASK 0x{(1 << TERMINAL_OPERAND_BITS) - 1:x}u",
        f"#define X86_TERMINAL_HANDLER_SHIFT {TERMINAL_HANDLER_SHIFT}",
        "enum {",
    ]
    lines += [f"\t{name}," for name, _, _, _ in TERMINAL_ROWS]
    lines += ["\tX86_TERMINAL_ROW_COUNT,", "};"]
    # Public scans retain the exact reader calls, with the common ModR/M
    # requirement separated from the optional immediate-tail dispatch.
    modrm_call = "(!insn->consumedModRM && readModRMScan(insn))"
    public_tails = {(): 0}
    public_patterns = {0: 0}
    for (read_ops, _), handler in public_groups.items():
        calls = tuple(read_operand_calls(read_ops, materialize=False))
        modrm = bool(calls and calls[0] == modrm_call)
        tail = calls[1:] if modrm else calls
        tables.require(modrm_call not in tail, "ModR/M reader must precede immediates")
        if tail not in public_tails:
            public_tails[tail] = len(public_tails)
        public_patterns[handler] = (public_tails[tail] << 1) | modrm
        reconstructed = ((modrm_call,) if modrm else ()) + tail
        tables.require(reconstructed == calls, "Public reader sequence changed")
    mapping = public_instruction_ids(suffix)
    public_words = []
    for uid, _, handler in public_terminals:
        tables.require(not uid or uid in mapping, "Unmapped scalar terminal")
        public_words.append(
            packed_terminal(
                (mapping[uid] if uid else 0, public_patterns[handler], handler)
            )
        )
    # Both projections retain the same decision kind, invalid entries and readers.
    lines += emit_terminal_tables("Legacy", words, rows, kinds)
    lines += emit_terminal_tables("LegacyPublic", public_words, public_rows, kinds)
    lines.append("#ifdef X86_COMPACT_PUBLIC_HEADER")
    lines.append("static const uint8_t x86LegacyImmediateBytes[3][" + str(len(public_tails)) + "] = {")
    for size, address_size in ((2, 2), (4, 4), (4, 8)):
        extents = []
        for tail in public_tails:
            extents.append(str(terminal_immediate_bytes(tail, size, address_size)))
        lines.append("\t{ " + ", ".join(extents) + " },")
    lines += [
        "};",
        "",
        "X86_DECODE_INLINE bool selectPublicTerminal(uint64_t decision, uint8_t modrm, uint32_t *terminal)",
        "{",
        *emit_terminal_selection(
            "*terminal", "modrm", "x86LegacyPublicTerminals[index]", "false"
        ),
        "\treturn true;",
        "}",
        "#endif",
        "",
    ]
    lines += [
        "X86_LEGACY_SCAN_INLINE int decodeLegacyTerminal(struct InternalInstruction *insn,",
        "\t\t\t\tMCInst *mcInst, uint16_t *size, uint64_t decision, bool scan, unsigned *publicID, bool readerFlags)",
        "{",
        "\tuint32_t terminal;",
        "\tconst bool decisionModRM = (decision & (X86_TERMINAL_INDEXED | X86_TERMINAL_SPLIT)) != 0;",
        "\tif (decisionModRM) {",
        "\t\tif (publicID && readerFlags) {",
        "\t\t\t/* Select the public descriptor before consuming its addressing bytes. */",
        "\t\t\tif (!insn->consumedModRM && lookAtByte(insn, &insn->modRM))",
        "\t\t\t\treturn X86_SCAN_INVALID;",
        "\t\t} else if (scan ? readModRMScan(insn) : readModRM(insn)) {",
        "\t\t\treturn X86_SCAN_INVALID;",
        "\t\t}",
        "\t}",
        *emit_terminal_selection(
            "terminal",
            "insn->modRM",
            "publicID ? x86LegacyPublicTerminals[index] : x86LegacyTerminals[index]",
            "X86_SCAN_INVALID",
        ),
        "\tunsigned instructionID = terminal & X86_TERMINAL_UID_MASK;",
        "\tif (publicID) {",
        "\t\t/* Retain the original reader before invalid-ID rejection, including truncation. */",
        "\t\tif (readerFlags && decisionModRM && readModRMScan(insn))",
        "\t\t\treturn X86_SCAN_INVALID;",
        "\t\tif (!instructionID)",
        "\t\t\treturn X86_SCAN_INVALID;",
        "\t\tint status = readerFlags ?",
        "\t\t    scanPublicLegacyOperands(insn, size, (terminal >> X86_TERMINAL_OPERAND_SHIFT) & X86_TERMINAL_OPERAND_MASK) :",
        "\t\t    scanLegacyPublicOperands(insn, size, terminal >> X86_TERMINAL_HANDLER_SHIFT);",
        "\t\tif (status == X86_SCAN_COMPLETE)",
        "\t\t\t*publicID = instructionID;",
        "\t\treturn status;",
        "\t}",
        "\tinsn->instructionID = instructionID;",
        "\tinsn->spec = specifierForUID(insn->instructionID);",
        "\tif (!instructionID)",
        "\t\treturn X86_SCAN_INVALID;",
        "\tif (scan)",
        "\t\treturn scanLegacyOperands(insn, mcInst, size, terminal >> X86_TERMINAL_HANDLER_SHIFT);",
        "\tinsn->operands = x86OperandSets[(terminal >> X86_TERMINAL_OPERAND_SHIFT) & X86_TERMINAL_OPERAND_MASK];",
        "\tif (mcInst)",
        "\t\treturn x86LegacyFullHandlers[terminal >> X86_TERMINAL_HANDLER_SHIFT](insn, mcInst, size);",
        "\treturn x86LegacyHandlers[terminal >> X86_TERMINAL_HANDLER_SHIFT](insn);",
        "}",
    ]
    handlers = []
    scan_groups = {}
    scan_handlers = []
    for (read_ops, _), handler in groups.items():
        handlers += [
            f"static int readLegacyShape{handler}(struct InternalInstruction *insn)",
            "{",
        ]
        calls = read_operand_calls(read_ops)
        if calls:
            handlers += [
                "\tif (" + " ||\n\t    ".join(calls) + ")",
                "\t\treturn X86_SCAN_INVALID;",
            ]
        handlers += [
            "\tif (finishDecodedInstruction(insn, false))",
            "\t\treturn X86_SCAN_INVALID;",
            "\treturn X86_SCAN_RAW_READY;",
            "}",
        ]
        scan_calls = tuple(read_operand_calls(read_ops, materialize=False))
        if scan_calls not in scan_groups:
            scan_groups[scan_calls] = len(scan_groups) + 1
        scan_handlers.append(scan_groups[scan_calls])
    handlers += [
        "X86_DECODE_INLINE int scanLegacyOperands(struct InternalInstruction *insn,",
        "\t\tMCInst *mcInst, uint16_t *size, unsigned int handler)",
        "{",
        "\tswitch (handler) {",
    ]
    for calls, handler in scan_groups.items():
        handlers += [
            f"\tcase {raw_handler}:"
            for raw_handler, pattern in enumerate(scan_handlers, 1)
            if pattern == handler
        ]
        if calls:
            handlers += [
                "\t\tif (" + " ||\n\t\t    ".join(calls) + ")",
                "\t\t\treturn X86_SCAN_INVALID;",
            ]
        handlers.append("\t\tbreak;")
    handlers += [
        "\tdefault:",
        "\t\treturn X86_SCAN_INVALID;",
        "\t}",
        "\tif (finishDecodedInstruction(insn, false))",
        "\t\treturn X86_SCAN_INVALID;",
        "\t*size = (uint16_t)insn->length;",
        "\tif (mcInst && beginTranslation(mcInst, insn))",
        "\t\treturn X86_SCAN_INVALID;",
        "\treturn X86_SCAN_COMPLETE;",
        "}",
        "",
    ]
    handlers += [
        "static int (*const x86LegacyHandlers[])(struct InternalInstruction *) = {",
        "\tNULL,",
    ]
    handlers += [f"\treadLegacyShape{handler}," for handler in groups.values()]
    handlers += ["};", ""]
    public_reader = [
        "X86_DECODE_INLINE int scanPublicLegacyOperands(struct InternalInstruction *insn,",
        "\t\tuint16_t *size, unsigned int pattern)",
        "{",
        "\tif ((pattern & 1) && !insn->consumedModRM && readModRMScan(insn))",
        "\t\treturn X86_SCAN_INVALID;",
        "\tif (pattern >> 1) {",
        "\t\tswitch (pattern >> 1) {",
    ]
    for calls, kind in public_tails.items():
        if not kind:
            continue
        public_reader += [
            f"\t\tcase {kind}:",
            "\t\t\tif (" + " ||\n\t\t\t    ".join(calls) + ")",
            "\t\t\t\treturn X86_SCAN_INVALID;",
            "\t\t\tbreak;",
        ]
    public_reader += [
        "\t\tdefault:",
        "\t\t\treturn X86_SCAN_INVALID;",
        "\t\t}",
        "\t}",
        "\tif (finishDecodedInstruction(insn, false))",
        "\t\treturn X86_SCAN_INVALID;",
        "\t*size = (uint16_t)insn->length;",
        "\treturn X86_SCAN_COMPLETE;",
        "}",
        "",
    ]
    return "\n".join(
        handlers
        + emit_full_legacy_handlers(groups)
        + emit_public_legacy_handlers(public_groups)
        + public_reader
        + lines
    )


def vex_scan_form(operands, register_form):
    registers = {
        "TYPE_R8",
        "TYPE_R16",
        "TYPE_R32",
        "TYPE_R64",
        "TYPE_Rv",
        "TYPE_XMM",
        "TYPE_YMM",
    }
    immediates = {"TYPE_REL", "TYPE_RELv", "TYPE_IMM", "TYPE_UIMM8"}
    for encoding, operand_type in operands:
        if encoding == "ENCODING_RM":
            # ModR/M.r/m selects K0..K7 and ignores extension bits.
            # Opmasks in ModR/M.reg or vvvv still require validation.
            if register_form and operand_type == "TYPE_VK":
                continue
            if operand_type not in registers | {"TYPE_M"}:
                return False
            if (operand_type == "TYPE_M") == register_form:
                return False
        elif encoding in {"ENCODING_REG", "ENCODING_VVVV"}:
            if operand_type not in registers:
                return False
        elif encoding in REGISTERS:
            if operand_type not in registers - {"TYPE_XMM", "TYPE_YMM"}:
                return False
        elif encoding in IMMEDIATES:
            if operand_type not in immediates:
                return False
        else:
            return False
    return True


def public_vex_plan(ids, kind, offset, modrm, metadata, tails):
    uid = tables.source_id(ids, kind, offset, modrm)
    if not uid or uid >= len(metadata) or not metadata[uid]:
        return 0
    word = metadata[uid]
    public_id, flags = word >> 8, word & 255
    if not public_id or (flags >> 4) not in tails:
        return 0
    has_modrm = kind != "MODRM_ONEENTRY" or bool(flags & 4)
    form = 2 if modrm >= 0xc0 else 1
    if has_modrm and not flags & form:
        return 0
    tables.require(public_id < 2048, "VEX public ID overlaps the plan tags")
    return ((public_id << 3) | (int(has_modrm) << 2)
            | (int(not flags & 8) << 1) | tails[flags >> 4])


def emit_vex3_plans(ids, maps, contexts, context_values, attrs, pp, metadata, tails, wide=True):
    """Index uniform VEX operands by opcode, W, L, pp and bitness."""
    opcode_rows = []
    rows = [(0,) * 16]
    row_index = {rows[0]: 0}
    pairs, cache = [], {}

    def cell(kind, offset):
        key = kind, offset
        if key in cache:
            return cache[key]
        outcomes = [public_vex_plan(ids, kind, offset, mr, metadata, tails)
                    for mr in range(256)]
        # Register and memory operands may select different public IDs or
        # legality. Non-uniform ModR/M.reg and ModR/M.r/m groups fall back.
        pair = tuple(values[0] if all(n == values[0] for n in values) else 0
                     for values in (outcomes[:192], outcomes[192:]))
        if pair[0] == pair[1]:
            word = pair[0]
        else:
            if pair not in pairs:
                pairs.append(pair)
            word = 0x8000 | pairs.index(pair)
        cache[key] = word
        return word

    for number, (_, indices, entries) in enumerate(maps[1:4], start=1):
        by_selector = []
        for selector in range(16):
            flags = (attrs["ATTR_64BIT"] if wide else 0) | attrs["ATTR_VEX"] | pp[selector & 3]
            if selector & 4:
                flags |= attrs["ATTR_VEXL"]
            if selector & 8:
                flags |= attrs["ATTR_REXW"]
            index = indices[contexts.index(context_values[flags])]
            by_selector.append(entries[index - 1] if index else None)
        opcodes = []
        for opcode in range(256):
            # The canonical scan defers these IDs to generic decoding.
            repaired = ((number == 1 and (opcode == 0xae or 0x82 <= opcode <= 0x8f))
                        or (number == 2 and opcode == 0xf8))
            row = tuple(cell(*entry[opcode]) if entry and not repaired
                        and ((number != 1 or selector & 8) if wide else (number in (2, 3))) else 0
                        for selector, entry in enumerate(by_selector))
            if not wide:
                row = row[:8] + tuple(old if old == with_w else 0
                                      for old, with_w in zip(row[:8], row[8:]))
            if row not in row_index:
                row_index[row] = len(rows)
                rows.append(row)
            opcodes.append(row_index[row])
        opcode_rows.append(opcodes)
    width = "uint8_t" if len(rows) <= 256 else "uint16_t"
    tables.require(len(rows) <= 65536 and len(pairs) < 32768, "VEX3 plan index overflow")
    kind = "" if wide else "32"
    lines = [f"#ifdef X86_DEFINE_VEX3_PUBLIC_PLANS{kind}",
             f"static const {width} x86Vex3OpcodeRows{kind}[3][256] = {{"]
    for row in opcode_rows:
        lines.append("\t{")
        for i in range(0, 256, 16):
            lines.append("\t\t" + ", ".join(map(str, row[i:i+16])) + ",")
        lines.append("\t},")
    lines += ["};", f"static const uint16_t x86Vex3PublicRows{kind}[{len(rows)}][16] = {{"]
    for row in rows:
        lines.append("\t{ " + ", ".join(map(str, row)) + " },")
    lines += ["};", f"static const uint16_t x86Vex3FormPlans{kind}[{len(pairs)}][2] = {{"]
    for row in pairs:
        lines.append("\t{ " + ", ".join(map(str, row)) + " },")
    return lines + ["};", "#endif", ""]


def emit_vex2_plans(suffix, source, contexts, names, context_values, attrs, pp,
                    metadata, patterns):
    """Collapse identical ModR/M outcomes into one public ID and operand extent."""
    ids = tables.parse_ids(source, contexts)
    maps = tables.parse_maps(
        (X86 / f"X86GenDisassemblerTables{suffix}2.inc").read_text(),
        names[:4] if suffix else names, len(contexts),
    )
    _, indices, rows = maps[1]
    tails = {number: len(lengths) for lengths, number in patterns.items()
             if not lengths or lengths == ("1",)}
    out, groups = [], []
    for selector in range(8):
        attributes = attrs["ATTR_VEX"] | pp[selector & 3]
        if selector & 4:
            attributes |= attrs["ATTR_VEXL"]
        index = indices[contexts.index(context_values[attributes])]
        long_index = indices[contexts.index(context_values[attributes | attrs["ATTR_64BIT"]])]
        tables.require(index == long_index, "VEX2 opcode map differs by bitness")
        row = rows[index - 1] if index else [("MODRM_ONEENTRY", 0)] * 256
        plans = []
        for opcode, (kind, offset) in enumerate(row):
            def plan(modrm):
                return public_vex_plan(ids, kind, offset, modrm, metadata, tails)

            # These opcodes retain the general ID and size repairs of tryVexTerminalScan.
            if opcode == 0xae or 0x82 <= opcode <= 0x8f:
                plans.append(0)
                continue
            candidate = plan(0)
            if candidate and all(plan(mr) == candidate for mr in range(1, 256)):
                plans.append(candidate)
            else:
                # ModR/M.mod selects the operand form, and ModR/M.reg selects
                # a group opcode. Only uniform outcomes within each partition
                # can use a public plan. Zero retains canonical decoding.
                outcomes = [plan(mr) for mr in range(256)]
                group = []
                for register_form in (False, True):
                    for reg in range(8):
                        values = [outcomes[mr] for mr in range(256)
                                  if (mr >= 0xc0) == register_form
                                  and ((mr >> 3) & 7) == reg]
                        group.append(values[0] if len(set(values)) == 1 else 0)
                if not any(group):
                    plans.append(0)
                    continue
                tables.require(all(not word or word & 4 for word in group),
                               "VEX2 grouped outcome has no ModR/M")
                group = tuple(group)
                if group not in groups:
                    groups.append(group)
                index = groups.index(group)
                tables.require(index < 32768, "VEX2 group index exceeds tag")
                plans.append(32768 | index)
        out.append(plans)
    if not any(any(row) for row in out):
        return ["#define X86_HAS_VEX2_PUBLIC_PLANS 0",
                "#define X86_HAS_VEX2_PUBLIC_GROUPS 0", ""]
    # L commonly selects only operand width, which the public scan result
    # does not expose. Preserve differing validity or IDs through tagged pairs.
    length_pairs, shared = [], []
    for prefix in range(4):
        row = []
        for opcode in range(256):
            pair = (out[prefix][opcode], out[prefix + 4][opcode])
            if pair[0] == pair[1]:
                row.append(pair[0])
            else:
                if pair not in length_pairs:
                    length_pairs.append(pair)
                index = length_pairs.index(pair)
                tables.require(index < 16384, "VEX2 length index exceeds tag")
                row.append(16384 | index)
        shared.append(row)
    # Check all original selectors before replacing the dense generated rows.
    for selector in range(8):
        for opcode in range(256):
            plan = shared[selector & 3][opcode]
            if plan & 16384:
                plan = length_pairs[plan & 16383][selector >> 2]
            tables.require(plan == out[selector][opcode], "VEX2 compact plan differs")
    out = shared
    lines = ["#define X86_HAS_VEX2_PUBLIC_PLANS 1",
             "#ifdef X86_DEFINE_VEX2_PUBLIC_PLANS",
             "enum { X86_VEX2_PUBLIC_LENGTH = 16384, X86_VEX2_PUBLIC_GROUP = 32768 };",
        "/* Public plan, tagged L pair or ModR/M group by pp/opcode. */",
             "static const uint16_t x86Vex2PublicPlans[4][256] = {"]
    for row in out:
        lines.append("\t{")
        for i in range(0, len(row), 16):
            lines.append("\t\t" + ", ".join(map(str, row[i:i + 16])) + ",")
        lines.append("\t},")
    lines += ["};", "", f"#define X86_HAS_VEX2_PUBLIC_GROUPS {int(bool(groups))}"]
    lines += [f"#define X86_HAS_VEX2_LENGTH_PLANS {int(bool(length_pairs))}"]
    if length_pairs:
        lines += [f"static const uint16_t x86Vex2LengthPlans[{len(length_pairs)}][2] = {{"]
        for pair in length_pairs:
            lines.append("\t{ " + ", ".join(map(str, pair)) + " },")
        lines += ["};", ""]
    if groups:
        lines += [
                  "/* Register form and ModR/M.reg select an exact public plan. */",
                  f"static const uint16_t x86Vex2PublicGroups[{len(groups)}][16] = {{"]
        for group in groups:
            lines.append("\t{ " + ", ".join(map(str, group)) + " },")
        lines += ["};"]
    lines += ["#endif", ""]
    if not suffix:
        lines += emit_vex3_plans(ids, maps, contexts, context_values, attrs, pp, metadata, tails)
    return lines


def emit_public_evex_records(suffix):
    if suffix:
        return ["/* Public EVEX scan tables are used only in full builds. */"]

    # These rows already prove the public ID and trailing imm8 for all
    # admitted registers and values. The projected table does not copy
    # mnemonics or detailed operand descriptors.
    source = (X86 / "X86GenPlainEvexRegisterOutput.inc").read_text()
    names = re.findall(r'\{ \{ (X86_INS_\w+), "[^"]+", \d+, \{[^}]*\}, '
                       r'\{[^}]*\}, ([01]) \}, EVEX_REGISTERS_(\w+) \}', source)
    tables.require(len(names) == source.count('EVEX_REGISTERS_'), "Review EVEX register row layout")
    keys = []
    for marker in ("plain_evex_opcodes[3][256]", "plain_evex_prefixes[][24]"):
        match = re.search(re.escape(marker) + r"\s*=\s*\{(.*?)\n\};", source, re.S)
        tables.require(match, "Missing EVEX source table")
        keys.append([int(n) for n in re.findall(r"\d+", match[1])])
    opcodes, selectors = keys
    tables.require(len(opcodes) == 3 * 256 and len(selectors) % 24 == 0,
                   "Unexpected EVEX source table dimensions")

    row_index = {}
    index = [0] * (3 * 256)
    words = [tuple([None] * 24)]
    row_index[words[0]] = 0
    for opcode, plan in enumerate(opcodes):
        group = []
        for row in selectors[24 * plan : 24 * (plan + 1)]:
            group.append(names[row - 1] if row else None)
        group = tuple(group)
        if group not in row_index:
            row_index[group] = len(words)
            words.append(group)
        index[opcode] = row_index[group]
    tables.require(len(words) <= 256, "EVEX index no longer fits in one byte")

    lines = ["static const uint8_t x86PublicEvexRegisterIndex[3][256] = {"]
    for m in range(3):
        lines.append("\t{")
        for offset in range(m * 256, (m + 1) * 256, 16):
            lines.append("\t\t" + ", ".join(map(str, index[offset : offset + 16])) + ",")
        lines.append("\t},")
    # A (map, opcode, W, pp) can admit several vector lengths, but its
    # register ID, immediate and reserved-source check must be identical.
    def pack_lengths(triple):
        admitted = {row for row in triple if row is not None}
        if not admitted:
            return "0"
        tables.require(len(admitted) == 1, "EVEX register record depends on L'L")
        ((name, imm, order),) = admitted
        lengths = sum(1 << ll for ll, row in enumerate(triple) if row is not None)
        flags = (lengths << 2) | int(imm) | (2 if order != "THREE" else 0)
        return f"({name} << 5) | {flags}"

    lines += ["};", "static const uint16_t x86PublicEvexRegisterRows[][8] = {"]
    for group in words:
        lines.append("\t{")
        for offset in (0, 12):
            packed = [
                pack_lengths(group[i : i + 3]) for i in range(offset, offset + 12, 3)
            ]
            lines.append("\t\t" + ", ".join(packed) + ",")
        lines.append("\t},")
    return lines + ["};", ""]


def emit_vex_scan_rows(suffix, metadata, patterns, public_plans=False, pe32=False):
    common = (X86 / "X86DisassemblerDecoderCommon.h").read_text()
    contexts, kinds, names = tables.parse_common(common)
    source = (X86 / f"X86GenDisassemblerTables{suffix}.inc").read_text()
    context_body = re.search(
        r"static const uint8_t x86DisassemblerContexts\[\d+\] = \{(.*?)\};",
        tables.uncomment(source),
        re.S,
    )
    tables.require(context_body is not None, "Missing VEX source context table")
    context_values = tables.comma_values(context_body[1], "VEX contexts")
    attrs = {
        name: 1 << int(bit)
        for name, bit in re.findall(
            r"ENUM_ENTRY\((ATTR_\w+), \(0x1 << (\d+)\)\)", common
        )
    }
    pp = (0, attrs["ATTR_OPSIZE"], attrs["ATTR_XS"], attrs["ATTR_XD"])
    packed = (X86 / f"X86GenDisassemblerTablesPacked{suffix}.inc").read_text()
    # References must use the current deduplicated row numbers, verified by
    # the owning packed-table generator against every source decision.
    expected, _, _, _ = tables.render(
        X86, suffix, contexts, kinds, names[:4] if suffix else names, True
    )
    tables.require(packed == expected, "Regenerate packed x86 tables before VEX rows")
    if pe32:
        if suffix:
            return ["/* PE32 VEX3 records are used only in full builds. */"]
        ids = tables.parse_ids(source, contexts)
        maps = tables.parse_maps((X86 / "X86GenDisassemblerTables2.inc").read_text(),
                                 names, len(contexts))
        tails = {number: len(lengths) for lengths, number in patterns.items()
                 if not lengths or lengths == ("1",)}
        return emit_vex3_plans(ids, maps, contexts, context_values, attrs, pp, metadata, tails, wide=False)
    lines = [
        "/* W, L and pp select existing validated opcode rows directly. */",
        "static const struct ModRMDecision *const x86VexScanRows[3][16] = {",
    ]
    for name in names[1:4]:
        index_body = re.search(
            r"static const unsigned char index_" + name + r"\[\] = \{(.*?)\};",
            packed,
            re.S,
        )
        tables.require(index_body is not None, "Missing packed VEX opcode map")
        indices = tables.numeric_values(index_body[1], "VEX packed indices")
        tables.require(len(indices) == len(contexts), "VEX row context count changed")
        lines.append("\t{")
        for key in range(16):
            attributes = attrs["ATTR_64BIT"] | attrs["ATTR_VEX"] | pp[key & 3]
            if key & 4:
                attributes |= attrs["ATTR_VEXL"]
            if key & 8:
                attributes |= attrs["ATTR_REXW"]
            row = indices[contexts.index(context_values[attributes])]
            # A two-byte VEX has map 1 and W=0. Its 32-bit reader uses
            # these same entries with the address and operand sizes of its mode.
            if name == names[1] and key < 8:
                other = indices[contexts.index(context_values[attributes & ~attrs["ATTR_64BIT"]])]
                tables.require(row == other, "VEX2 row differs between 32 and 64 bits")
            lines.append(
                f"\t\t{name}[{row - 1}].modRMDecisions," if row else "\t\tNULL,"
            )
        lines.append("\t},")
    lines += ["};", ""]
    if public_plans:
        return emit_vex2_plans(suffix, source, contexts, names, context_values,
                              attrs, pp, metadata, patterns)
    return lines


def emit_vex_scan(suffix, public_plans=False, pe32=False):
    # MODE_64BIT ordinary VEX registers are at most 15. Admitted classes have
    # no gather, mask, register-limit or predicate-dependent opcode checks.
    # The scan result needs the immediate extent, not a materialized operand.
    # REG, RM and imm8 (for example RORX) are validated by vex_scan_form.
    reads = dict(read_specializations(suffix, scalar_limit=3))
    translations = dict(translation_specializations(suffix))
    source = (X86 / f"X86GenDisassemblerTables{suffix}.inc").read_text()
    specifiers = instruction_specifiers(source)
    patterns = {(): 0}
    flags = []
    for operands in specifiers:
        if operands not in reads or operands not in translations:
            flags.append(0)
            continue
        read_ops, translate_ops = reads[operands], translations[operands]
        forms = int(vex_scan_form(read_ops + translate_ops, False)) | (
            int(vex_scan_form(read_ops + translate_ops, True)) << 1
        )
        if not forms:
            flags.append(0)
            continue
        immediates = tuple(IMMEDIATES[e] for e, _ in read_ops if e in IMMEDIATES)
        if immediates not in patterns:
            patterns[immediates] = len(patterns)
        tables.require(len(patterns) <= 16, "VEX scan read patterns exceed storage")
        has_modrm = any(e in {"ENCODING_RM", "ENCODING_REG"} for e, _ in read_ops)
        has_vvvv = any(e == "ENCODING_VVVV" for e, _ in read_ops)
        flags.append(
            forms
            | (int(has_modrm) << 2)
            | (int(has_vvvv) << 3)
            | (patterns[immediates] << 4)
        )
    ud1 = ud_opcode(suffix, "UD1")
    flags[ud1] = 0
    tables.require(all(0 <= f <= 255 for f in flags), "VEX scan flags exceed a byte")
    mapping = public_instruction_ids(suffix)
    metadata = [
        f | (mapping.get(uid, 0) << 8) if f else 0 for uid, f in enumerate(flags)
    ]
    lines = [
        f"/* {sum(bool(f) for f in flags)} admitted UIDs, {len(patterns)} immediate patterns. */",
        "enum { X86_VEX_SCAN_MEMORY = 1, X86_VEX_SCAN_REGISTER = 2,",
        "       X86_VEX_SCAN_MODRM = 4, X86_VEX_SCAN_VVVV = 8,",
        "       X86_VEX_SCAN_PATTERN_SHIFT = 4, X86_VEX_SCAN_PUBLIC_SHIFT = 8 };",
        "static const uint32_t x86VexScanMetadata[] X86_DECODE_ALIGN = {",
    ]
    lines += [
        "\t" + ", ".join(f"0x{f:08x}u" for f in metadata[i : i + 8]) + ","
        for i in range(0, len(metadata), 8)
    ]
    lines += [
        "};",
        "",
        "X86_DECODE_INLINE int readVexScanImmediates(struct InternalInstruction *insn, unsigned pattern)",
        "{",
        "\tswitch (pattern) {",
    ]
    for immediates, pattern in patterns.items():
        lines.append(f"\tcase {pattern}:")
        if immediates:
            calls = [f"readImmediateImpl(insn, {size}, false)" for size in immediates]
            lines += [
                "\t\tif (" + " ||\n\t\t    ".join(calls) + ")",
                "\t\t\treturn X86_SCAN_INVALID;",
            ]
        lines.append("\t\treturn X86_SCAN_COMPLETE;")
    lines += ["\tdefault:", "\t\treturn X86_SCAN_INVALID;", "\t}", "}"]
    if pe32:
        return "\n".join(emit_vex_scan_rows(suffix, metadata, patterns, pe32=True))
    return "\n".join(emit_vex_scan_rows(suffix, metadata, patterns, public_plans) + ([] if public_plans else lines))


def emit_writemask_opcodes(suffix):
    source = X86 / f"X86GenDisassemblerTables{suffix}.inc"
    sets = read_sets(source)
    specifiers = instruction_specifiers(source.read_text())
    masked = [
        any(encoding == "ENCODING_WRITEMASK" for encoding, _ in sets[index])
        for index in specifiers
    ]
    # UD1 uses hand-written operands instead of its generated descriptor.
    masked[ud_opcode(suffix, "UD1")] = False
    if not any(masked):
        return (
            "static inline bool x86HasWritemaskOperand(unsigned opcode)\n"
            "{\n\t(void)opcode;\n\treturn false;\n}"
        )
    bits = bytearray((len(masked) + 7) // 8)
    for opcode, flag in enumerate(masked):
        if flag:
            bits[opcode // 8] |= 1 << (opcode % 8)
    rows = [
        "\t" + ", ".join(f"0x{value:02x}" for value in bits[i : i + 16]) + ","
        for i in range(0, len(bits), 16)
    ]
    return "\n".join(
        [
            "static const uint8_t x86WritemaskOpcodes[] = {",
            *rows,
            "};",
            "",
            "static inline bool x86HasWritemaskOperand(unsigned opcode)",
            "{",
            "\treturn (x86WritemaskOpcodes[opcode >> 3] >> (opcode & 7)) & 1;",
            "}",
        ]
    )


def vector_narrowing_ids(source):
    """Read the public IDs that the canonical postprinter's narrowing switch can repair."""
    declaration = "static uint8_t vector_narrow_source_element_size(unsigned int id)"
    source = tables.uncomment(source)
    tables.require(source.count(declaration) == 1, "Review vector narrowing helper")
    switch = re.match(
        r"\s*\{\s*switch\s*\(id\)\s*\{\s*default\s*:\s*return\s+0\s*;"
        r"([^{}]*)\}\s*\}", source.split(declaration, 1)[1]
    )
    tables.require(switch is not None, "Review vector narrowing switch")
    groups = tables.scan_entries(
        switch[1], re.compile(r"((?:\s*case\s+X86_INS_\w+\s*:)+)\s*return\s+[248]\s*;"),
        "vector narrowing cases",
    )
    return {name for cases, in groups for name in re.findall(r"X86_INS_\w+", cases)}


def vex_plain_public_ids():
    """All reachable VEX forms of each selected ID have ordinary vector operands."""
    source = X86 / "X86GenDisassemblerTables.inc"
    operands = read_sets(source)
    descriptors = instruction_specifiers(source.read_text())
    public = public_instruction_ids("")
    contexts, _, names = tables.parse_common((X86 / "X86DisassemblerDecoderCommon.h").read_text())
    ids = tables.parse_ids(source.read_text(), contexts)
    maps = tables.parse_maps((X86 / "X86GenDisassemblerTables2.inc").read_text(), names, len(contexts))
    vex = [i for i, context in enumerate(contexts) if context.startswith("IC_VEX")]
    tables.require(vex, "No VEX decoder contexts")
    decisions = set()
    for _, indices, rows in maps[1:4]:
        for index in {indices[i] for i in vex} - {0}:
            decisions.update(rows[index - 1])

    vector = {"TYPE_XMM", "TYPE_YMM"}
    ordinary = vector | {
        "TYPE_R32", "TYPE_R64", "TYPE_M", "TYPE_MVSIBX", "TYPE_MVSIBY", "TYPE_UIMM8", "TYPE_IMM5"
    }
    reads = {"ENCODING_REG", "ENCODING_RM", "ENCODING_VVVV", "ENCODING_IB", "ENCODING_VSIB"}
    reachable = {
        tables.source_id(ids, kind, offset, modrm)
        for kind, offset in decisions
        for modrm in range(256)
    } - {0}
    values = public_instruction_values()
    # LES and LDS use the same leading byte in legacy mode.
    excluded = {values["X86_INS_LES"], values["X86_INS_LDS"]}
    excluded.update(values[name] for name in vector_narrowing_ids((X86 / "X86Mapping.c").read_text()))

    ordinary_ids = set()
    for opcode in reachable:
        current = operands[descriptors[opcode]]
        if any(t in vector for _, t in current) and all(e in reads and t in ordinary for e, t in current):
            ordinary_ids.add(public[opcode])
        else:
            excluded.add(public[opcode])
    return ordinary_ids - excluded


def emit_vex_plain_detail(suffix):
    if suffix:
        return "/* Only full builds use the VEX detail classifier. */"
    members = vex_plain_public_ids()
    bits = bytearray(max(members) // 8 + 1)
    for value in members:
        bits[value // 8] |= 1 << (value % 8)
    lines = ["static const uint8_t x86PlainVexDetail[] = {"]
    for start in range(0, len(bits), 16):
        lines.append("\t" + ", ".join(f"0x{v:02x}" for v in bits[start:start + 16]) + ",")
    return "\n".join(lines + ["};"])


def generated_output(emit):
    return (
        "/* Capstone Disassembly Engine */\n"
        "/* SPDX-License-Identifier: BSD-3-Clause */\n"
        "/* Generated by suite/synctools/x86_operand_specializations.py; do not edit. */\n\n"
        "#ifdef CAPSTONE_X86_REDUCE\n"
        + emit("_reduce")
        + "\n#else\n"
        + emit("")
        + "\n#endif\n"
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="reject stale output")
    args = parser.parse_args()
    outputs = [
        (OUTPUT, emit_switch),
        (TRANSLATE_OUTPUT, emit_translation),
        (SCAN_OUTPUT, emit_scan),
        (TERMINAL_OUTPUT, emit_terminal),
        (X86 / "X86GenBatchPrimary.inc", emit_batch_primary),
        (X86 / "X86GenVexScan.inc", emit_vex_scan),
        (X86 / "X86GenVexPublicPlans.inc", lambda suffix: emit_vex_scan(suffix, True)),
        (X86 / "X86GenVexPublicPlans32.inc", lambda suffix: emit_vex_scan(suffix, pe32=True)),
        (X86 / "X86GenPublicEvexRecords.inc", lambda suffix: "\n".join(emit_public_evex_records(suffix))),
        (X86 / "X86GenWritemask.inc", emit_writemask_opcodes),
        (X86 / "X86GenVexPlainDetail.inc", emit_vex_plain_detail),
    ]
    generated = [(path, generated_output(emit)) for path, emit in outputs]
    for path, output in generated:
        if args.check:
            if not path.exists() or path.read_text(encoding="utf-8") != output:
                parser.exit(1, f"{path} is stale; run {Path(__file__).name}\n")
        else:
            path.write_text(output, encoding="utf-8")


if __name__ == "__main__":
    main()
