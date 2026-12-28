#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause

import importlib.util
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "suite/synctools"))
SPEC = importlib.util.spec_from_file_location(
    "instr_desc_rows", ROOT / "suite/synctools/instr_desc_rows.py"
)
ROWS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ROWS)

# The generator's own form, with an operand list that two instructions share.
GENERATED = """\
typedef struct ToyInstrTable {
  MCInstrDesc Insts[3];
  MCOperandInfo OperandInfo[4];
  MCPhysReg ImplicitOps[1];
} ToyInstrTable;

static const ToyInstrTable ToyDescs = {
  {
  { 2, &ToyDescs.OperandInfo[2] },  // Inst #2 = SUB
  { 0, &ToyDescs.OperandInfo[1] },  // Inst #1 = NOP
  { 2, &ToyDescs.OperandInfo[2] },  // Inst #0 = ADD
  }, {
    /* 0 */
"""


class DescriptorRows(unittest.TestCase):
    def test_pointers_become_offsets(self):
        text = ROWS.pointer_free(GENERATED)
        self.assertIn("  MCInstrDescRow Insts[3];\n", text)
        self.assertIn("  { 2, 2 },  // Inst #2 = SUB\n", text)
        self.assertNotIn("&ToyDescs", text)
        self.assertEqual(ROWS.pointer_free(text), text)

    def test_other_sources_stay(self):
        source = "static const MCInstrDesc OldInsts[] = {\n  { 1, OperandInfo2 },\n"
        self.assertEqual(ROWS.pointer_free(source), source)

    def test_rejected_layouts(self):
        for old, new, why in (
            ("OperandInfo[2] },  // Inst #0", "OperandInfo[3] },  // Inst #0", "fit"),
            ("// Inst #1 = NOP", "// Inst #0 = NOP", "order"),
            ("{ 0, &ToyDescs.OperandInfo[1] }", "{ 0, 0, 1 }", "layout"),
            ("  MCOperandInfo Operand", "  int Other;\n  MCOperandInfo Operand", "follow"),
        ):
            with self.subTest(new=new):
                changed = GENERATED.replace(old, new)
                self.assertNotEqual(changed, GENERATED)
                with self.assertRaisesRegex(ValueError, why):
                    ROWS.pointer_free(changed)


if __name__ == "__main__":
    unittest.main()
