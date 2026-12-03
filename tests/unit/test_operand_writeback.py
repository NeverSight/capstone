#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause

import importlib.util
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "operand_writeback", ROOT / "suite/synctools/operand_writeback.py"
)
GENERATOR = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(GENERATOR)


class WritebackGeneration(unittest.TestCase):
    def test_riscv_tie_encoding(self):
        encode = GENERATOR.riscv_tied_operand
        self.assertEqual(encode([]), 0)
        self.assertEqual(encode([(2, 1)]), 0x21)
        for ties in ([(1, 0), (2, 0)], [(16, 0)], [(1, 16)], [(0, 0)], [(15, 15)]):
            self.assertEqual(encode(ties), 255)

    def test_checkout_newlines(self):
        for arch in ["ARM", "RISCV"]:
            with self.subTest(arch=arch):
                source = ROOT / "arch" / arch / f"{arch}GenInstrInfo.inc"
                expected = GENERATOR.generated_flags(arch, source)
                with tempfile.TemporaryDirectory() as directory:
                    crlf = Path(directory) / source.name
                    crlf.write_bytes(source.read_text().replace("\n", "\r\n").encode())
                    self.assertEqual(GENERATOR.generated_flags(arch, crlf), expected)


if __name__ == "__main__":
    unittest.main()
