#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause

import importlib.util
import re
from pathlib import Path
import tempfile
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "suite/synctools"))
SPEC = importlib.util.spec_from_file_location(
    "aarch64_postprocess", ROOT / "suite/synctools/aarch64_postprocess.py"
)
GENERATOR = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(GENERATOR)


class PostprocessGeneration(unittest.TestCase):
    def test_spill_requires_implicit_operand(self):
        source = ROOT / "arch/AArch64/AArch64GenInstrInfo.inc"
        text, count = re.subn(
            r"(&AArch64Descs\.OperandInfo)\[\d+\](\s*\},\s*// Inst #\d+ = LDR_ZA\b)",
            r"\1[0]\2", source.read_text()
        )
        self.assertEqual(count, 1)
        with tempfile.TemporaryDirectory() as directory:
            changed = Path(directory) / source.name
            changed.write_text(text)
            with self.assertRaisesRegex(ValueError, "LDR_ZA must insert"):
                GENERATOR.generated_flags(changed)

    def test_checkout_newlines(self):
        source = ROOT / "arch/AArch64/AArch64GenInstrInfo.inc"
        expected = GENERATOR.generated_flags(source)
        with tempfile.TemporaryDirectory() as directory:
            crlf_source = Path(directory) / source.name
            crlf_source.write_bytes(source.read_text().replace("\n", "\r\n").encode())
            self.assertEqual(GENERATOR.generated_flags(crlf_source), expected)


if __name__ == "__main__":
    unittest.main()
