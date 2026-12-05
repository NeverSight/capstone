#!/usr/bin/env python3

# Copyright © 2024 Rot127 <unisono@quyllur.org>
# SPDX-License-Identifier: BSD-3

# Typing for Python3.8
from __future__ import annotations
import argparse
import subprocess as sp
import tempfile
from pathlib import Path


def check(
    cmd: list[str],
    expected_stdout: str,
    expected_stderr: str,
    fail_msg: str,
    expected_returncode: int | None = None,
):
    print(f"Run: {' '.join(cmd)}")
    result = sp.run(cmd, capture_output=True)
    stderr = result.stderr.decode("utf8")
    stdout = result.stdout.decode("utf8")
    if expected_returncode is not None and result.returncode != expected_returncode:
        print(stdout)
        print(stderr)
        print(f"{fail_msg}: exit {result.returncode}, expected {expected_returncode}")
        exit(1)
    if expected_stderr and expected_stderr not in stderr:
        print(f"STDERR mismatch: '{expected_stderr}' not in stderr")
        print("\n###################### STDERR ######################\n")
        print(stderr)
        print("####################################################\n")
        print(fail_msg)
        exit(1)
    if expected_stdout and expected_stdout not in stdout:
        print(f"STDOUT mismatch: '{expected_stdout}' not in stdout")
        print("\n###################### STDOUT ######################\n")
        print(stdout)
        print("####################################################\n")
        print(fail_msg)
        exit(1)


def run_tests(cmd: str, enabled_archs: list[str] | None = None):
    path = Path(__file__).parent.resolve()
    cmd = cmd.split(" ")
    has_arm = enabled_archs is None or "ARM" in enabled_archs
    has_aarch64 = enabled_archs is None or "AARCH64" in enabled_archs
    check(
        cmd + [f"{path.joinpath('empty_test_file.yaml')}"],
        expected_stderr="Failed to parse test file ",
        expected_stdout="",
        fail_msg="Failed the empty file test",
    )

    check(
        cmd + [f"{path.joinpath('missing_madatory_field.yaml')}"],
        expected_stderr="Error: 'Missing required mapping field'",
        expected_stdout="",
        fail_msg="Failed the mandatory field test",
    )

    check(
        cmd + [f"{path.joinpath('invalid_test_file.yaml')}"],
        expected_stderr="Error: 'libyaml parser error'",
        expected_stdout="",
        fail_msg="Failed the invalid test file test",
    )

    check(
        cmd + [f"{path.joinpath('min_valid_test_file.yaml')}"],
        expected_stdout="All tests succeeded." if has_arm else "",
        expected_stderr="" if has_arm else "CS_ERR_ARCH",
        expected_returncode=0 if has_arm else 1,
        fail_msg="Failed the minimal valid parsing test",
    )

    check(
        cmd + [f"{path.joinpath('invalid_cs_input.yaml')}"],
        expected_stderr="'ar' is not mapped to a capstone architecture.",
        expected_stdout="",
        fail_msg="Test: Invalid CS option failed",
    )

    check(
        cmd + [f"{path.joinpath('invalid_cs_input.yaml')}"],
        expected_stderr="0 != 0x1" if has_aarch64 else "CS_ERR_ARCH",
        expected_stdout="",
        fail_msg="Test: Wrong number of instruction disassembled failed",
    )

    check(
        cmd + [f"{path.joinpath('invalid_cs_input.yaml')}"],
        expected_stderr="Option: 'thum' not used",
        expected_stdout="",
        fail_msg="Test: Invalid disassembly due to wrong option failed",
    )

    check(
        cmd + [f"{path}"],
        expected_stdout="Test files found: 6",
        expected_stderr="",
        fail_msg="Test: Detecting file in directory failed.",
    )

    if "cstest_py" not in cmd:
        with tempfile.TemporaryDirectory(prefix="cstest paths ") as directory:
            root = Path(directory)
            nested = root / "nested directory"
            nested.mkdir()
            (nested / "empty").mkdir()
            valid = path.joinpath("min_valid_test_file.yaml").read_bytes()
            (root / "one.yaml").write_bytes(valid)
            (nested / "two.yml").write_bytes(valid)
            (nested / "ignored.txt").write_text("not a test")
            for inputs in ([str(root)], [str(root / "one.yaml"), str(nested)]):
                check(
                    cmd + inputs,
                    expected_stdout="Test files found: 2",
                    expected_stderr="" if has_arm else "CS_ERR_ARCH",
                    fail_msg="Test: Recursive YAML discovery with spaces failed.",
                    expected_returncode=0 if has_arm else 1,
                )
            check(
                cmd + [str(nested / "empty")],
                expected_stdout="",
                expected_stderr="Arguments are invalid. No files found.",
                fail_msg="Test: An empty directory must not pass silently.",
                expected_returncode=1,
            )
            check(
                cmd + [str(root / "missing.yaml")],
                expected_stdout="",
                expected_stderr="is not a yaml file nor a directory.",
                fail_msg="Test: A missing input must fail.",
                expected_returncode=1,
            )

    if "cstest_py" in cmd:
        check(
            cmd
            + [
                f"{path}",
                "-e",
                "invalid_cs_input.yaml",
                "-i",
                "invalid_cs_input.yaml",
                "min_valid_test_file.yaml",
                "-v",
                "debug",
            ],
            expected_stdout="Test files found: 2",
            expected_stderr="",
            fail_msg="Test: Detecting file in directory failed.",
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("command", help="cstest executable or Python test runner command")
    parser.add_argument("--enabled-archs", nargs="*", help="configured Capstone backends")
    args = parser.parse_args()
    run_tests(args.command, args.enabled_archs)
    print("All tests passed")
