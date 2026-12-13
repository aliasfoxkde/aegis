#!/usr/bin/env python3
"""Contract tests for the scoped local verification command."""

from __future__ import annotations

import json
import importlib.util
import subprocess
import sys
import time
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "verify-change.py"
SPEC = importlib.util.spec_from_file_location("verify_change", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
VERIFY_CHANGE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VERIFY_CHANGE)


class VerifyChangeContractTests(unittest.TestCase):
    def run_cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(SCRIPT), *args],
            cwd=ROOT,
            text=True,
            capture_output=True,
            check=False,
        )

    def test_package_plan_is_explicit_and_scoped(self) -> None:
        result = self.run_cli("package", "--package", "aegis-core", "--dry-run", "--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        receipt = json.loads(result.stdout)
        self.assertEqual(receipt["status"], "planned")
        self.assertEqual(receipt["scope"], "aegis-core")
        commands = [stage["command"] for stage in receipt["stages"]]
        self.assertEqual(
            commands[0],
            [
                "cargo",
                "metadata",
                "--offline",
                "--no-deps",
                "--format-version",
                "1",
                "--locked",
            ],
        )
        self.assertEqual(commands[1], ["cargo", "fmt", "--all", "--", "--check"])
        self.assertIn(["scripts/check-fast.sh"], commands)
        self.assertIn(
            [
                "cargo",
                "clippy",
                "--package",
                "aegis-core",
                "--all-targets",
                "--locked",
                "--",
                "-D",
                "warnings",
            ],
            commands,
        )
        self.assertIn(
            ["cargo", "test", "--package", "aegis-core", "--locked"], commands
        )
        self.assertFalse(any("--workspace" in command for command in commands))
        self.assertTrue(
            all("output_tail" not in stage and "error_tail" not in stage for stage in receipt["stages"])
        )

    def test_workspace_plan_lists_core_local_gates_and_scope_limits(self) -> None:
        result = self.run_cli("workspace", "--dry-run", "--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        receipt = json.loads(result.stdout)
        commands = [stage["command"] for stage in receipt["stages"]]
        self.assertIn(
            [
                "cargo",
                "clippy",
                "--workspace",
                "--all-targets",
                "--locked",
                "--",
                "-D",
                "warnings",
            ],
            commands,
        )
        self.assertIn(["cargo", "test", "--workspace", "--locked"], commands)
        self.assertIn(["cargo", "doc", "--workspace", "--no-deps", "--locked"], commands)
        self.assertEqual(receipt["scope"], "workspace")

    def test_package_mode_requires_an_explicit_package(self) -> None:
        result = self.run_cli("package", "--dry-run")
        self.assertEqual(result.returncode, 2)
        self.assertIn("package mode requires --package", result.stderr)

    def test_package_argument_is_rejected_in_other_modes(self) -> None:
        result = self.run_cli("hygiene", "--package", "aegis-core", "--dry-run")
        self.assertEqual(result.returncode, 2)
        self.assertIn("valid only with package mode", result.stderr)

    def test_non_positive_timeout_is_rejected(self) -> None:
        result = self.run_cli("hygiene", "--timeout-seconds", "0", "--dry-run")
        self.assertEqual(result.returncode, 2)
        self.assertIn("finite positive number", result.stderr)

    def test_timeout_has_its_own_terminal_state_and_stops_the_process(self) -> None:
        started = time.monotonic()
        stage = VERIFY_CHANGE.run_one(
            "timeout fixture",
            [sys.executable, "-c", "import time; time.sleep(5)"],
            0.1,
            capture=True,
        )
        self.assertEqual(stage["status"], "timed_out")
        self.assertLess(time.monotonic() - started, 3)
        self.assertIn("timed out", stage["error"])


if __name__ == "__main__":
    unittest.main()
