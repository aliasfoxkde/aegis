#!/usr/bin/env python3
"""Contract tests for the Aegis self-scan's fail-closed status gate."""

from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VALIDATOR = ROOT / "scripts" / "ci" / "validate_aegis_scan.py"
WORKFLOW = ROOT / ".github" / "workflows" / "aegis-scan.yml"


class AegisScanStatusGateTests(unittest.TestCase):
    def test_only_a_clean_complete_scan_passes(self) -> None:
        cases = {
            "SAFE": 0,
            "FINDINGS": 1,
            "BLOCKED": 1,
            "": 1,
            "unexpected": 1,
        }
        for status, expected in cases.items():
            with self.subTest(status=status):
                result = subprocess.run(
                    [sys.executable, str(VALIDATOR), status],
                    check=False,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(result.returncode, expected, result.stderr)

    def test_repository_scan_workflow_uses_the_status_gate(self) -> None:
        workflow = WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("name: Validate Aegis scan completion", workflow)
        self.assertIn('SCAN_STATUS: ${{ steps.scan.outputs.status }}', workflow)
        self.assertIn(
            'python3 scripts/ci/validate_aegis_scan.py "$SCAN_STATUS"',
            workflow,
        )


if __name__ == "__main__":
    unittest.main()
