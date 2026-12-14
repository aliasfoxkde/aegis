#!/usr/bin/env python3
"""Exercise benchmark trend command selection and failure propagation."""

from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("bench-trend.sh")


class BenchTrendTest(unittest.TestCase):
    def run_script(
        self,
        *,
        baseline: bool,
        cargo_status: int = 0,
        missing_entropy_baseline: bool = False,
        fail_summary_grep: bool = False,
    ) -> tuple[int, str]:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            args_log = root / "cargo-args"
            cargo = bin_dir / "cargo"
            cargo.write_text(
                "#!/usr/bin/env bash\n"
                f"printf '%s\\n' \"$@\" >> {args_log}\n"
                "if [[ \" $* \" == *\" --bench entropy \"* && \" $* \" == *\" --baseline prev \"* ]]; then\n"
                "  echo \"Criterion: Baseline 'prev' must exist before comparison is allowed\" >&2\n"
                f"  exit {101 if missing_entropy_baseline else 0}\n"
                "fi\n"
                f"exit {cargo_status}\n",
                encoding="utf-8",
            )
            cargo.chmod(0o755)
            grep = bin_dir / "grep"
            grep_failure = (
                'if [[ "${1-}" == "-E" ]]; then exit 2; fi\n'
                if fail_summary_grep
                else ""
            )
            grep.write_text(
                "#!/usr/bin/env bash\n"
                + grep_failure
                + 'exec "/usr/bin/grep" "$@"\n',
                encoding="utf-8",
            )
            grep.chmod(0o755)
            if baseline:
                (root / "target/criterion/test/prev").mkdir(parents=True)
            # Put the test doubles first while using the system Bash and core
            # utilities directly. This avoids host shell wrappers intercepting
            # the fake commands used by this contract test.
            env = os.environ | {"PATH": f"{bin_dir}:/usr/bin:/bin"}
            result = subprocess.run(
                [str(SCRIPT)], cwd=root, env=env, capture_output=True, text=True
            )
            return result.returncode, args_log.read_text(encoding="utf-8")

    def test_seed_uses_only_core_criterion_benches(self) -> None:
        status, args = self.run_script(baseline=False)
        self.assertEqual(status, 0)
        self.assertEqual(args.count("--bench\n"), 4)
        for target in ("clone_detection", "entropy", "pattern_matching", "scanner_init"):
            self.assertIn(f"--bench\n{target}\n--\n--save-baseline\nprev", args)
        self.assertNotIn("--benches", args)
        self.assertIn("--save-baseline\nprev", args)
        self.assertNotIn("--workspace", args)

    def test_compare_uses_only_core_criterion_benches(self) -> None:
        status, args = self.run_script(baseline=True)
        self.assertEqual(status, 0)
        self.assertEqual(args.count("--bench\n"), 4)
        for target in ("clone_detection", "entropy", "pattern_matching", "scanner_init"):
            self.assertIn(f"--bench\n{target}\n--\n--baseline\nprev", args)
        self.assertNotIn("--benches", args)
        self.assertIn("--baseline\nprev", args)
        self.assertNotIn("--workspace", args)

    def test_compare_failure_fails_the_step(self) -> None:
        status, _ = self.run_script(baseline=True, cargo_status=23)
        self.assertEqual(status, 23)

    def test_summary_parser_error_fails_the_step(self) -> None:
        status, _ = self.run_script(baseline=True, fail_summary_grep=True)
        self.assertEqual(status, 2)

    def test_compare_seeds_a_benchmark_without_its_own_baseline(self) -> None:
        status, args = self.run_script(baseline=True, missing_entropy_baseline=True)
        self.assertEqual(status, 0)
        self.assertIn("--baseline\nprev", args)
        self.assertIn("--save-baseline\nprev", args)
        self.assertEqual(args.count("--bench\n"), 5)

    def test_seed_failure_fails_the_step(self) -> None:
        status, _ = self.run_script(baseline=False, cargo_status=23)
        self.assertEqual(status, 23)


if __name__ == "__main__":
    unittest.main()
