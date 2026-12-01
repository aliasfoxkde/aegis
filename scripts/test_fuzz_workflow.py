"""Keep cargo-fuzz on the sanitizer-compatible Linux host target."""

from pathlib import Path
import unittest

WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/fuzz.yml"
TARGETS = {
    "fuzz_suppression_parse",
    "fuzz_ignore_rules_compile",
    "fuzz_baseline_parse",
    "fuzz_user_patterns_config",
}


class FuzzWorkflowTest(unittest.TestCase):
    def test_every_fuzz_target_uses_the_gnu_host_triple(self) -> None:
        workflow = WORKFLOW.read_text(encoding="utf-8")
        commands = [line.strip() for line in workflow.splitlines() if "cargo fuzz run" in line]
        self.assertEqual(len(commands), len(TARGETS))
        for target in TARGETS:
            matching = [command for command in commands if target in command]
            self.assertEqual(len(matching), 1, target)
            self.assertIn("--target x86_64-unknown-linux-gnu", matching[0])


if __name__ == "__main__":
    unittest.main()
