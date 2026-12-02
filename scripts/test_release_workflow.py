"""Keep manual release inputs out of generated shell source."""

from pathlib import Path
import unittest

WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/release.yml"


class ReleaseWorkflowTest(unittest.TestCase):
    def test_release_tag_is_passed_as_environment_data(self) -> None:
        workflow = WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("RELEASE_TAG: ${{ inputs.tag }}", workflow)
        self.assertIn('scripts/release/build.sh "$RELEASE_TAG"', workflow)
        self.assertIn('scripts/release/publish.sh "$RELEASE_TAG"', workflow)
        self.assertIn("^v[0-9]+\\.[0-9]+\\.[0-9]+$", workflow)

    def test_dispatch_input_is_not_interpolated_into_run_commands(self) -> None:
        workflow = WORKFLOW.read_text(encoding="utf-8")
        for line in workflow.splitlines():
            if line.lstrip().startswith("run:"):
                self.assertNotIn("${{ inputs.tag }}", line)


if __name__ == "__main__":
    unittest.main()
