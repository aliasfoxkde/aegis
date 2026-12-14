"""Keep manual release inputs out of generated shell source."""

from pathlib import Path
import unittest

WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/release.yml"
REPO_ROOT = WORKFLOW.parents[2]
BUILDER_DOCKERFILE = REPO_ROOT / "scripts/release/Dockerfile"
RELEASE_BUILD = REPO_ROOT / "scripts/release/build.sh"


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

    def test_builder_apt_sources_use_a_signed_fixed_snapshot(self) -> None:
        dockerfile = BUILDER_DOCKERFILE.read_text(encoding="utf-8")
        self.assertIn("AEGIS_BUILDER_APT_SNAPSHOT=20261210T000000Z", dockerfile)
        self.assertIn(
            "snapshot.debian.org/archive/debian/${AEGIS_BUILDER_APT_SNAPSHOT}",
            dockerfile,
        )
        self.assertIn(
            "snapshot.debian.org/archive/debian-security/${AEGIS_BUILDER_APT_SNAPSHOT}",
            dockerfile,
        )
        self.assertEqual(
            dockerfile.count("Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg"),
            2,
        )
        self.assertEqual(dockerfile.count("Check-Valid-Until: no"), 2)
        self.assertNotIn("deb.debian.org", dockerfile)
        self.assertNotIn("security.debian.org", dockerfile)

    def test_release_attestation_records_builder_package_inputs(self) -> None:
        build = RELEASE_BUILD.read_text(encoding="utf-8")
        self.assertIn("/usr/share/aegis-builder/system-packages.txt", build)
        self.assertIn("builder image apt snapshot does not match", build)
        self.assertIn("builder package manifest is missing", build)
        self.assertIn('"apt_snapshot"', build)
        self.assertIn('"system_packages_manifest_sha256"', build)
        self.assertIn('"dockerfile_sha256"', build)


if __name__ == "__main__":
    unittest.main()
