"""Keep manual release inputs out of generated shell source."""

from pathlib import Path
import subprocess
import unittest

WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/release.yml"
REPO_ROOT = WORKFLOW.parents[2]
BUILDER_DOCKERFILE = REPO_ROOT / "scripts/release/Dockerfile"
RELEASE_BUILD = REPO_ROOT / "scripts/release/build.sh"
RELEASE_LIB = REPO_ROOT / "scripts/release/lib.sh"


class ReleaseWorkflowTest(unittest.TestCase):
    def test_github_fallback_uses_the_pinned_builder_image(self) -> None:
        workflow = WORKFLOW.read_text(encoding="utf-8")
        dockerfile = BUILDER_DOCKERFILE.read_text(encoding="utf-8")
        self.assertIn("docker build --tag aegis-builder:1 scripts/release", workflow)
        run_command = workflow.split("docker run --rm", maxsplit=1)[1]
        self.assertLess(
            run_command.index("aegis-builder:1"),
            run_command.index("scripts/release/build.sh"),
        )
        self.assertIn("GITFORGE_CONTAINER_IMAGE_ID=${builder_image_id}", workflow)
        self.assertIn("git config --global --add safe.directory /workspace", workflow)
        self.assertIn("AEGIS_BUILDER_APT_SNAPSHOT", dockerfile)
        self.assertIn("system-packages.txt", dockerfile)
        self.assertIn("builder image apt snapshot does not match", RELEASE_BUILD.read_text(encoding="utf-8"))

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
        self.assertIn('GITFORGE_CONTAINER_IMAGE_ID', build)
        self.assertIn('"container_image_id"', build)
        self.assertIn("render_container_image_id_json", build)

    def test_container_image_id_json_is_validated_and_nullable(self) -> None:
        image_id = "sha256:" + "a" * 64
        for value, expected, succeeds in (
            ("", "null", True),
            (image_id, f'"{image_id}"', True),
            ("sha256:bad", "", False),
        ):
            with self.subTest(value=value):
                result = subprocess.run(
                    [
                        "bash",
                        "-c",
                        'source "$1"; render_container_image_id_json "$2"',
                        "bash",
                        str(RELEASE_LIB),
                        value,
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(result.returncode == 0, succeeds, result.stderr)
                self.assertEqual(result.stdout.strip(), expected)


if __name__ == "__main__":
    unittest.main()
