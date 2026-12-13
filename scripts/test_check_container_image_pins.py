#!/usr/bin/env python3
"""Contract tests for the immutable container base-image gate."""

from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path

HELPER_PATH = Path(__file__).resolve().parent / "check-container-image-pins.py"
SPEC = importlib.util.spec_from_file_location("check_container_image_pins", HELPER_PATH)
assert SPEC is not None and SPEC.loader is not None
helper = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(helper)

DIGEST = "a" * 64


def both(release: str, runtime: str) -> dict[str, str]:
    return {
        "scripts/release/Dockerfile": release,
        "docker/Dockerfile": runtime,
    }


class ContainerImagePinTest(unittest.TestCase):
    def test_digest_pinned_external_images_and_internal_stages_pass(self) -> None:
        contents = both(
            f"FROM rust:1.88-bookworm@sha256:{DIGEST} AS builder\nFROM BUILDER AS final\n",
            f"FROM rust:1.88-slim@sha256:{DIGEST} AS builder\n"
            f"FROM debian:bookworm-slim@sha256:{DIGEST} AS runtime\n",
        )
        self.assertEqual(helper.problems(contents), [])

    def test_mutable_tag_is_rejected(self) -> None:
        contents = both(
            "FROM rust:1.88-bookworm\n",
            f"FROM debian:bookworm-slim@sha256:{DIGEST}\n",
        )
        findings = helper.problems(contents)
        self.assertEqual(len(findings), 1)
        self.assertIn("rust:1.88-bookworm", findings[0])

    def test_malformed_digest_is_rejected(self) -> None:
        contents = both(
            "FROM rust:1.88-bookworm@sha256:abcd\n",
            f"FROM debian:bookworm-slim@sha256:{DIGEST}\n",
        )
        self.assertTrue(any("immutable sha256 digest" in item for item in helper.problems(contents)))

    def test_missing_file_and_missing_base_are_reported(self) -> None:
        findings = helper.problems(
            {"scripts/release/Dockerfile": "# no FROM\n", "docker/Dockerfile": None}
        )
        self.assertEqual(len(findings), 2)
        self.assertTrue(any("contains no external base" in item for item in findings))
        self.assertTrue(any("is missing" in item for item in findings))

    def test_the_checked_in_dockerfiles_are_pinned(self) -> None:
        contents = {
            path: (HELPER_PATH.parent.parent / path).read_text(encoding="utf-8")
            for path in helper.DOCKERFILES
        }
        self.assertEqual(helper.problems(contents), [])


if __name__ == "__main__":
    unittest.main()
