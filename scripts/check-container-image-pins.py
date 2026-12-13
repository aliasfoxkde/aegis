#!/usr/bin/env python3
"""Require immutable digests for every external Dockerfile base image."""

from __future__ import annotations

import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
DOCKERFILES = ("scripts/release/Dockerfile", "docker/Dockerfile")
BASE_RE = re.compile(r"^\s*FROM\s+(\S+)(?:\s+AS\s+(\S+))?\s*$", re.IGNORECASE)
PINNED_IMAGE_RE = re.compile(r"^.+@sha256:[0-9a-f]{64}$")


def problems(contents: dict[str, str | None]) -> list[str]:
    """List missing files, unpinned bases, and Dockerfiles without a base."""
    found: list[str] = []
    for path in DOCKERFILES:
        text = contents.get(path)
        if text is None:
            found.append(f"{path} is missing")
            continue

        stages: set[str] = set()
        bases = 0
        for line_number, line in enumerate(text.splitlines(), 1):
            match = BASE_RE.match(line)
            if not match:
                continue
            image, stage = match.groups()
            image_stage = image.lower()
            if image_stage != "scratch" and image_stage not in stages:
                bases += 1
                if not PINNED_IMAGE_RE.fullmatch(image):
                    found.append(
                        f"{path}:{line_number} external base {image!r} "
                        "must include an immutable sha256 digest"
                    )
            if stage:
                stages.add(stage.lower())
        if bases == 0:
            found.append(f"{path} contains no external base image")
    return found


def main() -> int:
    contents = {
        path: (REPO / path).read_text(encoding="utf-8")
        if (REPO / path).is_file()
        else None
        for path in DOCKERFILES
    }
    findings = problems(contents)
    if findings:
        for finding in findings:
            print(f"container-image-pins: {finding}", file=sys.stderr)
        return 1
    print("container-image-pins: all external base images use immutable digests")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
