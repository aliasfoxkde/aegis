#!/usr/bin/env python3
"""Compare peak RSS for base and candidate directory scans on Linux."""

from __future__ import annotations

import argparse
import hashlib
import statistics
import subprocess
import tempfile
from pathlib import Path


def create_corpus(root: Path, file_count: int) -> None:
    """Create a deterministic tree of empty files without retaining paths."""
    files_per_directory = 1_000
    for index in range(file_count):
        directory = root / f"{index // files_per_directory:04d}"
        if index % files_per_directory == 0:
            directory.mkdir()
        (directory / f"{index % files_per_directory:04d}.txt").touch()


def scan(binary: Path, root: Path, scratch: Path, name: str) -> tuple[int, str]:
    """Run one quiet scan and return peak RSS in KiB and output digest."""
    rss_path = scratch / f"{name}.rss"
    output_path = scratch / f"{name}.findings"
    with output_path.open("wb") as output:
        result = subprocess.run(
            [
                "/usr/bin/time",
                "-f",
                "%M",
                "-o",
                str(rss_path),
                str(binary),
                "--quiet",
                "scan",
                str(root),
            ],
            stdout=output,
            stderr=subprocess.PIPE,
            check=False,
            text=False,
        )
    if result.returncode != 0:
        detail = result.stderr.decode("utf-8", errors="replace")
        raise RuntimeError(f"{binary} scan failed ({result.returncode}): {detail}")
    return int(rss_path.read_text(encoding="ascii").strip()), hashlib.sha256(
        output_path.read_bytes()
    ).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-bin", type=Path, required=True)
    parser.add_argument("--candidate-bin", type=Path, required=True)
    parser.add_argument("--files", type=int, default=1_000_000)
    args = parser.parse_args()
    if args.files < 1:
        parser.error("--files must be positive")
    if not args.base_bin.is_file() or not args.candidate_bin.is_file():
        parser.error("both scanner binary paths must exist")

    with tempfile.TemporaryDirectory(prefix="aegis-directory-rss-") as temporary:
        scratch = Path(temporary)
        corpus = scratch / "corpus"
        empty_corpus = scratch / "empty"
        corpus.mkdir()
        empty_corpus.mkdir()
        create_corpus(corpus, args.files)

        baseline_rss: list[int] = []
        candidate_rss: list[int] = []
        baseline_idle_rss: list[int] = []
        candidate_idle_rss: list[int] = []
        digests: list[str] = []
        # Reverse order on alternating trials to reduce first-run cache bias.
        for trial in range(3):
            order = (
                (("base", args.base_bin), ("candidate", args.candidate_bin))
                if trial % 2 == 0
                else (("candidate", args.candidate_bin), ("base", args.base_bin))
            )
            for name, binary in order:
                idle_rss, _ = scan(binary, empty_corpus, scratch, f"{name}-idle-{trial}")
                rss, digest = scan(binary, corpus, scratch, f"{name}-tree-{trial}")
                (baseline_rss if name == "base" else candidate_rss).append(rss)
                (baseline_idle_rss if name == "base" else candidate_idle_rss).append(
                    idle_rss
                )
                digests.append(digest)

        baseline_median = int(statistics.median(baseline_rss))
        candidate_median = int(statistics.median(candidate_rss))
        baseline_idle_median = int(statistics.median(baseline_idle_rss))
        candidate_idle_median = int(statistics.median(candidate_idle_rss))
        baseline_scan_memory = baseline_median - baseline_idle_median
        candidate_scan_memory = candidate_median - candidate_idle_median
        absolute_reduction = 1 - candidate_median / baseline_median
        if baseline_scan_memory <= 0:
            raise RuntimeError("base scan did not add measurable peak RSS")
        scan_memory_reduction = 1 - candidate_scan_memory / baseline_scan_memory
        same_findings = len(set(digests)) == 1
        print(f"Files: {args.files:,}")
        print(f"Base peak RSS (KiB): {baseline_rss}; median={baseline_median}")
        print(
            f"Candidate peak RSS (KiB): {candidate_rss}; median={candidate_median}"
        )
        print(
            f"Empty-tree peak RSS (KiB): base={baseline_idle_rss}; "
            f"candidate={candidate_idle_rss}"
        )
        print(
            f"Scan-added peak RSS (KiB): base={baseline_scan_memory}; "
            f"candidate={candidate_scan_memory}"
        )
        print(f"Absolute peak RSS reduction: {absolute_reduction:.1%}")
        print(f"Scan-added peak RSS reduction: {scan_memory_reduction:.1%}")
        print(f"Findings output identical across all runs: {same_findings}")
        if not same_findings:
            raise RuntimeError("base and candidate findings output differs")
        if scan_memory_reduction < 0.50:
            raise RuntimeError(
                "candidate did not reduce scan-added peak RSS by at least 50%"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
