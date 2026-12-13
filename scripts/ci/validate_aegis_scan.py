#!/usr/bin/env python3
"""Require the repository's Aegis self-scan to be clean and complete."""

from __future__ import annotations

import argparse
import sys


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("status", help="status emitted by classify_aegis_sarif.py")
    args = parser.parse_args()

    if args.status == "SAFE":
        print("Aegis scan passed with no findings")
        return 0
    if args.status == "FINDINGS":
        print("Aegis reported findings; review the uploaded SARIF artifact", file=sys.stderr)
        return 1

    print(
        f"Aegis scan could not produce a valid report (status: {args.status})",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
