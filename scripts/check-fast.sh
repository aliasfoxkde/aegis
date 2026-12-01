#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo_root"

actionlint
find scripts -type f -name '*.sh' -print0 | xargs -0 -r shellcheck
python3 scripts/test_bench_trend.py
python3 scripts/test_fuzz_workflow.py
