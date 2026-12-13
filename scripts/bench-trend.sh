#!/usr/bin/env bash
set -euo pipefail

summary=${GITHUB_STEP_SUMMARY:-/dev/null}
bench_targets=(clone_detection entropy pattern_matching scanner_init)

run_benches() {
  local baseline_flag=$1
  local target
  for target in "${bench_targets[@]}"; do
    cargo bench --locked --package aegis-core --bench "$target" -- "$baseline_flag" prev 2>&1 | tee -a bench.log
  done
}

: > bench.log

if [[ -d target/criterion ]] && find target/criterion -type d -name prev -print -quit | grep -q .; then
  {
    echo "### Benchmark trend vs previous run"
    echo '```'
  } >> "$summary"

  run_benches --baseline
  grep -E '^(\w|time:|change:)' bench.log >> "$summary" || true
  echo '```' >> "$summary"
else
  echo "No stored baseline (first run or cache miss) — seeding." >> "$summary"
  run_benches --save-baseline
fi
