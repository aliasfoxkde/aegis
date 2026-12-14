#!/usr/bin/env bash
set -euo pipefail

summary=${GITHUB_STEP_SUMMARY:-/dev/null}
bench_targets=(clone_detection entropy pattern_matching scanner_init)

run_benches() {
  local baseline_flag=$1
  local target
  for target in "${bench_targets[@]}"; do
    local log_start
    log_start=$(wc -l < bench.log)
    if cargo bench --locked --package aegis-core --bench "$target" -- "$baseline_flag" prev 2>&1 | tee -a bench.log; then
      continue
    else
      local status=$?
      local target_log
      target_log=$(tail -n +"$((log_start + 1))" bench.log)
      if [[ $baseline_flag == --baseline ]] && grep -Fq "Baseline 'prev' must exist before comparison is allowed" <<<"$target_log"; then
        echo "No previous baseline for $target; seeding this benchmark." | tee -a bench.log
        cargo bench --locked --package aegis-core --bench "$target" -- --save-baseline prev 2>&1 | tee -a bench.log
      else
        return "$status"
      fi
    fi
  done
}

: > bench.log

if [[ -d target/criterion ]] && find target/criterion -type d -name prev -print -quit | grep -q .; then
  {
    echo "### Benchmark trend vs previous run"
    echo '```'
  } >> "$summary"

  run_benches --baseline
  if grep -E '^(\w|time:|change:)' bench.log >> "$summary"; then
    :
  else
    grep_status=$?
    # No matching Criterion lines is expected; grep errors are not.
    if [[ "$grep_status" -ne 1 ]]; then
      exit "$grep_status"
    fi
  fi
  echo '```' >> "$summary"
else
  echo "No stored baseline (first run or cache miss) — seeding." >> "$summary"
  run_benches --save-baseline
fi
