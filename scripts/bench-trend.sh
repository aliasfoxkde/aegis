#!/usr/bin/env bash
set -euo pipefail

summary=${GITHUB_STEP_SUMMARY:-/dev/null}

if [[ -d target/criterion ]] && find target/criterion -type d -name prev -print -quit | grep -q .; then
  {
    echo "### Benchmark trend vs previous run"
    echo '```'
  } >> "$summary"

  cargo bench --locked --package aegis-core --benches -- --baseline prev 2>&1 | tee bench.log
  grep -E '^(\w|time:|change:)' bench.log >> "$summary" || true
  echo '```' >> "$summary"
else
  echo "No stored baseline (first run or cache miss) — seeding." >> "$summary"
  cargo bench --locked --package aegis-core --benches -- --save-baseline prev 2>&1 | tee bench.log
fi
