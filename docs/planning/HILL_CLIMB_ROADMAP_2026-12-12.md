# Primary Stack Hill-Climb Roadmap — Aegis

<!-- currency: current 2026-12-17 -->

**Last updated:** 2026-12-17 (status refresh only; evidence below is bound
to its original revisions)
**Revision audited:** `main` @ `10836da` (PR #305); baselined again at
`fe71aae` (PR #315) by the [2026-12-17 re-audit](../audits/2026-12-17-systematic-audit-and-phased-plan.md),
which leaves the open profiling item below unchanged
**Evidence:** merged PRs #263, #266–#279, #298–#303, #305; hosted CI for E1–E6, Lean audit
fixtures, managed-scan and self-scan evidence; E3/E4 before/after Criterion
runs; scanner, MCP admission, and documentation drift regressions. This
roadmap is the execution record;
completed phases below are closed, while remaining workload questions stay
explicitly open.

## Objective for this repository

Aegis is the estate's security and quality gate. Its baseline is consumed by
every other repository, so the climb optimizes scan cost (S3) and baseline
truth (S2) before detector work. A baseline that silently hides findings is
worse than no baseline.

## Baseline bottlenecks

| Rank | Finding | Evidence |
| --- | --- | --- |
| P0 | Whole-tree materialization: all entries and all per-file outcomes are retained before merging | **Improved in E1 / PR #263:** bounded batches; full inspection ledger remains O(file count). |
| P0/P1 | Baseline fingerprints have no schema version, creation time, expiry, or provenance | **Closed in E2 / PR #266:** additive metadata and warning-only age policy. |
| P1 | Per-file extension-cache lock traffic and metrics-sink writes across rayon workers | **Closed in E3 / PR #267:** per-batch resolution and local aggregation; measured 17.166% median latency reduction. |
| P1 | Combined prefilter then every individual regex re-scans the same content; nested rayon | **Closed in E4 / PR #268:** RegexSet candidate attribution; measured 67.346% median latency reduction on corpus. |
| P1 | Full file read per worker (10 MiB cap) | **Open:** measure production workloads before considering streaming file contents. |
| P2 | MCP admits up to 32 in-flight requests, including scans, with no scan-memory budget | **Closed in E5 / PR #269:** two directory-scan slots, immediate overflow rejection, responsive ping. |
| P2 | Documentation count drift (676 vs 683 patterns) | **Closed in E6 / PR #270:** totals and all 36 README category counts are guarded against the live registry. |

#### File-size preflight 2026-12-13

`git ls-files` plus working-tree `stat` measured tracked file sizes in five
local repositories. These are repository-shape samples, not Aegis scan inputs:
the inventory does not apply `.aegisignore`, repository ignore rules, or the
scanner's extension dispatch, and it excludes untracked/ignored files.

| Repository sample | Tracked files | p95 size | Max size | Files > 1 MiB | Files > 10 MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| Aegis | 336 | 0.035 MiB | 0.164 MiB | 0 | 0 |
| backend-fixed | 858 | 0.033 MiB | 1.049 MiB | 1 | 0 |
| Amortyx | 4,711 | 0.033 MiB | 1.480 MiB | 1 | 0 |
| GitForge | 400 | 0.057 MiB | 0.779 MiB | 0 | 0 |
| Kaggle Hill-Climb | 1,483 | 2.03 MiB | 32.50 MiB | 181 | 1 |

The source-oriented checkouts are dominated by small files; the data-heavy
Kaggle checkout has a different tail and at least one tracked file above
Aegis's default 10 MiB cap. This inventory does not prove the distribution of
files Aegis reads.

#### Managed workload eligibility recheck 2026-12-14

The harness job manager's approved Aegis scan profiles remain limited to the
Firecraft and VIVERE roots; neither profile is a representative Aegis or
general customer workload, and there is no Aegis-root profile. At 08:27 UTC,
the manager health report showed the heavy/normal lane blocked by an active
host storage lease, while light work remained available. No scan was
submitted or moved outside the approved profile boundary. Production workload
profiling therefore remains open; do not treat the earlier self-scan or
tracked-file size inventory as a substitute.

#### CI self-scan input profile 2026-12-13

PR #277's official `Aegis Security Scan` uploaded a complete SARIF inspection
ledger with zero findings (run `49137459380`, source `44e6b72`). The ledger's
required, analyzed primary file units were joined to the exact PR checkout to
measure their sizes; all 134 paths resolved. The full SARIF ledger contained
1,539 units, including excluded build outputs and optional AST units, so those
are not counted as scanned source files below.

| Input measure | Value |
| --- | ---: |
| Required analyzed primary files | 134 |
| Total size of required analyzed primary files | 1,628,933 bytes (1.55 MiB) |
| p95 file size | 48,004 bytes |
| Largest file | 158,942 bytes |
| Files above 1 MiB / 10 MiB | 0 / 0 |

This is an actual scan-input distribution for Aegis's own repository. It does
not represent larger client repositories, and the workflow does not yet record
isolated scanner wall time or peak RSS. Keep changes to whole-file reads and
the inspection ledger open until representative external workloads, an
apples-to-apples benchmark, memory measurements, and finding parity are
available. Aegis whole-tree scans use this GitHub CI lane; the backend-fixed
local job manager intentionally does not expose a generic Aegis scan profile.

## Iterations

### E1 — Streaming directory scan — implemented and merged in PR #263

- **Primary:** S3 memory.
- **Scope:** `crates/aegis-core/src/scanner.rs` walk/merge loop.
- **Change:** merge per-file results as they complete instead of retaining all
  entries and outcomes.
- **Acceptance:** peak RSS on a synthetic 1M-file tree drops at least 25% with
  byte-identical findings.
- **Risk:** ordering changes in output; sort only at the boundary.
- **Receipt:** before/after RSS plus a findings-equality test.

#### E1 experiment record — 2026-12-13

The hosted one-million-file comparison (run `49104716582`) used three
alternating scans per revision and compared median peak RSS. Findings were
byte-identical across all runs. The base median was 1,331,664 KiB; the
streaming candidate median was 962,664 KiB. After subtracting empty-tree
process overhead, scan-added peak RSS fell from 1,278,312 KiB to 909,268 KiB,
a 28.9% reduction.

This exceeds the revised 25% E1 acceptance target. The original 50% target
was set before measuring the retained-output floor. The candidate returns the
full inspection ledger in `ScanStats`; the synthetic `.txt` workload records
both a file unit and an optional `#ast` unit per file. This required output
remains O(file count), so batching the walker and outcomes alone cannot halve
the total working set. The benchmark now enforces the 25% threshold, leaving
the larger reduction as a separate follow-up: evaluate a compact or deferred
ledger representation while preserving the public receipt contract.

### E2 — Baseline lifecycle — implemented and merged in PR #266

Baselines now carry additive schema/creation/version metadata; legacy arrays and metadata-
free reports still load. Reports expose `stats.baseline_suppressed_count`,
including string, file, environment, diff, staged, daemon, and MCP scans.
Baselines older than 90 days warn but never expire automatically; fingerprints
still include path, line, and matched-content digest, so a moved finding is
reported again. `aegis baseline refresh` writes atomically only after a
complete directory scan and does not use an existing profile baseline. The
[baseline guide](../guides/BASELINES.md) records the rollout boundary: the
known `backend-fixed` consumer remains pinned to 0.6.3 and should adopt a
released Aegis version through its existing merge script.

The targeted `aegis-cli` contract suite passed locally (8 tests), including
recording findings and preserving the prior file on an incomplete scan. The
core suite's malformed-format coverage remains in place, and the baseline
filter test pins moved-line behavior. Hosted PR #266 CI passed the full
required gate set.

- **Primary:** S2 attribution.
- **Scope:** baseline cache in `scanner.rs`, CLI output, MCP/daemon stats.
- **Change:** record creation metadata; report suppressed counts; warn on stale
  baselines; add a `baseline refresh` command.
- **Acceptance:** stale metadata remains warning-only; shifted-line findings
  reappear; malformed baselines fail closed; reports count exact suppressions.
- **Risk:** changes every repository's report shape; the metadata is additive,
  old formats remain readable, and the downstream rollout is documented.
- **Receipt:** scanner and CLI contract tests, baseline guide, and cross-repo
  notice. Hosted CI remains the merge gate.

### E3 — Remove lock contention — implemented and merged in PR #267

- **Primary:** S4 throughput.
- **Scope:** extension cache and `metrics_sink`.
- **Change:** resolve extension scanners once per walk batch and share them as
  immutable values across workers; return per-file anomaly metrics to the
  batch and aggregate them without a shared write lock.
- **Acceptance:** the `pattern_matching` bench improves at least 10% at eight
  workers with identical findings.
- **Receipt:** Criterion comparison on a fixed 128-file Rust fixture at eight
  workers, plus a sequential/eight-worker finding-fingerprint parity check.

#### E3 experiment record — 2026-12-13

The `pattern_matching` Criterion target scanned the same 128-file bundled
pattern fixture with eight workers, after warming both pattern and extension
caches. Both revisions used the exact same benchmark source and fixture. The
baseline was `fc64de0` with only the benchmark target copied from the candidate;
the candidate removed shared metrics writes and resolved extension scanners
once per batch. Baseline median was 579.39 ms (95% interval 551.48–606.89 ms);
candidate median was 479.93 ms (467.06–493.59 ms). Criterion reports a 17.166%
median latency reduction, with the full change interval from 12.424% to
21.478% faster (`p < 0.05`). The eight-worker and one-worker finding fingerprint
sets matched. This exceeds the 10% E3 acceptance threshold.

### E4 — RegexSet candidate attribution — implemented and merged in PR #268

- **Primary:** S4 throughput.
- **Scope:** `pattern.rs` `CategoryScanner`, `scanner.rs` matching.
- **Change:** identify matching rule IDs in one RegexSet scan, then recover
  spans and capture groups only for matching patterns.
- **Acceptance:** at least 15% throughput gain on the corpus bench at unchanged
  precision/recall.
- **Risk:** overlapping-pattern attribution. **Receipt:** corpus floors still
  pass.

#### E4 experiment record — 2026-12-13

The `pattern_matching` Criterion target scanned every tracked source in
`crates/aegis-core/tests/corpus`, with the same fixture and benchmark source
before and after. The baseline median was 736.00 ms (730.51–741.05 ms); the
RegexSet candidate median was 240.33 ms (232.03–249.05 ms). Criterion reports a
67.346% median latency reduction, with the full change interval from 66.125%
to 68.382% faster (`p < 0.05`). The candidate's fresh release build completed
before measurement. The matcher regression verifies all occurrences, overlap
attribution, capture groups, and a nonmatching pattern; the corpus precision
and recall suite remains the acceptance gate.

### E5 — MCP admission control — implemented and merged in PR #269

- **Primary:** S3 memory.
- **Scope:** `aegis-mcp/src/main.rs` request handlers and MCP protocol.
- **Change:** cap directory scans independently at two active blocking jobs;
  reject overflow with a retryable server error; keep each permit inside its
  blocking task so request cancellation cannot release a live scan's slot.
- **Acceptance:** an over-budget scan is rejected immediately and `ping`
  responds within 250 ms while all directory scan slots are occupied.
- **Receipt:** deterministic MCP integration test verifies capacity rejection and ping responsiveness; package tests and strict Clippy passed locally, and hosted CI passed.

### E6 — Documentation truth pass — implemented and merged in PR #270

- **Primary:** S5 evidence.
- **Scope:** `README.md`, `docs/README.md`, `docs/planning/HANDOFF.md`.
- **Acceptance:** no pattern count contradicts `docs/patterns/README.md`; the
  link check and doc-count test are green.
- **Change:** extended the corpus-driven doc-count test to validate README
  headline/count claims and all category rows; corrected stale `devops` (15 →
  17) and `kubernetes` (11 → 12) counts; refreshed the handoff baseline and
  removed historical test/coverage measurements from current status.
- **Receipt:** focused `cargo test -p aegis-patterns --test doc_count_drift`
  passed (2 tests); all 25 required PR checks passed.

## Order and gates

E1–E6 are implemented and merged. The remaining work is evidence-driven:
measure representative production workloads for file-content streaming and
matcher allocation before deciding whether another optimization phase is
justified.

## Open questions

- Baseline age warnings do not expire or hide findings. Any change to that
  behavior requires an explicit rollout and compatibility decision.
- The file-content and matcher allocation costs still need representative
  workload measurements before another optimization phase is prioritized.
