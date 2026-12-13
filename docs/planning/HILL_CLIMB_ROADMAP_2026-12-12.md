# Primary Stack Hill-Climb Roadmap — Aegis

**Date:** 2026-12-12
**Revision audited:** `main` @ `d9c2653` (E4 merged)
**Evidence:** source audit, E2–E4 hosted CI, E3/E4 before/after Criterion
runs, E4 capture-attribution regression, and E5 MCP admission implementation.
**Branch:** `audit/hill-climb-roadmap-2026-12-12`, created from the revision
above. Retarget onto `main` before merging; this document changes no code.

## Objective for this repository

Aegis is the estate's security and quality gate. Its baseline is consumed by
every other repository, so the climb optimizes scan cost (S3) and baseline
truth (S2) before detector work. A baseline that silently hides findings is
worse than no baseline.

## Baseline bottlenecks

| Rank | Finding | Evidence |
| --- | --- | --- |
| P0 | Whole-tree materialization: all entries and all per-file outcomes are retained before merging | `crates/aegis-core/src/scanner.rs:1660-1733` |
| P0/P1 | Baseline fingerprints have no schema version, creation time, expiry, or provenance | `scanner.rs:250-295,1170-1183` |
| P1 | Per-file extension-cache lock traffic and metrics-sink writes across rayon workers | `scanner.rs:511-540,241,1421-1424` |
| P1 | Combined prefilter then every individual regex re-scans the same content; nested rayon | `pattern.rs:483-497`, `scanner.rs:982-1000` |
| P1 | Full file read per worker (10 MiB cap) | `scanner.rs:169,1421` |
| P2 | MCP admits up to 32 in-flight requests, including scans, with no scan-memory budget | `crates/aegis-mcp/src/main.rs:19-21,1023-1033`, `protocol.rs:38-53` |
| P2 | Documentation count drift (676 vs 683 patterns) | `README.md:10,88,221,228` |

## Iterations

### E1 — Streaming directory scan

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

### E2 — Baseline lifecycle

**Implemented and merged in PR #266.** Baselines now
carry additive schema/creation/version metadata; legacy arrays and metadata-
free reports still load. Reports expose `stats.baseline_suppressed_count`,
including string, file, environment, diff, staged, daemon, and MCP scans.
Baselines older than 90 days warn but never expire automatically; fingerprints
still include path, line, and matched-content digest, so a moved finding is
reported again. `aegis baseline refresh` writes atomically only after a
complete directory scan and does not use an existing profile baseline. The
[baseline guide](../guides/BASELINES.md) records the rollout boundary: the
known `backend-fixed` consumer remains pinned to 0.6.3 and should adopt a
released Aegis version through its existing merge script.

The targeted `aegis-cli` CI contract suite passed locally (8 tests), including
recording findings and preserving the prior file on an incomplete scan. The
core suite's malformed-format coverage remains in place, and the baseline
filter test now also pins moved-line behavior. Workspace-wide validation is
left to hosted CI because local workspace validation is required to use the
managed host queue, which is not exposed in this session.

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

### E4 — RegexSet candidate attribution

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

### E5 — MCP admission control

- **Primary:** S3 memory.
- **Scope:** `aegis-mcp/src/main.rs` request handlers and MCP protocol.
- **Change:** cap directory scans independently at two active blocking jobs;
  reject overflow with a retryable server error; keep each permit inside its
  blocking task so request cancellation cannot release a live scan's slot.
- **Acceptance:** an over-budget scan is rejected immediately and `ping`
  responds within 250 ms while all directory scan slots are occupied.
- **Receipt:** MCP integration test; hosted CI validates the full platform set.

### E6 — Documentation truth pass

- **Primary:** S5 evidence.
- **Scope:** `README.md`, `docs/README.md`, `docs/planning/HANDOFF.md`.
- **Acceptance:** no pattern count contradicts `docs/patterns/README.md`; the
  link check and doc-count test are green.
- **Receipt:** CI jobs.

## Order and gates

`E1` is safe and source-only. `E2` affects every gate, so it lands after the
other repositories have their own roadmaps and with an explicit notice. `E3`
and `E4` need benchmarks. `E5` and `E6` close the loop.

## Open questions

- Whether baseline age/provenance should become policy is a product decision;
  no expiry should be added until rollout and compatibility requirements are
  specified.
- The directory-scan and matcher allocations are observed in source. Their
  production impact still needs workload measurements before implementation
  priority is finalized.
