# Primary Stack Hill-Climb Roadmap — Aegis

**Date:** 2026-12-12
**Revision audited:** `main` @ `773db5f`
**Evidence:** static source audit; no build or test was run because host I/O
pressure was critical.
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

- **Primary:** S2 attribution.
- **Scope:** baseline cache in `scanner.rs`, CLI output, MCP/daemon config.
- **Change:** record creation metadata; report suppressed counts; warn on stale
  baselines; add a `baseline refresh` command.
- **Acceptance:** tests cover stale, shifted-line, and corrupt baselines; a scan
  reports how many findings it suppressed.
- **Risk:** changes every repository's gate; announce and stage it. Keep
  existing fingerprints valid during the transition.
- **Receipt:** the above tests plus a cross-repo notice.

### E3 — Remove lock contention

- **Primary:** S4 throughput.
- **Scope:** extension cache and `metrics_sink`.
- **Change:** read the cache once per worker, batch metrics.
- **Acceptance:** the `pattern_matching` bench improves at least 10% at eight
  workers with identical findings.
- **Receipt:** Criterion comparison.

### E4 — Single-pass regex attribution

- **Primary:** S4 throughput.
- **Scope:** `pattern.rs` `CategoryScanner`, `scanner.rs` matching.
- **Change:** attribute matches from one pass instead of re-running every
  pattern.
- **Acceptance:** at least 15% throughput gain on the corpus bench at unchanged
  precision/recall.
- **Risk:** overlapping-pattern attribution. **Receipt:** corpus floors still
  pass.

### E5 — MCP admission control

- **Primary:** S3 memory.
- **Scope:** `aegis-mcp/src/main.rs`, `protocol.rs`.
- **Change:** bound concurrent directory scans and their memory.
- **Acceptance:** a concurrent `scan_dir` load test keeps peak memory under the
  budget while `ping` latency stays bounded.
- **Receipt:** integration test.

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
