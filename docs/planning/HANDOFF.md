# Aegis Handoff — Security Scanner

<!-- currency: current 2026-12-17 -->

**Last Updated:** 2026-12-17
**Status:** Active — v0.6.7 is the current published release (tag `2eee98d`,
published 2026-12-14, 10 release assets verified live). This handoff's
verified source baseline is `fe71aae` (PR #315); scanner optimization phases
E1–E6 are merged. PRs #309–#315
also landed the v0.6.7 version bump (#313; #310/#312 closed superseded),
the pinned-Zig release-toolchain fix (#314), and the Dependabot
actions-group bump (#315, all 25 applicable checks green). Issue #304
(CSS hex colors tripping `magic-number`) is closed: the PR #308 fix
shipped in v0.6.7. The
[hill-climb roadmap](HILL_CLIMB_ROADMAP_2026-12-12.md) records measured
results and remaining phases. The current branch and gap reviews are in the
[systematic audit](../audits/2026-12-09-systematic-gap-audit.md), the
[2026-12-17 re-audit](../audits/2026-12-17-systematic-audit-and-phased-plan.md),
and
[branch reconciliation](../audits/2026-12-13-branch-reconciliation.md).
At this evidence refresh, no Aegis PRs are open; verify current hosted state
before treating later proposals as landed.
**Location:** `/nas/Temp/repos/aegis`

> **Current execution authority:** Use `/nas/Temp/repos/Platform-Architecture/docs/planning/HANDOFF_AUDIT_2026-08-13.md` for verified cross-repository findings and `/nas/Temp/repos/Platform-Architecture/docs/planning/CODEX_CLI_EXECUTION_PACKETS_2026-08-13.md` for bounded implementation sessions.
**Evidence boundary (source baseline):** `origin/main` at `fe71aae45a555d672692f56774a27bbdbf4a6c8b`, verified 2026-12-17 after PR #315. PRs #301–#315 are merged (except #310/#312, closed superseded, and #304's fix released in v0.6.7) with required checks passed where applicable. PR #305 pins Debian builder package inputs and records their manifest and recipe hashes; PR #307 adds a validated `GITFORGE_CONTAINER_IMAGE_ID` receipt field, but the GitForge runner does not yet provide that runtime identity. PR #308 prevents CSS hex colors from triggering the magic-number rule and updates platform test counts; that fix shipped in v0.6.7 (published 2026-12-14) and issue #304 is closed. PR #314 installs the pinned Zig binary on the GitHub release runner. Older implementation receipts below retain their original dates and are historical evidence.
**MSRV:** 1.88 (pinned by locked deps `time 0.3.55` / `ignore 0.4.33`; CI and
the release builder image both use `rust:1.88`)

Everything below is reproducible from this checkout. Where a claim could not
be verified locally, it says so.

---

## Project Overview

Aegis is a Rust security scanner: 683 compiled-in detection patterns across
36 categories (secrets, PII, AI/LLM safety, supply chain, Kubernetes,
Terraform, code quality, and more), with entropy gates, per-extension
dispatch, suppression directives, baseline filtering, and a
provable-liveness harness that requires every enabled rule to fire on a
shipped example.

It is the active successor to Atheon-Enhanced (Go). The historical "12x
faster / 20% smaller" claims from the original planning documents were
never reproduced and should not be repeated.

---

## Architecture

```
aegis-core/       — scanning engine (regex+entropy pipeline, AST module,
                    clone detection, anomaly layer, risk scoring, SARIF/JSON
                    output, SBOM)
aegis-cli/        — the `aegis` binary: scan/list/enable/disable/update/
                    benchmark subcommands
aegis-mcp/        — `aegis-mcp` binary: JSON-RPC 2.0 over stdio
                    (MCP lifecycle discovery + custom method set)
aegis-daemon/     — `aegis-daemon` binary: long-running server on a local
                    Unix socket with peer-credential allowlisting (no HTTP)
aegis-bundler/    — packs YAML pattern sets into SHA-256-verified bundles
aegis-patterns/   — the 683 patterns as Rust source, compiled in
aegis-wasm/       — WebAssembly target (`scan_content` → JSON findings)
```

**Pattern authoring loop** (all steps required — a test enforces the last
one):

1. Edit the pattern in `crates/aegis-patterns/src/<category>.rs`.
2. `cargo run -p aegis-patterns --example dump_patterns > /tmp/patterns.json`
3. `python3 scripts/generate_examples.py /tmp/patterns.json crates/aegis-patterns/src/examples.rs`
   (hand-written samples live in that script's `OVERRIDES` dict)
4. `cargo run -p aegis-patterns --example generate_docs` — refreshes
   `docs/patterns/`
5. `cargo test -p aegis-core --test pattern_liveness` — fails if any enabled
   pattern no longer fires on its generated example

**MCP transport:** `aegis-mcp` speaks JSON-RPC 2.0 over stdio and answers
the MCP lifecycle (`initialize`, `notifications/initialized`, `tools/list`,
`tools/call`, `ping`) across protocol revisions 2024-11-05 / 2025-03-26 /
2025-06-18, plus the original custom method set with positional params.
Both surfaces share one implementation; wire shapes are pinned by the
conformance fixtures in `crates/aegis-mcp/tests/fixtures/`. See
`docs/guides/MCP.md`. Scan paths are sandboxed to the server's working
directory, and request frames are capped at 10 MiB (an oversized line
earns `-32600` and ends the session).

**Daemon transport:** Unix socket only (env: `AEGIS_DAEMON_SOCKET_PATH`,
`AEGIS_DAEMON_SCAN_ROOT`); JSON-lines in, one serialized `DaemonResponse`
out per line. Wire shapes are pinned by the fixtures in
`crates/aegis-daemon/tests/fixtures/` (error semantics, sandbox refusal,
blank-line framing), and request frames are capped at 10 MiB — an
oversized frame is answered once with a size error and the connection
ends. Peer-credential checks happen before the first byte of any request
is parsed. There is no HTTP interface and therefore no Kubernetes
Service; cluster usage is the scan CronJob in `kubernetes/cronjob.yaml`.

---

## Test Status

The detailed test and coverage figures below were measured in September 2026
and are retained as historical evidence; they are not a current verification
of this checkout. Current merge requirements and authoritative gates are in
`AGENTS.md` and `.github/workflows/ci.yml`. For implementation sessions, run
the focused package checks first, then rely on the complete required GitHub
checks for the PR before merging. Do not quote historical coverage or test
counts as current results.

The current baseline includes the merged scanner optimization phases E1–E6.
Their benchmark receipts and acceptance decisions are recorded in
`docs/planning/HILL_CLIMB_ROADMAP_2026-12-12.md`; benchmark values are
machine-specific and should be treated as comparative evidence, not portable
performance guarantees.

---

## Quick Start

```bash
# Scan a directory (exit 1 = findings, 0 = clean)
cargo run -p aegis-cli -- scan /path/to/repo

# JSON/SARIF output — note --format goes BEFORE the subcommand
cargo run -p aegis-cli -- --format sarif scan . --output-file out.sarif

# Profile presets ship in config/profiles/
cargo run -p aegis-cli -- scan . -c config/profiles/production.json

# Pattern management (persists to <config dir>/aegis/pattern-state.json)
cargo run -p aegis-cli -- disable secrets-aws-access-key
cargo run -p aegis-cli -- list --disabled

# Daemon / MCP are separate binaries, not subcommands
cargo run -p aegis-daemon
cargo run -p aegis-mcp

# Gates
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

CLI details: `--format` must precede the subcommand (top-level short `-f`
would collide with `scan --file`); `-c/--config`, `-q`, `-v` are global.
The CLI honors `RUST_LOG` for log verbosity (falling back to
`aegis=info`, or `aegis=debug` with `-v`) and `AEGIS_RECEIPT_FILE` /
`AEGIS_SOURCE_REVISION` for receipts; scan behavior itself is
flag-driven.

---

## Release Process (GitForge-first, since v0.6.1)

1. PR-only main, squash merge, full gate set green.
2. Bump version in `Cargo.toml` + `Cargo.lock`, update `CHANGELOG.md`.
3. Tag `vX.Y.Z` and push to **both** remotes (`gitforge` first, then
   `origin`/GitHub mirror).
4. The GitForge `.gitforce.yml` pipeline builds all release assets in the
   builder image (`rust:1.88` + cross targets + rustfmt/clippy — see
   `scripts/release/Dockerfile`) and runs the quality gates.
5. `scripts/release/publish.sh` (manual dispatch or local run) verifies the
   tag, collects artifacts from the GitForge pipeline, and mirrors the
   release to GitHub.
6. Download-and-run e2e: fetch a tarball via the GitForge `/content`
   endpoint and scan something with it.

The `.gitforce.yml` trigger list is `[manual, tag]`; the GitHub
`release.yml` workflow is a manual-dispatch fallback only. The pipeline of
record is GitForge. GitHub Actions does run green on this public repo
(CodeQL, 3-OS matrix, coverage) and its CodeQL result gates merges on
GitHub.

v0.6.2 (2026-09-22) is the first release actually built by that pipeline:
a tag push triggers it (a same-commit `push` run also fires — cancel the
duplicate), the single job runs the seven ordered steps, and the runner
collects `artifacts/` (5 platform tarballs, wasm, source archives,
`checksums.txt`, `attestation.json`). `publish.sh` verifies every SHA-256
against the runner receipt before uploading. Two lane-shape rules the run
enforced: test steps must omit `--all-targets` (criterion benches reject
`--test-threads`), and the build step refuses non-tag HEADs by design.

---

## Dynamic secret-value exclusion — state after PR #166 (2026-10-10)

`DYNAMIC_SECRET_VALUE_EXCLUSION` (aegis-patterns/src/lib.rs) suppresses
whole-value dynamic assignments in five rules: `hardcoded-password`,
`hardcoded-credential`, `password-field`, `hardcoded-tf-secrets`,
`rust-hardcoded-secret`. Two external review findings drove the current
shape:

1. Command substitution and backtick values are suppressed **only when
   argument-free** — a single command word (`$(read_router_key)`,
   `` `read_router_key` ``). Anything else inside (arguments, pipes,
   redirections, quoting — e.g. a heredoc feeding a literal) stays
   reported; the regex cannot distinguish those from a runtime lookup,
   and a false positive is preferred over a missed credential.
2. All five rules above share the exclusion, so one assignment line gets
   one verdict from every rule that matches it. `hardcoded-credential`
   and `password-field` also gained the closing quote in their match
   regex — their spans previously ended mid-value, which defeated even
   `password-field`'s own placeholder exclude.

**Exact residual limitations:**

- Path-style argument-free substitutions (`$(./get_key.sh)`,
  `$(/usr/local/bin/vault …)` with args) are **reported** — false
  positives by design; widening requires corpus evidence.
- A bare command name that is itself the secret (`$(sup3rs3cret)`) is
  still suppressed — not expressible as a regex distinction.
- Only double-quoted, single-line values are excluded (unchanged):
  single-quoted and unquoted dynamic values were never excluded; bare
  `$NAME` is omitted deliberately (mixed-language files).
- Nested `${...}` expansion is followed one level deep; deeper levels
  re-flag (unchanged).
- `hardcoded-credential`/`password-field` no longer match values whose
  closing quote sits on a later line.
- The exclusion's flag is scoped (`(?i:...)`) — a second global inline
  flag mid-pattern is rejected by Python (3.11+) tooling, so combined
  excludes must keep every branch's flag scoped.

Fixture payloads in tests are assembled with `concat!` so the repo's own
source never carries a complete quoted credential assignment; scanner-level
tests pin the **complete** finding set for their fixtures (not a filtered
subset). A test-only follow-up (2026-10-10) also pins the suppression
direction for empty fallbacks under every accepted operator (`-`, `=`,
`+`, `?`, `:=`, `:+`, `:?` — not just `:-`) at the regex level
(`test_dynamic_exclusion_suppresses_empty_fallback_operators`) and the
`-`/`=` forms at the scanner level (whole-set-empty assertion,
rule-agnostic).

Closeout evidence (2026-10-10, worktree
`aegis-pattern-scope-repair-20261011`, branch
`codex/aegis-pattern-scope-20261007`): two proven corrections during the
focused run — (1) the new test's nested fixture
`${SERVICE_KEY-${BACKUP_KEY-}}` shipped one closing brace short, and the
regex correctly refused the unclosed expansion; fixed to `}}` to match
the sibling `:-` nested fixture. (2) The upgraded exact-set assertion
caught `env-credential-assignment` reporting the literal fallback
alongside `hardcoded-tf-secrets`/`rust-hardcoded-secret` — a true
positive (the fallback value is committed text; the rule's `\$\{`
exclude cannot fire because its match span starts *after* the `${`), so
the expectation was corrected to the three-rule set rather than the
pattern narrowed. Focused gates, exact results: `cargo test -p
aegis-patterns --lib` → 30 passed/0 failed; `cargo test -p aegis-cli
--test pattern_fixtures` → 12 passed/0 failed; `cargo clippy -p
aegis-patterns -p aegis-cli --all-targets -- -D warnings` → clean;
`cargo fmt -p aegis-patterns -p aegis-cli -- --check` → clean. Full
workspace suite intentionally not run in the worktree closeout.

---

## Known Issues (historical snapshot; verify before relying on these claims)

1. **GitForge pipelines run one job — by choice, not by defect.** A
   DB-evidence recon (2026-09-23) disproved the earlier "DAG engine not
   wired" claim: `needs` dependents do enqueue at parent completion
   (verified with a 3-job chain on the deployed build). The pipeline
   stays a single ordered job (format → clippy → four test lanes →
   release build) because a run's jobs share one workspace — fan-out
   lanes would collide over `target/` and `artifacts/`. The real
   GitForge gaps are upstream: no per-repo burst admission (the v0.6.2
   tag push fired a 19-run burst that saturated the single runner),
   DAG state is memory-only so a CI restart truncates running chains,
   and the webhook fallback path builds one-job runs for multi-job
   pipelines (GitForge issues #215/#216/#217).
2. **MCP integration tests are the slow and occasionally flaky slice** —
   each spawns a real server process (and a successful `tools/call` pays
   the one-time pattern compilation), and under a fully parallel
   workspace run they can time out in bursts (observed 2026-09-23: 5
   spurious failures, all passing on rerun and on repeated package-level
   runs). A lone red `mcp_integration` under load is rerun-first, not
   fix-first.
3. **Performance targets are targets** — the 10GB/min throughput and
   <100MB memory figures in `docs/PLAN.md` are aspirational; only startup
   latency is criterion-measured.
4. **Per-rule precision data is corpus-bounded** — the corpus harness now
   gates per-rule precision (≥ 0.80 at ≥ 2 observations) and calibrates
   `confidence` labels demote-only (`high` ≥ 0.95, `medium` ≥ 0.80 at
   ≥ 3 observations), and the five rules fixed by the 2026-09-22 audit
   are pinned silent by `tests/corpus/negative/` fixtures. But most of
   the 682 rules have too few corpus observations to measure at all —
   coverage grows only as fixtures are added.
5. **ML/regex hybrid detection** and **AST-level API-call verification**
   remain unshipped roadmap items (Phase 14). Near-miss clone detection
   shipped 2026-09-23 (#139) and is wired to the CLI as
   `aegis scan --detect-clones` (2026-09-24): pairs report under
   `stats.clones` in JSON and a `Code clones` section in human output,
   never as findings, and a `clone_detection` criterion bench tracks the
   per-file cost in the weekly trend.

Resolved 2026-09-22/23 (previously listed here): pattern state not
persisted (now `pattern-state.json`), `ScanOptions::workers` ignored (now
sizes the pool), placeholder PostgreSQL/MySQL output handlers (module
removed), the phantom Kubernetes HTTP daemon (replaced by the CronJob),
the non-building Docker image (rebuilt on `rust:1.88-slim` and verified
end-to-end), `aegis-mcp` not speaking MCP discovery (the lifecycle and
`tools/*` are implemented and conformance-tested), unbounded request
frames on both wire servers (now capped at 10 MiB with fixture coverage),
the crates.io question (decided: not publishing — evidence and reasons
recorded in `docs/PLAN.md` Phase 13), and the missing per-rule FP harness
(per-rule precision gate, demote-only confidence calibration, and the
`negative/` regression corpus now live in `tests/corpus_precision_recall.rs`
— `docs/PLAN.md` Phase 12).

---

## What a New Developer Needs to Know

1. **Fail loud, never fake it.** No placeholder implementations, no
   swallowed errors, no synthetic test shortcuts. The Unreleased
   CHANGELOG section documents what happens when this is violated.
2. **Pattern format:** Rust structs in `crates/aegis-patterns/src/` —
   `name`, `category`, `match_pattern` (serde key `match`), `severity`,
   `confidence`, optional `min_entropy`/`exclude`/`file_extensions`/
   `env_var`/`reference`/`tags`. Always regenerate examples + docs after
   editing (loop above).
3. **Scanner flow:** walk (honouring `.gitignore`/`.aegisignore`) →
   per-extension scanner cache → combined-regex pre-filter per category →
   per-pattern regex + entropy + exclude → suppression directives
   (`aegis:ignore:<p1,p2>` on the flagged line) and baseline filtering →
   findings + inspection ledger.
4. **Fix pattern false positives at the regex, not with suppressions** —
   suppressions are for genuinely-flagged fixture lines only. The five
   regex fixes in this cycle each started as "our own repo flags itself."
5. **`--locked` everywhere**, MSRV 1.88, workspace lints are pedantic +
   `missing_docs` at `-D warnings`.
6. **Authoritative planning doc:** `docs/PLAN.md` (phase roadmap with
   delivered/open status). This file summarizes; PLAN.md decides.

---

## Migration from Atheon-Enhanced

See `/nas/Temp/repos/Platform-Architecture/docs/architecture/AEGIS_ATHEON_MIGRATION.md`
for the original mapping (`atheon` → `aegis`, YAML config → `-c` profiles
plus per-root `.aegis.yml`, daemon/MCP binaries renamed). Note that the
Control Center adapter history below is cross-project context: in *this*
repo, the GitForge integration surface is `.gitforce.yml` plus the scan
CronJob contract.

## Control Center adapter status (historical, 2026-08-15)

Control Center invokes the operator-configured Aegis CLI before its GitForge
trigger and persists a bounded `aegis_scan_receipts` record. The adapter
proof (HTTP 202 after a valid `decision=passed` scan receipt) passed; the
full failure matrix, owner-scoped receipt API/UI, and a clean completed
pipeline remained open at last cross-repo audit — the adapter is an enforced
candidate gate, not a promoted one. Verify against
`/nas/Temp/repos/Platform-Architecture/docs/planning/` before relying on
this; it is outside this repository's test boundary.
