# Aegis systematic gap audit — 2026-12-09

## Scope and evidence

This pass reconciles the checked-out repository, existing audit plans, open
pull requests, CI results, and local worktrees. It does not treat old audit
notes as current evidence by themselves. Project gate definitions are in
`AGENTS.md`; the living implementation roadmap is `docs/PLAN.md`; detailed
Lean and DevOps design evidence remains in the dated audits linked from that
plan.

The working tree contained a 47 GB nested `.worktrees/` directory, a dated
pre-reconciliation audit backup, and a draft note about two defects in the
separate `backend-fixed` harness. The worktrees and backup are retained; the
nested worktree directory is now ignored to prevent accidental staging. The
harness note is retained as an explicitly unfiled external issue draft.

### Status update — 2026-12-12

- Dependency advisories and notices were reconciled in [PR #255](https://github.com/aliasfoxkde/aegis/pull/255), merged as `3ed7426`; the superseded Dependabot PR #254 was closed.
- The structural `pull_request_target` analysis merged in [PR #249](https://github.com/aliasfoxkde/aegis/pull/249) as `efcf3c8`. Its full CI passed after the NIST research citations were moved to the official publication PDFs and generated pattern docs were refreshed.
- JUnit scan output merged in [PR #256](https://github.com/aliasfoxkde/aegis/pull/256) as `82781e4`. Its test counts include the Lean, structural, and JUnit suites (1042 Linux/macOS; 1011 Windows); full hosted CI passed.
- The status refresh and scanner performance roadmap merged in [PR #258](https://github.com/aliasfoxkde/aegis/pull/258) as `3e18c71`.
- Recovered MCP per-scan options and the test-bundle cache merged in [PR #259](https://github.com/aliasfoxkde/aegis/pull/259) as `3456a13`; its strict local checks and full hosted CI passed. The enforced count is now 1051 tests on Linux/macOS and 1020 on Windows across 32 binaries.

## Current assessment

Aegis has unusually strong enforcement for a project of this size: strict
Rust lint and rustdoc gates, multi-platform tests, per-rule liveness and
precision evidence, project and patch coverage floors, dependency/license
parity checks, workflow/shell linting, WASM/MSRV builds, self-scanning, and
documented merge/release policy. The Lean work is correctly split into cheap
static signals and an explicit project audit; `lake build` and related checks
remain project-owned CI work rather than embedded Aegis execution.

The main remaining weakness is coordination and evidence freshness, not a
missing generic quality gate. The initial pass found divergent worktrees,
draft changes, and dependency PRs blocked by fresh advisories; the dependency
and feature PRs have since been reconciled and merged. Some old or unrelated
local worktrees remain intentionally preserved. New structural detectors
still need carefully bounded scope and broader fixture evidence before the
category grows.

## Prioritized work ledger

| Priority | Work | Next action | Exit evidence |
|---|---|---|---|
| P0 | Clear newly published RustSec findings and reconcile dependency PRs | Complete: PR #255 updated `serde_json` and `sha2`, regenerated notices, passed dependency checks, and merged; duplicate PR #254 is closed. | `cargo audit`, notices, dependency policy, and hosted required checks passed; no duplicate open dependency change. |
| P0 | Finish current feature PRs without bypassing policy | Complete: structural workflow analysis merged in PR #249 and JUnit scan output merged in PR #256 after rebasing on current `main`. | Both focused PRs passed their required CI and squash-merged; output and workflow limits are documented. |
| P1 | Close the harness job-manager defects | File the two recorded issues in `backend-fixed`: generic workspace staging for Aegis cargo profiles, and `wait` polling until a terminal state. Verify against a fresh Aegis checkout and a queued job. | Regressions prove profile staging works for Aegis and `wait` returns only at terminal status or timeout. |
| P1 | Establish a durable worktree/branch reconciliation routine | Inventory each worktree by branch, upstream/PR, dirty paths, and disposition; port valuable uncommitted work to fresh branches; remove only clean, obsolete worktrees after content is accounted for. | No valuable uncommitted diff is stranded; active PR branches track current main; stale branches are mapped to merged/closed/unpublished work. |
| P1 | Expand structural scanning only with parser-backed evidence | For workflow trust-boundary checks, define supported YAML semantics and execution paths, then add positives/negatives for checkout refs, artifact flow, reusable workflows, permissions, and later execution. Keep lexical heuristics conservative. | Supported-shape matrix, precision/recall corpus evidence, explicit unsupported cases, and no broadening without regression fixtures. |
| P2 | Validate project-level Lean audit against diverse repositories | Add fixture projects for multi-package Lake layouts, non-default source roots, local dependencies, and CI variants. Measure large-tree runtime and symlink behavior; report unsupported evidence explicitly. | Deterministic JSON/text contracts and fixtures cover supported layouts; runtime stays within a documented budget without invoking Lean. |
| P2 | Add cross-surface acceptance scenarios selectively | Identify one user-visible CLI/MCP/daemon workflow whose contract is not already proven by unit/integration tests. Use Gherkin only if it adds a maintainable readable scenario; otherwise keep native tests. | One end-to-end scenario demonstrates an actual uncovered contract and runs in CI, or a recorded decision keeps the existing tests. |
| P2 | Improve operational backlog visibility | Keep one current implementation ledger with owner/status/evidence and link detailed research instead of duplicating active tasks across dated plans. Close completed phases and mark old audits historical. | A reader can identify active work and its evidence from `docs/PLAN.md` without relying on stale “next” statements. |

## Findings and boundaries

### CI and SDLC

- Gate coverage is broad and documented. Do not add another lint/test tool
  merely because it is common; each new gate needs a named rule, ownership,
  failure contract, and runtime budget.
- The repository is PR-only and squash-only. Branch synchronization is
  currently the operational gap: PR #249 needed a merge from updated main,
  and unrelated worktrees held dirty patches based on old commits.
- CI advisory data changes independently of source. The `serde_json` advisory
  refresh showed that lockfile-only dependency maintenance can block otherwise
  clean feature PRs. Prefer one small dependency-maintenance PR and update
  dependent PR heads after it merges.
- The external harness job-manager draft is not an Aegis source-code issue.
  Keep it clearly labeled and route it to the owning repository rather than
  silently treating it as an Aegis feature.

### Scanner architecture and precision

- Regex rules already have liveness, corpus precision/recall, negative
  silence, and registry hygiene checks. Continue using these for local
  configuration signals.
- Workflow trust boundaries, data flow, and project-wide relationships
  cannot be inferred reliably from independent lines. Use a structured parser
  or explicit graph model for such detectors; document scope where semantics
  remain unsupported.
- The `pull_request_target` detector is a bounded first slice. Review its
  execution sinks and supported YAML shapes against fixtures before adding
  more patterns or claiming general untrusted-code-flow coverage.
- Retain the separation between source scanning and project audits. Aegis
  should report evidence about toolchain pins, manifests, CI, and Lean source
  markers quickly; Lean itself remains the authority for elaboration,
  compilation, lint, tests, and axiom inspection.

### Repository hygiene

- Do not stage nested worktrees, build outputs, generated scan reports, or
  dated pre-reconciliation backups as application source.
- Preserve dirty work until each file is classified as a port, an external
  issue draft, generated output, or disposable temporary script. Do not prune
  worktrees solely because their branches are old or their remote refs are
  gone.
- Keep change-sized PRs. Dependency refresh, structural analysis, output
  formats, and repository hygiene have different validation and should not
  be bundled into one large merge.

## Recommended sequence

1. Land dependency remediation and update dependent PR heads.
2. Complete structural analysis PR review/CI and merge.
3. Complete JUnit output PR review/CI and merge.
4. Port any remaining high-confidence dirty fixes from old worktrees as
   isolated branches; otherwise record their disposition and leave them
   untouched until reviewed.
5. File the external harness issues in their owning repository and remove the
   local “draft” designation only after the tracker references are recorded.
6. Start the next bounded scanner phase with an explicit supported-shape
   matrix and before/after corpus/runtime measurements.

This audit is a prioritization record, not evidence that any pending PR has
merged. Verify hosted checks and branch state before closing the corresponding
ledger items.
