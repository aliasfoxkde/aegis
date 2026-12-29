# Aegis systematic re-audit and phased plan — 2026-12-17

## Scope and evidence

This pass resumes the 2026-12-14 closeout recorded in
[the 2026-12-09 systematic gap audit](2026-12-09-systematic-gap-audit.md),
[the branch reconciliation](2026-12-13-branch-reconciliation.md), the
[handoff](../planning/HANDOFF.md), and [the live plan](../PLAN.md). It
re-verifies hosted state (GitHub PRs, issues, release assets, branches)
instead of trusting the previous session's snapshots, and records what
changed between `0f41fcb` (PR #308) and the current baseline.

**Evidence baseline:** `origin/main` at
`fe71aae45a555d672692f56774a27bbdbf4a6c8b` (PR #315), verified
2026-12-17. `main` in the canonical checkout is clean and synced.
**Published release:** v0.6.7 (tag `2eee98d`, published 2026-12-14),
whose GitHub release carries exactly the 10 expected assets (5 platform
tarballs, `aegis-wasm.wasm`, `source.tar.gz`, `source.zip`,
`checksums.txt`, `attestation.json`) — verified against the live
release, not assumed.

### What landed since the 2026-12-14 audit

- PR #309/#311 (handoff refreshes) and PR #313 (version bump to 0.6.7)
  merged; PRs #310/#312 were closed superseded attempts at the same bump.
- PR #314 merged as `f13cbf8`: the GitHub release workflow now installs
  the pinned Zig binary on the runner (cross-toolchain fix).
- v0.6.7 was published 2026-12-14 with the PR #308 CSS-hex
  `magic-number` fix. Issue #304 ("Avoid treating hexadecimal color
  literals as magic numbers") was therefore closed 2026-12-17 with the
  release as evidence; downstream repositories pinned to v0.6.6 adopt
  the fix by updating to v0.6.7.
- PR #315 (Dependabot actions-group bump, 4 updates across 5 workflow
  files) merged as `fe71aae` after all 25 applicable checks green
  (CodeRabbit skipped).

### Branch and worktree cleanup receipt (2026-12-17)

The 2026-12-14 closeout claimed only `main` and the protected
`origin/release/v0.1.3` remained, but five post-#301 topic refs had
since accumulated. Each exact head was preserved under a pushed
annotated archive tag before removal, following the established
routine in the branch reconciliation:

| Archived head | Tag (pushed to origin) | Disposition |
|---|---|---|
| `1fce189` (PR #310, closed) | `archive/aegis-pr310-version-bump-20261217` | Superseded by #313; worktree removed |
| `6033b71` (PR #312, closed) | `archive/aegis-pr312-version-bump-20261217` | Superseded by #313; worktree removed |
| `070424f` (PR #313, merged) | `archive/aegis-pr313-version-bump-20261217` | Merged; worktree removed |
| `916e6f2` (PR #308, merged) | `archive/aegis-pr308-magic-number-css-hex-20261217` | Merged; worktree removed |
| `4329e9d` (PR #314, merged) | `archive/aegis-pr314-release-toolchain-20261217` | Merged; worktree removed |
| `95f957f` (PR #309, merged) | `archive/aegis-pr309-handoff-20261217` | Merged; remote ref already pruned |
| `07b1a3c` (PR #311, merged) | `archive/aegis-pr311-handoff-wording-20261217` | Merged; remote ref already pruned |

Remaining refs after cleanup: local `main`; remote `main` and the
protected `release/v0.1.3`. Unlike the 52 earlier local-only
`archive/*` tags, the seven tags above were **pushed to origin**, so
the archived heads survive outside this checkout.

One preserved exception: `.worktrees/firecraft-marketing-refresh/` is
an unregistered nested clone (not in `git worktree list`) with dirty
modifications to site/README files. It belongs to separate FireCraft
marketing work, is not Aegis source, and was left byte-for-byte
untouched; it is not staged, counted, or claimed either way.

## Findings (severity-ordered)

| Severity | Location | Finding | Disposition |
|---|---|---|---|
| Medium | `docs/planning/HANDOFF.md`, `docs/PLAN.md`, hill-climb roadmap header | Stale evidence baseline: claimed v0.6.6 current, main at `0f41fcb`, "no Aegis PRs open", issue #304 open — all superseded by the v0.6.7 release and PRs #309–#315 | FIX-NOW in this change: refreshed to `fe71aae` / v0.6.7 |
| Medium | `CHANGELOG.md` compare links | `[Unreleased]` compared `v0.6.6...HEAD` and `[0.6.7]` pointed at `refs/pull/313/head` instead of the tag range | FIX-NOW in this change |
| Medium | Branches/worktrees | Five merged/superseded topic refs and worktrees accumulated after the 2026-12-14 "only main remains" closeout, contradicting the reconciliation ledger | FIX-NOW: archived under pushed tags, removed (receipt above) |
| Low | `docs/audits/` + `docs/README.md` | No single current-state entry point dated after 2026-12-14; readers must infer recency from scattered refresh sections | FIX-NOW: this audit is the current entry; living docs link to it |
| Low | WCAG 2.1 AAA applicability | This repository ships no web UI: 0 tracked `.html/.css/.jsx/.tsx/.vue/.svelte` files and no `site/` directory (`aegis-wasm` is a library binding, not a page) | ACCEPTED as not-applicable, with tracked-file evidence; re-audit if a web front-end is ever added to this repo |
| Info | CI/CD posture | Already at or above common flagship-Rust practice; see comparison below. Remaining gaps are external (GitForge runner identity, GitForge required-checks product gap, Codecov token) | ACCEPTED / external-owner items in the phased plan |

Silence check: the post-#315 `main` CI run was pending at audit time;
no check result is cited for it. PR #315's own 25-check green rollup is
the merge evidence, and this documentation PR re-runs the full gate
set on its own head.

## Best-practice comparison (CI/CD, structure, docs)

Each row is judged against this repository's own recorded evidence in
`AGENTS.md`, `.github/workflows/`, and `docs/PLAN.md` — not against
generic advice. "Decided against" rows are recorded so they are not
re-proposed without new evidence.

| Practice | Aegis state | Verdict |
|---|---|---|
| SHA-pinned actions, least-privilege `permissions:` | Enforced; Dependabot PR #315 keeps pins current | At/above practice |
| Gate-parity / anti-weakening checks | `scripts/check-gate-parity.py` + `lint_policy` + allow-expiry, all in CI "Gate policy" | Above practice |
| Reproducible release builds + attestation | Path remapping, pinned Debian snapshot (PR #305), pinned zigbuild/Zig (PR #314), signed GitForge attestation | Above practice; runtime image digest still external (below) |
| Coverage gates that actually gate | Native 97.0% project / 90% patch floors from the CI lcov report; Codecov upload is non-gating by operator decision (no `CODECOV_TOKEN`) | Gate is real; dashboard/token is an operator item |
| Per-rule pattern liveness + precision/recall corpus | `pattern_liveness`, corpus floors, negative-corpus pins in CI | Above practice for a scanner |
| Merge queue | Decided against (PLAN Phase 17): PR-only + squash + required checks is the recorded control | ACCEPTED decision |
| `cargo-dist` / `release-plz` / `rust-toolchain.toml` | Decided against with reasons (PLAN Phase 17H) | ACCEPTED decision |
| crates.io publishing | Decided against (Phase 13): names taken, no consumers, irreversible | ACCEPTED decision |
| Multi-OS + MSRV + WASM + tree-sitter feature lanes | All present as required checks | At/above practice |
| GitForge parity (required checks on the mirror) | Not implementable in GitForge today (no PR/protection model; investigated 2026-09-25) | External product gap, not an Aegis config gap |
| Documentation truth | `doc_count_drift` gate + dated audits; this pass fixes the drift the gate cannot see (versions, PR state, branch claims) | Improved in this change |

## Phased plan

Phases are ordered by dependency: evidence first, then Aegis-owned
code, then external items that unblock measurement. Each task names
its acceptance evidence; nothing is marked done without it.

### Phase A — Evidence and repository hygiene (Aegis-owned)

- [x] Re-verify hosted state (PRs #309–#315, issue #304, v0.6.7 assets,
      tags, branches) instead of reusing the 2026-12-14 snapshot.
- [x] Archive and remove the five accumulated topic refs/worktrees;
      push the archive tags (receipt above).
- [x] Refresh HANDOFF, PLAN snapshot, systematic audit, branch
      reconciliation, hill-climb header, CHANGELOG links, docs index.
- [x] Run the estate hygiene scanner (`check_repo_hygiene.py`, profile
      `tooling`): **6 errors, 76 warnings**. Dispositions below; the
      one real defect (broken anchor) is fixed in this change.
  - `RH030` broken `#method` anchor in the 2026-11-16 stale-branch
    cleanup record — **fixed** (`#2-method`).
  - `RH001` root documents: `THIRD-PARTY-NOTICES.md` is a generated
    release artifact carried verbatim in every tarball and diffed by
    the notices CI job — moving it would break the release contract,
    so it stays as a recorded exception. `PLATFORM_INTEGRATION.md` is
    the estate cross-repo integration contract: Platform-Architecture
    mandates this exact root file in every component repo
    (`AI_HANDOFF_PLAN.md` there; the Aegis receipt of 2026-08-24), so
    the generic root-doc rule yields to the estate convention.
    Both are now recorded as dated exceptions in
    `config/repo-hygiene-policy.yaml` (owner `@aliasfoxkde`, expires
    2027-12-17), as is `RH010` below. With the policy file present
    the scanner reports **0 errors** on this tree.
  - `RH010` README lacks literal `overview`/`usage` headings: the
    `Features` and `Quick Start` sections carry those roles; renaming
    working headings to satisfy a literal heading rule would degrade
    the document. Recorded exception.
  - `RH050` CODEOWNERS "wrong location" is a scanner artifact of
    walking the nested `.worktrees/` checkouts; the real
    `.github/CODEOWNERS` is present and GitHub-readable.
  - `RH041` warnings (no date/currency marker): the 36 generated
    category pages plus the pattern index now carry a generator-emitted
    `<!-- currency: current <generation-date> -->` fence (the
    freshness test normalizes that single line, as it already did for
    CRLF). The 28 hand-written living docs carry fences dated by each
    file's last commit. After these changes the scanner's only
    remaining warnings are five `RH021` "no per-directory index"
    notes; `docs/README.md` is the index for those trees, recorded
    here rather than duplicated into every subdirectory.
  - `RH052` warnings are likewise nested-worktree scan artifacts.
- [ ] Decide the disposition of the untracked
      `docs/audits.pre-reconcile-20261120/` backup and the nested
      FireCraft clone: keep ignored, or record an owned exception.
      Acceptance: one written disposition each; no silent state.

### Phase B — Verification depth (Aegis-owned)

- [ ] Full local matrix on the current baseline: fmt, clippy
      `-D warnings`, workspace tests (1145 Linux / 34 binaries),
      rustdoc, self-scan (0 findings expected), `verify-change.py`
      hygiene + workspace scopes. Acceptance: recorded command output
      in the PR receipt; hosted CI green on the PR head.
- [ ] Coverage measurement from the CI-generated lcov shape
      (`cargo llvm-cov` locally is indicative only — PLAN Phase 17C
      documents why local line mapping differs). Acceptance: measured
      figure stated with its source; the 97.0%/90% floors ratcheted
      **up only** if the CI report supports it. A 99% floor is adopted
      only when measured coverage reaches it — pinning above reality
      is exactly the failure Phase 17C recorded.

#### Coverage measurement — 2026-12-17, CI run 49995949418 (main `b20dda4`)

The CI Coverage job (`coverage-floor.sh lcov.info 97.0`, job
154110665553) reported, verbatim: **97.17% lines covered
(35870/36913, floor 97.0%)**, counted set excluding the two
`codecov.yml` ignores. Per crate: aegis-patterns 99.95%
(14020/14027), aegis-core 96.06% (13621/14180), aegis-cli 95.53%
(4144/4338), aegis-mcp 94.88% (2371/2499), aegis-bundler 94.13%
(321/341), aegis-daemon 91.16% (1393/1528).

Against the 99% objective: **not reached — 1.83 points and 1,043
lines short.** The honest path is the per-crate test backlog above
(core first: 559 lines), ratcheting the floor only behind measured
CI reports. Claiming 99% today would require either excluding code
from the counted set or pinning the floor above reality; both are
gate-weakenings this repository's policy rejects.

**Progress 2026-12-18 (PR #318 artifact → PR #320):** the lcov
artifact from CI run 50350302149 named the core gaps
(`ast/mod.rs` 107, `lean_project.rs` 98, `scanner.rs` 92). PR #320
added AST-analyzer and Lean-audit behavior tests; its Coverage job
(run 50355989086) measured **97.52% project lines (36205/37126)**,
aegis-core 96.06% → **96.96%**. The floor was ratcheted
97.0 → **97.4** behind that figure (ci.yml + codecov.yml synced).
Remaining gap to 99%: 921 lines (core 437, cli 194, daemon 135,
mcp 128, bundler 20, patterns 7) — next targets by CI lcov:
`scanner.rs` baseline-schema/clone-error branches and
`lean_project.rs` workflow-evidence branches.

**Progress 2026-12-18 tranche 2 (PR #321):** scanner escape/baseline
tests, bundler error-path and binary tests, symlinked-toolchain
test. Its Coverage job artifact measures **97.62% (36342/37227)** —
aegis-bundler 94.13% → 99.47%, aegis-core → 97.09% — and the floor
was ratcheted 97.4 → **97.5** behind that figure. Remaining gap to
99%: 885 lines (core 419, cli 194, daemon 135, mcp 128, patterns 7,
bundler 2).

**Progress 2026-12-19 tranche 4 (PR #323):** daemon handle-request
error arms, CLI human-output rendering (quiet/tags/triage/clones),
adapter content-file errors, user-pattern validation. Its Coverage
job artifact measures **97.96% (36718/37483)**; floor ratcheted
97.5 → **97.8**. Remaining gap to 99%: 765 lines (core 404, cli 183,
mcp 104, daemon 65, patterns 7, bundler 2).

**Progress 2026-12-23 tranche 5 (PR #325):** staged-blob limit and
retire arms, adapter evidence-blocked path, daemon invalid-peer-env
startup failure. Its Coverage artifact measures **98.01%
(36784/37529)**; floor ratcheted 97.8 → **97.9**. Remaining gap to
99%: 745 lines (core 404, cli 165, mcp 104, daemon 63, patterns 7,
bundler 2). Several scanner.rs
`tracing::warn!` interior lines remain structurally uncoverable
(macro-interior attribution), so the last points toward 99% will
come disproportionately from cli/mcp/daemon branches.
- [x] Emit a date/currency marker from the pattern-docs generator so
      generated category pages satisfy RH041 without hand edits.
      Done: `currency_marker()` in `crates/aegis-patterns/src/docs.rs`
      (SystemTime → civil date, unit-tested against known epoch days);
      regenerated pages carry exactly one added line each;
      `pattern_docs_are_fresh` normalizes the marker line only.
- [ ] Close the measured coverage gap to 99% (see measurement below):
      1,043 uncovered production lines. Per-crate work order by gap
      size: aegis-core (559), aegis-cli (194), aegis-daemon (135),
      aegis-mcp (128), aegis-bundler (20), aegis-patterns (7).
      Acceptance: CI coverage job reports the higher figure; the
      97.0% floor in `ci.yml` is ratcheted up only to a measured
      value, in the same PR that lands the tests.
- [ ] If coverage work is pursued, target the largest uncovered
      production modules first with behavior tests in the owning
      crate's existing suite (no coverage-only filler tests).
      Acceptance: patch-coverage floor still ≥ 90% on the change.

### Phase C — Scanner capability (Aegis-owned, evidence-gated)

- [ ] Representative production workload profiling through an approved
      managed-scan profile (none exists for the Aegis root today).
      Acceptance: workload receipt with input sizes, before/after
      benchmark, memory profile, and finding parity — required before
      any file-read or ledger change (hill-climb roadmap).
- [ ] Broader structural detection only after parser-backed
      precision/recall fixtures exist for the new family.
      Acceptance: supported-shape matrix + corpus evidence precede
      the rule, per the systematic audit ledger.
- [ ] Phase 14 remainders (ML/ranker hybrid, AST API-call
      verification) stay deferred until a concrete false-positive or
      coverage corpus justifies them. Acceptance: a corpus-backed
      proposal, not a speculative feature.

### Phase D — Release provenance (mixed ownership)

- [x] v0.6.7 published with 10 verified assets; issue #304 closed on
      that evidence.
- [ ] GitForge runner supplies `GITFORGE_CONTAINER_IMAGE_ID` so the
      PR #307 receipt field carries a real runtime digest.
      Owner: GitForge. Aegis side is already validated and waiting.
- [ ] Next release (when warranted by merged changes): version bump
      PR → tag → GitForge pipeline → `publish.sh` mirror, per
      `docs/guides/RELEASES.md`. No release is cut for documentation-
      only changes.

### Phase E — External owner items (not Aegis changes)

- [ ] `CODECOV_TOKEN` secret provisioned by the operator, or the
      deferral formally renewed. Owner: operator. The native coverage
      floors gate regardless.
- [ ] GitForge required-status-checks / ref-protection product gap
      (#215/#216/#217 lineage). Owner: GitForge.
- [ ] Control Center gate promotion (failure matrix, receipt API/UI,
      clean pipeline). Owner: Control Center. Aegis adapter CLI
      shipped in PR #301.
- [ ] Harness PR #32: closed unmerged by its owner without a
      same-commit GitForge receipt. Owner decision; not Aegis work
      and not claimed merged anywhere.
- [ ] Managed-scan Aegis-root profile approval (unblocks Phase C
      profiling). Owner: harness operator.

## External best-practice research (2026-12-17)

Checked against current upstream guidance rather than memory:

- **Toolchain pinning:** `dtolnay/rust-toolchain` is the standard
  concise installer, and its README reiterates the full-length-SHA
  pinning rule for workflows (a SHA outside master-branch history
  gets garbage-collected). Aegis already SHA-pins every action and
  pins the toolchain per job (MSRV 1.88, nightly for fuzz) —
  conforming; no change.
- **Coverage tooling:** `cargo-llvm-cov` (taiki-e) is the documented
  precise line/region coverage route for Rust CI, with branch
  coverage still nightly-only. Aegis runs it in the Coverage job
  with enforced project/patch floors — conforming, and the reason
  the figure above is taken from CI, not a local run.
- **CI build speed:** current Rust-CI guidance (e.g. corrode.dev's
  CI tips) centers on `Swatinem/rust-cache` / `actions/cache` plus
  `cargo check` before full builds. Aegis caches via pinned
  `actions/cache` and splits check/test/build lanes across jobs;
  measured CI durations here do not justify a cache-action swap,
  which would also need Dependabot/group review. Recorded as
  considered, not adopted.

No external practice was found that Aegis lacks *and* that its own
gate-parity policy would admit without a named rule, owner, and
failure contract (the standard the systematic audit already sets).

## Verification performed

Recorded in the PR receipt for this change: hygiene scanner verdict
(above), `scripts/verify-change.py hygiene` (passed), doc-count drift
test (2/2 passed), and the full hosted gate set on the PR head
(25 passed; the Links job needed one rerun after python.org returned
429 rate-limit responses for pre-existing pattern-reference URLs —
transient, not a content defect). A local `cargo llvm-cov` run was
declined by the harness managed-queue policy for workspace-wide
validation; per PLAN Phase 17C the CI-generated lcov report is the
authoritative coverage source regardless, so no local coverage figure
is claimed. Local figures quoted anywhere in the living docs remain
bound to their original receipts and dates.
