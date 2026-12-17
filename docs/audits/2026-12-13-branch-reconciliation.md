# Aegis branch reconciliation — 2026-12-13 baseline (refreshed 2026-12-14)

The detailed table preserves the 2026-12-13 branch inventory against
`origin/main` at `0e4ceb4716ade535de49420cde762049c0b92463`. The closeout
below refreshes current refs against `main` after PR #292. `git cherry`
identifies patch-equivalent commits (`=`) and patch-unique commits (`+`); it
does not prove that a unique change is still wanted or safe to replay. No
branch with unique commits is deleted on ancestry or age alone.

## Summary

- At the baseline inventory, 35 non-main refs were present: 34 had
  patch-unique commits and `release/v0.2.3` had only patch-equivalent history.
  The baseline table records four redundant refs removed in that pass; later
  closeout work is recorded separately below.
- The `release/v0.2.3` release-preparation commit was preserved under local
  annotated tag `archive/aegis-release-v0.2.3-20260831`.
- The three local scan-hardening refs associated with the old #162/#169
  stack were archived under `archive/aegis-pr169-scan-hardening-superseded-20261011`
  and removed after confirming their checkout was clean and the merged PR
  #179 explicitly superseded PR #169. The tag points at PR #169's exact head
  and retains the base and diff-attribution commits as ancestors.
- Merged PRs do not make their branch heads disposable when later unique
  commits remain. This applies to PRs #130, #166, #168, #174, #180, and #42.
- Branches for closed, unmerged PRs #41, #120, #169, #198, and #209 retain
  unique content. Preserve them until the content is individually reviewed
  and either ported or explicitly retired.
- All nine long-lived worktrees are clean: five topic worktrees, three
  detached checkouts, and `main`. The two clean worktrees for the superseded
  fail-closed base and diff-attribution branches were removed. Temporary
  worktrees for active audit PRs are excluded from this count.
- The three formerly dirty worktrees were classified. The runtime-rule test
  file was an unintegrated proposal with test-local regexes and no registered
  rule; the Goose experiment was complete and its entropy insight is already
  separately validated; the qualification JSON was a generated report from
  an old checkout, not a managed-scan receipt. The proposal, reproducible
  Goose source/report, and old JSON are checksummed in the local archive at
  `~/.local/share/aegis-audit-archive/2026-12-14/`. Regenerable corpus and
  build outputs were removed.
- The former `release/v0.2.3` branch's release-preparation commit
  `cbcba0f46ccc152e2a2bd232ccdf5907ae03cb86` is preserved by the local
  annotated archive tag above. This is not a `v0.2.3` release tag, and no
  matching version tag exists in this checkout.

## Per-branch evidence

`unique` and `equivalent` are counts from `git cherry origin/main <branch>`.
PR state is the latest Aegis PR whose head branch name exactly matches.

| Local branch | Unique | Equivalent | Matching PR | Disposition |
|---|---:|---:|---|---|
| `chore/release-remap-path-prefix` | 2 | 0 | — | Archived after verifying the remapping helper, tests, and current CI wiring in main; exact head retained under `archive/aegis-release-remap-path-prefix-20261214`. |
| `codex/aegis-atheon-parity-handoff-20261011` | 3 | 0 | #168 merged | Archived; the current main handoff is the reviewed superset (canonical source/tag range and later corrections included); exact head retained under `archive/aegis-atheon-parity-handoff-20261011-20261214`. |
| `codex/aegis-diff-attribution-20261005` | 1 | 0 | — | Removed; its commit is an ancestor of PR #169 and was superseded by merged PR #179; preserved by the archive tag. |
| `codex/aegis-diff-scan-accounting-20261016` | 13 | 0 | — | Archived after verifying scanner receipts and SARIF classifier/tests in current main (#167/#175/#179/#180); exact head retained under `archive/aegis-diff-scan-accounting-20261016-20261214`. |
| `codex/aegis-doc-env-context-20261016` | 2 | 0 | — | Archived after PR #298 implemented the path-evidence behavior against current scanner APIs, including mode-specific evidence and fixtures; exact old head retained under `archive/aegis-env-context-pr298-superseded-20261214`. |
| `codex/aegis-fail-closed-20261005` | 7 | 0 | — | Removed; its head is an ancestor of PR #169 and was superseded by merged PR #179; preserved by the archive tag. |
| `codex/aegis-fail-closed-fixes-20261016` | 15 | 0 | — | Archived after verifying incomplete receipts, malformed diff handling, and classifier coverage in current main; exact head retained under `archive/aegis-fail-closed-fixes-20261016-20261214`. |
| `codex/aegis-fail-closed-main-20261016` | 7 | 0 | #180 merged | Archived after verifying staged blob identity and injected receipt settings in current source/tests; its branch-only validation receipt is recoverable under `archive/aegis-fail-closed-main-20261016-20261214`. |
| `codex/aegis-main-reconcile-20261017` | 1 | 0 | — | Archived; its execution-authority provenance is present in the current handoff; exact head retained under `archive/aegis-main-reconcile-20261017-20261214`. |
| `codex/aegis-pattern-count-source-correction-20261016` | 2 | 0 | — | Archived after confirming the 677/35 count correction is superseded by the current 683-pattern/36-category catalog and `doc_count_drift`; exact head retained under `archive/aegis-pattern-count-source-correction-20261016-20261214`. |
| `codex/aegis-pattern-scope-20261007` | 17 | 0 | #166 merged | Archived after verifying dynamic-secret fallback fixtures and link fixes are covered by current rules/tests; exact head retained under `archive/aegis-pattern-scope-20261007-20261214`. |
| `codex/aegis-pr175-incomplete-scan-gate-fix-20261012` | 1 | 1 | — | Archived after PR #292 incorporated the changed-file invocation; exact head retained under `archive/aegis-pr175-changed-file-gate-20261012`. |
| `codex/aegis-pr175-inventory-redaction-20261012` | 1 | 1 | — | Archived; its inventory deletion was already present in current `main`; exact head retained under `archive/aegis-pr175-identity-redaction-20261012`. |
| `codex/aegis-pr175-prereceipt-fail-closed-20261012` | 2 | 1 | — | Archived after PR #292 incorporated the per-file incomplete receipt behavior; exact head retained under `archive/aegis-pr175-prereceipt-fix-20261012`. |
| `codex/aegis-precision-20260914` | 3 | 0 | #120 closed | Archived after verifying Dockerfile rule scoping and liveness coverage in current main (#113/#114); exact head retained under `archive/aegis-precision-dockerfile-20260914-20261214`. |
| `codex/aegis-qualification-20260919` | 2 | 0 | — | Archived after confirming the qualification report/docs were promoted and the old self-scan workaround/test was obsolete; exact head retained under `archive/aegis-qualification-20260919-20261214`. |
| `codex/aegis-sarif-handoff-fixes-20261120` | 3 | 0 | — | Archived; main contains the later SARIF consumer handoff and offline fixtures from merged PR #174; the P0 observations remain explicitly unmeasured; exact head retained under `archive/aegis-sarif-handoff-fixes-20261120-20261214`. |
| `codex/aegis-sarif-p0-fixtures-20261011` | 2 | 0 | — | Archived; fixtures and receipt template are present in main from PR #174; exact head retained under `archive/aegis-sarif-p0-fixtures-20261011-20261214`. |
| `codex/aegis-sarif-stale-report-20261016` | 14 | 0 | — | Archived after verifying stale-report retirement and fresh incomplete SARIF coverage in main; exact head retained under `archive/aegis-sarif-stale-report-20261016-20261214`. |
| `codex/aegis-scan-hardening-mainline-20261011` | 9 | 0 | #169 closed | Removed; PR #179 explicitly superseded this exact PR head; preserved by the archive tag. |
| `codex/aegis-shared-parity-20260919` | 1 | 0 | — | Archived as explicitly not promoted; its synthetic-credential fixtures remain outside the repository; exact head retained under `archive/aegis-shared-parity-20260919-20261214`. |
| `codex/aegis-staged-scan-hardening-20261016` | 14 | 0 | — | Archived after verifying staged object-ID pinning, configured size enforcement, and fail-closed receipts in main; exact head retained under `archive/aegis-staged-scan-hardening-20261016-20261214`. |
| `codex/aegis-strict-clippy-20260910` | 1 | 1 | — | Archived after confirming its output-module layout was removed and the release check was integrated; exact head retained under `archive/aegis-strict-clippy-20260910-20261214`. |
| `codex/benchmark-failure-propagation-20261120` | 2 | 0 | #209 closed | Archived after PR #294 fixed the remaining parser failure and the branch's old documentation snapshot was confirmed stale; its initial head is retained under `archive/aegis-benchmark-failure-propagation-20261120`, its later remote tip under `archive/aegis-benchmark-failure-remote-tip-20261214`, and the remote ref was removed. |
| `codex/control-center-adapter-cli` | 16 | 0 | — | Reviewed feature-by-feature. The adapter CLI was ported to current APIs in PR #301; output sinks, presets, SBOM/remediation, deployment files, and unrelated old-API changes were excluded. The exact original tip is retained under `archive/aegis-control-center-adapter-cli-retained-20261214`, then the remote ref was removed. |
| `codex/junit-output-20261009` | 1 | 0 | — | Archived after JUnit output and its integration tests were confirmed in main; exact head retained under `archive/aegis-junit-output-20261009`. |
| `codex/pa-handoff-aegis-sarif-20261011` | 1 | 0 | #174 merged | Archived after verifying its handoff is present in main; exact head retained under `archive/aegis-pa-handoff-sarif-20261011-20261214`. |
| `docs/lean-inspired-fast-verification-plan-20261202` | 5 | 0 | — | Archived after structural analysis landed in #249/#279 and the Lean audit matured through #285; exact head retained under `archive/aegis-lean-fast-verification-plan-20261202-20261214`; its remote ref was removed after confirming the implementation and scope are in main. |
| `feat/daemon-config-effective` | 4 | 0 | #198 closed | Archived after verifying applied config, initialization race handling, scanner error conversion, and regression tests in #199/current main; the original head is retained under `archive/aegis-daemon-config-effective-20261016-20261214`, the later remote tip under `archive/aegis-daemon-config-remote-tip-20261214`, and the remote ref was removed. |
| `feat/mcp-discovery` | 1 | 1 | #130 merged | Archived after verifying MCP discovery and bounded-frame behavior in current wire-conformance suites; exact head retained under `archive/aegis-mcp-discovery-20260923-20261214`. |
| `fix/state-dir-self-scan` | 1 | 1 | — | Archived after `.aegis` state-directory exclusions and their regression tests were confirmed in main; exact head retained under `archive/aegis-state-dir-self-scan-20260925`. |
| `platform-handoff/aegis-w1-01` | 1 | 0 | — | Retired after rule-level review: its six regex candidates could not establish the claimed missing authorization, reasoning disclosure, token-budget defect, or safe process teardown. Exact head retained under `archive/aegis-ai-runtime-rules-retired-20261214`; the local and GitForge topic refs were removed. |
| `platform-handoff/aegis-w2-02` | 1 | 0 | #41 closed | Archived after confirming the adapter behavior and integration suite are present in the substantially expanded current implementation; exact head retained under `archive/aegis-control-center-w2-02-20261214`. |
| `platform-handoff/aegis-w2-03` | 22 | 0 | #42 merged | Archived as historical W2-03 release/integration documentation after verifying the merged pre-pipeline implementation and current integration guidance; exact head retained under `archive/aegis-control-center-w2-03-20261214`. |
| `release/v0.2.3` | 0 | 1 | — | Removed after preserving commit `cbcba0f` under `archive/aegis-release-v0.2.3-20260831`; no version release tag was created. |
| `wip/test-count-gate` | 2 | 1 | — | Archived after confirming the count gate landed in #214 and current gate-parity checking evolved beyond this branch; exact head retained under `archive/aegis-test-count-gate-20261123-20261214`. |

## Current closeout — 2026-12-14 after PR #292

- Aegis PR #292 merged as `d888d69` after all 25 applicable checks passed,
  including the three-platform test matrix, CodeQL, coverage, the Aegis scan,
  and link validation. It fixes the changed-file workflow's directory-mode
  invocation, records per-file read/decode failures as incomplete receipts,
  aligns the recorded cross-platform test counts, and replaces the flaky
  PromptGuard reference with OWASP's maintained guidance.
- The temporary PR worktree and local topic branch were removed. The exact
  pre-squash head is retained under local annotated tag
  `archive/aegis-pr292-changed-file-scan-20261214`.
- The three PR #175 follow-up refs were archived and removed after confirming
  their changed-file invocation and incomplete-receipt fixes are covered by
  PR #292, and their identity-inventory deletion is already present in main.
  Their exact heads are retained under the `archive/aegis-pr175-*` tags.
- There are 28 active local non-main branches; `git cherry origin/main`
  reports at least one patch-unique commit on each. Nine long-lived
  worktrees, including `main`, are clean. Temporary PR worktrees are excluded.
- The remaining branch-family review is still open. Group the 28 unique refs
  by feature family, compare behavior and tests with current `main`, and
  record a specific port, archive, or retirement decision. Do not prune a
  checkout or branch solely because it is old or its remote ref is gone.

## Branch review update — 2026-12-14

- The benchmark trend family review found one uncovered failure path: the
  summary parser treated grep errors the same as its normal no-match status.
  The fix and regression case are submitted in the current PR; the old
  closed-PR branch is retained under its archive tag. Its stable AI citation
  links were verified in main.
- The JUnit output and `.aegis` state-directory branches were verified against
  current source and regression tests, then archived under their exact-head
  tags. These features were already integrated; no code was replayed.
- After those dispositions, 25 historical local non-main branches remain
  beyond the active PR branch. Each has at least one patch-unique commit;
  the next pass remains a feature-family review rather than age-based pruning.

## Current closeout — after PR #294

- PR #294 merged as `15355a3` after all 25 applicable checks passed. The
  benchmark trend reporter now distinguishes a parser execution error from
  grep's normal no-match status; the contract suite covers both. The
  HITRUST reference now points to its verified framework overview page.
- Its temporary worktree and local branch were removed after preserving the
  exact source head under `archive/aegis-pr294-bench-trend-fix-20261214`.
  The old benchmark branch was archived after its remaining parser fix and
  citation updates were confirmed in main.
- There are 25 active local non-main branches, each with at least one
  patch-unique commit. All nine long-lived worktrees, including `main`, are
  clean; no Aegis PR is open. The historical feature-family review remains
  open. Harness PR #32 remains blocked on its required GitForge receipt.

## Re-audit refresh — 2026-12-14 (after PR #295)

- Rechecked the live checkout before relying on the earlier counts. `main`
  remains clean and synced at `fc69039`; the only Aegis PR in progress is
  #296, which hardens gate-parity detection for workflow commands replaced
  under an unchanged step name. Its targeted 32-test Python suite and local
  gate-parity comparison passed; hosted checks were still running at this
  snapshot.
- Six clean historical branches were reviewed and removed after recording
  their exact heads in local annotated `archive/` tags: pattern-scope,
  qualification, unpromoted parity, stale-layout strict-clippy, the
  superseded Lean/structural plan, and the superseded test-count gate. The
  per-branch table records the specific evidence and tag name for each.
- Three worktrees are registered at this snapshot: clean `main`, the clean
  #296 PR worktree, and `/var/tmp/ae-e4` on `perf/single-pass-attribution`.
  The last checkout is clean at the same `fc69039` commit and has no changes;
  it appeared during this re-audit, so it was left untouched pending an
  attributable owner or work diff.
- Nineteen historical local non-main branches remain outside those two
  active work branches. `git cherry origin/main` reports at least one
  patch-unique commit on each; this is an inventory signal, not proof that
  every change is still wanted. Continue feature-family review and do not
  delete them on age or ancestry alone.
- The `codex/aegis-doc-env-context-20261016` branch contains a substantive
  unmerged path-evidence design for `env-file-in-git`: the current content
  rule can flag prose mentions and miss a real candidate file. The old
  implementation does not cherry-pick cleanly onto current scanner APIs
  (path classes, richer scan statistics, and staged-scan accounting have
  since evolved). Preserve it; re-author and test the feature against current
  seams before promotion. Its handoff documents the required mode-specific
  evidence and acceptance cases.
- Harness PR #32 remains external and open with successful GitHub checks but
  no same-commit GitForge receipt; `gitforge auth --status` still reports no
  token. Aegis changes do not resolve that blocker.

## Closeout refresh — after PR #296

- PR #296 squash-merged as `d4e2df0` after all 23 required checks passed.
  The gate-parity regression now detects both a script-backed gate replaced
  under the same display name and a shell-only gate whose command changed.
  Its 32 focused Python tests, local gate-parity comparison, and hosted checks
  passed.
- The exact pre-squash head is retained under local annotated tag
  `archive/aegis-gate-parity-pr296-20261214`. Its clean temporary worktree
  and local branch were removed after the merge.
- PR #297 carries this audit refresh. The `perf/single-pass-attribution`
  worktree remains untouched and clean at `fc69039`, now one commit behind
  `main`; it had no diff or identifiable owner when rechecked.
- Five more fail-closed/SARIF branch heads were reviewed and archived after
  matching their behavior to current source, tests, and merged PRs #167, #175,
  #179, #180, and #219. The number of unreconciled historical local branches
  is now 14; each still has a patch-unique commit by `git cherry`, so the
  remaining refs require individual review.
- The daemon/MCP config and discovery families were then verified against
  PR #199 and the Phase 15 wire-conformance suites and archived. Twelve
  historical local branches remain outside the current audit PR and the
  untouched `perf/single-pass-attribution` checkout.
- The release path-remap branch was verified against PR #205, the current
  remap implementation, its stdlib contract test, and the current Gate policy
  job, then archived. Eleven historical local branches remain for review.
- The Dockerfile precision branch was verified against PRs #113/#114, the
  current rule extension scope, and the liveness regression, then archived.
  Ten historical local branches remained for review.
- The pattern-count correction branch was then archived after confirming
  its 677/35 figures are superseded by the current catalog and the
  `doc_count_drift` gate. Its exact head is retained under
  `archive/aegis-pattern-count-source-correction-20261016-20261214`; nine
  historical local branches remain for review.
- The remaining Atheon handoff, main-reconcile, SARIF handoff/P0, and Control
  Center W2 branches were checked against current documentation, merged PRs,
  and source/tests. Their exact heads are preserved under the archive tags
  listed in the table; two historical local branches remain for review.

### Closeout refresh — after PR #298 review (2026-12-14)

- PR #298 merged as `a1aa652` with 23 of 23 required checks green. It
  implements the path-evidence behavior and regression coverage proposed by
  `codex/aegis-doc-env-context-20261016`; that branch is superseded, not
  replayed. Its exact head is retained under the local annotated archive tag
  `archive/aegis-env-context-pr298-superseded-20261214`.
- The `platform-handoff/aegis-w1-01` candidates were reviewed individually.
  `anonymous-router-bind` spans up to 2,000 source characters but cannot
  prove an authorization check is absent; the curl probe likewise cannot
  establish how the server authenticates. `reasoning_content` may be a
  legitimate typed field, and current vLLM documentation exposes reasoning
  content as a supported response surface. A fixed `max_tokens < 30` limit
  has no general defect meaning. `process_group(0)` intentionally places a
  child in a new process group, while `pkill -f` is a broad command-line
  match but its usage alone does not prove harmful behavior. These are
  review leads, not sound general-purpose findings; no rule was promoted.
- The proposal's source audit reference was not present in the repository,
  and its tests used direct regex checks rather than the shipped registry,
  generated liveness examples, and per-rule corpus gates. Its exact commit is
  retained under `archive/aegis-ai-runtime-rules-retired-20261214`; the local
  branch and GitForge topic ref were removed after recording this
  disposition. Research references: [procps `pkill(1)`](https://man7.org/linux/man-pages/man1/pkill.1.html),
  [Tokio `Command::process_group`](https://docs.rs/tokio/latest/tokio/process/struct.Command.html),
  and [vLLM reasoning outputs](https://github.com/vllm-project/vllm/blob/v0.31.0/docs/features/reasoning_outputs.md).
- The root checkout is clean `main` at `a1aa652`. Before opening this audit
  PR, no Aegis PR was open. The registered worktrees are root `main`, this
  audit PR, and the unrelated clean `perf/single-pass-attribution` checkout,
  which remains untouched.
- The historical branch review is not fully closed: remaining unique refs
  still require their feature-family dispositions. Harness PR #32 also
  requires an explicit external disposition: its owner closed it unmerged on
  2026-12-14 and deleted the head ref. Its GitHub checks were green, but the
  required same-commit GitForge receipt was unavailable. Do not claim it was
  merged; recovering or reopening that change is outside this Aegis PR.

### Closeout refresh — after PR #301 (2026-12-14)

- PR #301 merged as `dff8731` after all 25 applicable checks passed, including
  the three-platform test matrix, workspace Clippy, coverage, CodeQL, links,
  dependency policy, and gate policy. It ports only the Control Center
  `aegis adapter scan` CLI surface onto current APIs, enforces the 10 MiB
  content limit in the core adapter and bounded file reader, and documents
  the existing fail-closed outcome contract.
- The original combined topic head `6bd5fc4` is preserved under the local
  annotated tag `archive/aegis-control-center-adapter-cli-retained-20261214`.
  PR #301's pre-squash head `e529b5f` is preserved under
  `archive/aegis-control-center-adapter-cli-pr301-20261214`. The remote
  `codex/control-center-adapter-cli` ref and the merged feature worktree and
  local branch were removed after the review.
- After cleanup, the only active local/remote branches are `main` and the
  protected `release/v0.1.3` ref (plus the GitForge `main` tracking ref).
  There were no open Aegis PRs before this documentation closeout. The
  historical unique-ref review is complete for the refs in this inventory;
  future topic refs still require the same evidence-based disposition.
- Harness PR #32 remains closed unmerged by its owner. Its GitHub checks
  passed, but no same-commit GitForge receipt was available, so it is an
  external owner decision and is not part of Aegis's completed work.

## Closeout refresh — 2026-12-17 (after PR #315)

- Five topic refs accumulated after the PR #301 closeout above
  (`version/bump-v0.6.7` PR #310 closed, `version/bump-v0.6.7-current-main`
  PR #312 closed, `version/bump-v0.6.7-main2` PR #313 merged,
  `fix/magic-number-css-hex-304` PR #308 merged,
  `fix/github-release-cross-toolchain` PR #314 merged) plus the merged
  PR #309/#311 docs heads. Each exact head is preserved under a pushed
  annotated tag: `archive/aegis-pr310-version-bump-20261217`,
  `archive/aegis-pr312-version-bump-20261217`,
  `archive/aegis-pr313-version-bump-20261217`,
  `archive/aegis-pr308-magic-number-css-hex-20261217`,
  `archive/aegis-pr314-release-toolchain-20261217`,
  `archive/aegis-pr309-handoff-20261217`,
  `archive/aegis-pr311-handoff-wording-20261217`. Unlike the earlier
  local-only archive tags, these were pushed to origin.
- Their worktrees (`bump-v0-6-7*`, `fix-magic-number-css-hex-304`,
  `/var/tmp/aegis-release-toolchain`) were clean and removed; the
  local branches and the two remaining remote version refs were
  deleted. Remaining refs: local `main`; remote `main` and protected
  `release/v0.1.3`. No Aegis PRs are open after PR #315 merged as
  `fe71aae` (25 checks green).
- The unregistered nested clone at `.worktrees/firecraft-marketing-refresh/`
  (dirty FireCraft marketing-site files, not in `git worktree list`)
  was left untouched; it is external work preserved byte-for-byte,
  not an Aegis topic worktree.
