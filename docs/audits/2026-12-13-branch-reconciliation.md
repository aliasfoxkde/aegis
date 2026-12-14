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
| `chore/release-remap-path-prefix` | 2 | 0 | — | Preserve; unique work not mapped to a PR. |
| `codex/aegis-atheon-parity-handoff-20261011` | 3 | 0 | #168 merged | Preserve; branch head has unique commits after merged PR history. |
| `codex/aegis-diff-attribution-20261005` | 1 | 0 | — | Removed; its commit is an ancestor of PR #169 and was superseded by merged PR #179; preserved by the archive tag. |
| `codex/aegis-diff-scan-accounting-20261016` | 13 | 0 | — | Preserve; unique work not mapped to a PR. |
| `codex/aegis-doc-env-context-20261016` | 2 | 0 | — | Preserve; unique work not mapped to a PR. |
| `codex/aegis-fail-closed-20261005` | 7 | 0 | — | Removed; its head is an ancestor of PR #169 and was superseded by merged PR #179; preserved by the archive tag. |
| `codex/aegis-fail-closed-fixes-20261016` | 15 | 0 | — | Preserve; unique work not mapped to a PR. |
| `codex/aegis-fail-closed-main-20261016` | 7 | 0 | #180 merged | Preserve; branch head has unique commits beyond merged history. |
| `codex/aegis-main-reconcile-20261017` | 1 | 0 | — | Preserve; unique work not mapped to a PR. |
| `codex/aegis-pattern-count-source-correction-20261016` | 2 | 0 | — | Preserve; unique work not mapped to a PR. |
| `codex/aegis-pattern-scope-20261007` | 17 | 0 | #166 merged | Preserve; branch head has unique commits after merged PR history. |
| `codex/aegis-pr175-incomplete-scan-gate-fix-20261012` | 1 | 1 | — | Archived after PR #292 incorporated the changed-file invocation; exact head retained under `archive/aegis-pr175-changed-file-gate-20261012`. |
| `codex/aegis-pr175-inventory-redaction-20261012` | 1 | 1 | — | Archived; its inventory deletion was already present in current `main`; exact head retained under `archive/aegis-pr175-identity-redaction-20261012`. |
| `codex/aegis-pr175-prereceipt-fail-closed-20261012` | 2 | 1 | — | Archived after PR #292 incorporated the per-file incomplete receipt behavior; exact head retained under `archive/aegis-pr175-prereceipt-fix-20261012`. |
| `codex/aegis-precision-20260914` | 3 | 0 | #120 closed | Preserve; unique content remains despite closed PR. |
| `codex/aegis-qualification-20260919` | 2 | 0 | — | Preserve; unique work not mapped to a PR. |
| `codex/aegis-sarif-handoff-fixes-20261120` | 3 | 0 | — | Preserve; unique work not mapped to a PR. |
| `codex/aegis-sarif-p0-fixtures-20261011` | 2 | 0 | — | Preserve; unique work not mapped to a PR. |
| `codex/aegis-sarif-stale-report-20261016` | 14 | 0 | — | Preserve; unique work not mapped to a PR. |
| `codex/aegis-scan-hardening-mainline-20261011` | 9 | 0 | #169 closed | Removed; PR #179 explicitly superseded this exact PR head; preserved by the archive tag. |
| `codex/aegis-shared-parity-20260919` | 1 | 0 | — | Preserve; unique work not mapped to a PR. |
| `codex/aegis-staged-scan-hardening-20261016` | 14 | 0 | — | Preserve; unique work not mapped to a PR. |
| `codex/aegis-strict-clippy-20260910` | 1 | 1 | — | Preserve; one unique commit plus equivalent history. |
| `codex/benchmark-failure-propagation-20261120` | 2 | 0 | #209 closed | Archived after its benchmark parser fix was ported and citation updates were confirmed in main; exact head retained under `archive/aegis-benchmark-failure-propagation-20261120`. |
| `codex/junit-output-20261009` | 1 | 0 | — | Archived after JUnit output and its integration tests were confirmed in main; exact head retained under `archive/aegis-junit-output-20261009`. |
| `codex/pa-handoff-aegis-sarif-20261011` | 1 | 0 | #174 merged | Preserve; branch head has unique commits after merged PR history. |
| `docs/lean-inspired-fast-verification-plan-20261202` | 5 | 0 | — | Preserve; unique documentation work not mapped to a PR. |
| `feat/daemon-config-effective` | 4 | 0 | #198 closed | Preserve; unique content remains despite closed PR. |
| `feat/mcp-discovery` | 1 | 1 | #130 merged | Preserve; one unique follow-up commit remains. |
| `fix/state-dir-self-scan` | 1 | 1 | — | Archived after `.aegis` state-directory exclusions and their regression tests were confirmed in main; exact head retained under `archive/aegis-state-dir-self-scan-20260925`. |
| `platform-handoff/aegis-w1-01` | 1 | 0 | — | Preserve; unique work not mapped to a PR. |
| `platform-handoff/aegis-w2-02` | 1 | 0 | #41 closed | Preserve; unique content remains despite closed PR. |
| `platform-handoff/aegis-w2-03` | 22 | 0 | #42 merged | Preserve; branch head has unique commits after merged PR history. |
| `release/v0.2.3` | 0 | 1 | — | Removed after preserving commit `cbcba0f` under `archive/aegis-release-v0.2.3-20260831`; no version release tag was created. |
| `wip/test-count-gate` | 2 | 1 | — | Preserve; two unique commits remain alongside equivalent history. |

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
