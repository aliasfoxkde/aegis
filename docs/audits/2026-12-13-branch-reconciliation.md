# Aegis branch reconciliation — 2026-12-13 (refreshed 2026-12-14)

This snapshot compares every local branch except `main` with
`origin/main` at `0e4ceb4716ade535de49420cde762049c0b92463`. `git cherry`
identifies patch-equivalent commits (`=`) and patch-unique commits (`+`); it
does not prove that a unique change is still wanted or safe to replay. No
branch with unique commits is deleted on ancestry or age alone.

## Summary

- 35 non-main local branch refs were inspected before cleanup: 34 had at
  least one patch-unique commit; `release/v0.2.3` had one patch-equivalent
  commit and no unique commit. That release branch was removed after its
  commit was preserved under the annotated local tag
  `archive/aegis-release-v0.2.3-20260831`.
- Merged PRs do not make their branch heads disposable when later unique
  commits remain. This applies to PRs #130, #166, #168, #174, #180, and #42.
- Branches for closed, unmerged PRs #41, #120, #169, #198, and #209 retain
  unique content. Preserve them until the content is individually reviewed
  and either ported or explicitly retired.
- All 11 registered worktrees are now clean: six topic worktrees, three
  detached checkouts, the clean historical release checkout, and `main`.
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
| `codex/aegis-diff-attribution-20261005` | 1 | 0 | — | Preserve; unique work not mapped to a PR. |
| `codex/aegis-diff-scan-accounting-20261016` | 13 | 0 | — | Preserve; unique work not mapped to a PR. |
| `codex/aegis-doc-env-context-20261016` | 2 | 0 | — | Preserve; unique work not mapped to a PR. |
| `codex/aegis-fail-closed-20261005` | 7 | 0 | — | Preserve; unique work not mapped to a PR. |
| `codex/aegis-fail-closed-fixes-20261016` | 15 | 0 | — | Preserve; unique work not mapped to a PR. |
| `codex/aegis-fail-closed-main-20261016` | 7 | 0 | #180 merged | Preserve; branch head has unique commits beyond merged history. |
| `codex/aegis-main-reconcile-20261017` | 1 | 0 | — | Preserve; unique work not mapped to a PR. |
| `codex/aegis-pattern-count-source-correction-20261016` | 2 | 0 | — | Preserve; unique work not mapped to a PR. |
| `codex/aegis-pattern-scope-20261007` | 17 | 0 | #166 merged | Preserve; branch head has unique commits after merged PR history. |
| `codex/aegis-pr175-incomplete-scan-gate-fix-20261012` | 1 | 1 | — | Preserve; one commit is equivalent, one unique. |
| `codex/aegis-pr175-inventory-redaction-20261012` | 1 | 1 | — | Preserve; one commit is equivalent, one unique. |
| `codex/aegis-pr175-prereceipt-fail-closed-20261012` | 2 | 1 | — | Preserve; two commits are unique, one equivalent. |
| `codex/aegis-precision-20260914` | 3 | 0 | #120 closed | Preserve; unique content remains despite closed PR. |
| `codex/aegis-qualification-20260919` | 2 | 0 | — | Preserve; unique work not mapped to a PR. |
| `codex/aegis-sarif-handoff-fixes-20261120` | 3 | 0 | — | Preserve; unique work not mapped to a PR. |
| `codex/aegis-sarif-p0-fixtures-20261011` | 2 | 0 | — | Preserve; unique work not mapped to a PR. |
| `codex/aegis-sarif-stale-report-20261016` | 14 | 0 | — | Preserve; unique work not mapped to a PR. |
| `codex/aegis-scan-hardening-mainline-20261011` | 9 | 0 | #169 closed | Preserve; unique content remains despite closed PR. |
| `codex/aegis-shared-parity-20260919` | 1 | 0 | — | Preserve; unique work not mapped to a PR. |
| `codex/aegis-staged-scan-hardening-20261016` | 14 | 0 | — | Preserve; unique work not mapped to a PR. |
| `codex/aegis-strict-clippy-20260910` | 1 | 1 | — | Preserve; one unique commit plus equivalent history. |
| `codex/benchmark-failure-propagation-20261120` | 2 | 0 | #209 closed | Preserve; unique content remains despite closed PR. |
| `codex/junit-output-20261009` | 1 | 0 | — | Preserve; unique work not mapped to a PR. |
| `codex/pa-handoff-aegis-sarif-20261011` | 1 | 0 | #174 merged | Preserve; branch head has unique commits after merged PR history. |
| `docs/lean-inspired-fast-verification-plan-20261202` | 5 | 0 | — | Preserve; unique documentation work not mapped to a PR. |
| `feat/daemon-config-effective` | 4 | 0 | #198 closed | Preserve; unique content remains despite closed PR. |
| `feat/mcp-discovery` | 1 | 1 | #130 merged | Preserve; one unique follow-up commit remains. |
| `fix/state-dir-self-scan` | 1 | 1 | — | Preserve; one unique follow-up commit remains. |
| `platform-handoff/aegis-w1-01` | 1 | 0 | — | Preserve; unique work not mapped to a PR. |
| `platform-handoff/aegis-w2-02` | 1 | 0 | #41 closed | Preserve; unique content remains despite closed PR. |
| `platform-handoff/aegis-w2-03` | 22 | 0 | #42 merged | Preserve; branch head has unique commits after merged PR history. |
| `wip/test-count-gate` | 2 | 1 | — | Preserve; two unique commits remain alongside equivalent history. |

## Next cleanup pass

After removing the patch-equivalent release branch, 34 non-main branch refs
remain and each has patch-unique history. The table's preservation decisions
do not replace content review. The next pass should group branches by feature
family, compare their unique patches with current `main`, and then record a
specific port, archive, or retirement decision. All registered worktrees are
clean; do not bulk-delete branches or prune checkouts solely based on age.
