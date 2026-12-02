# Aegis audit implementation follow-up — 2026-12-01

This note supersedes stale “next” statements in the 2026-12-01 DevOps/SDLC
audit and converts its recommendations into current phases. It is updated as
changes land; repository facts are checked against the current main branch and
GitHub settings.

## Completed in this phase

### Workflow input handling

- The manual release workflow now passes `inputs.tag` through `RELEASE_TAG`
  and validates the exact `vX.Y.Z` shape before calling the release build.
  Build and publish commands quote the environment variable; the expression
  is not inserted into generated shell source.
- The fuzz workflow passes the requested duration through
  `SECONDS_PER_TARGET`, validates an integer from 1 through 600, and uses the
  quoted variable for all four targets.
- Regression tests cover the release tag boundary and fuzz duration contract;
  the required Gate policy job runs the release regression test.
- PR #235 merged as `85adb55`. All required checks passed: Linux, macOS, and
  Windows tests; coverage; CodeQL; Gate policy; build; and Aegis security
  checks. Hosted Gate policy passed the release/fuzz regression tests and
  actionlint/ShellCheck.

### Policy and planning documentation

- `AGENTS.md` now identifies the 97% project / 90% patch scripts as the
  authoritative CI coverage gates. `codecov.yml` remains reporting
  configuration.
- Phase 18 in `docs/PLAN.md` is labeled historical/completed rather than
  leaving already-landed work in the active queue.
- The prior audit's “no workflow/shell lint” and “no fast check” findings
  were already resolved by PR #226. Do not reopen them. The remaining workflow
  gap was contextual handling of dispatch inputs, addressed in PR #235.

### GitHub merge policy

The `Safeguards` ruleset and repository settings now allow squash merges only,
matching `AGENTS.md`. The ruleset still requires PRs, linear history, and all
22 required status contexts, with no bypass actors. It requires zero approving
reviews; this audit records that live setting and makes no claim that review
approval is required.

## Current phased work ledger

| Phase | Work | State | Evidence / exit criteria |
|---|---|---|---|
| 1 | Workflow dispatch input safety | Complete: PR #235, merge `85adb55` | Release tag and fuzz duration are environment data, validated, regression-tested, and passed actionlint plus required CI on all three OSes. |
| 2 | Audit and plan freshness | Complete: PR #235, merge `85adb55` | Resolved actionlint/fast-check work is closed; historical Phase 18 is closed; coverage claims match CI scripts. |
| 3 | Per-rule corpus evidence (#231) | Implemented in [PR #238](https://github.com/aliasfoxkde/aegis/pull/238); hosted CI pending | Generated 677-rule report includes liveness-example presence, positive/negative fixture counts, TP/FP and precision sample status, explicit exemptions/unknowns, and AI-category co-fires; corpus test rejects stale output. Targeted corpus tests and Clippy pass locally. |
| 4 | DevOps/Kubernetes candidate validation (#232) | Open | Each candidate has reviewed duplicates, parser fit, positive and negative fixtures, remediation, severity rationale, and false-positive evidence before any new detector ships. |
| 5 | MCP compatibility (#233) | Open | Publish tested protocol matrix; validate the legacy handshake behavior; separately design and fixture-test 2026 stateless lifecycle before claiming support. |
| 6 | Ruleset and coverage integration | Squash-only merge methods enforced; coverage report verification open in [#236](https://github.com/aliasfoxkde/aegis/issues/236) | Repo settings and active ruleset allow squash only. Determine whether native GitHub coverage evaluates; preserve the required CI 97%/90% floors. |
| 7 | Cross-surface acceptance testing | Deferred | Adopt Gherkin only if a concrete CLI/MCP/daemon scenario is materially clearer and maintainable as executable acceptance coverage. |

## Known risks and decisions

- The release workflow still has workflow-level `contents: write` because
  build and publish currently share one job. This phase closes shell injection
  and validates the input; a follow-up may split jobs and permissions if the
  artifact transfer can preserve the release script's verification contract.
- `workflow_dispatch` access is restricted to repository collaborators with
  appropriate permissions, which lowers exposure but does not make unsafe
  shell interpolation acceptable.
- No detector scope or severity was changed. Issues #231 and #232 require
  corpus evidence before pattern additions.
- The active ruleset requires zero approving reviews. It still protects main
  with required PRs, linear history, no bypass actors, and 22 status checks.
- No protocol version is claimed or changed for MCP. Issue #233 owns that
  compatibility work.

## Validation record

PR #235 validation: `python3 scripts/test_release_workflow.py`,
`python3 scripts/test_fuzz_workflow.py`, `actionlint`, `shellcheck scripts/*.sh`,
and `git diff --check` passed locally. Hosted CI passed all required jobs,
including the three-platform test matrix and coverage. Main merge commit:
`85adb55968923142323f623a6f612fee6d64ebf7`.
