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
| 3 | Per-rule corpus evidence (#231) | Complete: [PR #238](https://github.com/aliasfoxkde/aegis/pull/238), merge `c0725d1` | Generated report covers all 677 enabled rules with liveness-example presence, distinct positive/negative fixture counts, TP/FP and precision sample status, explicit exemptions/unknowns, and AI-category co-fires. Freshness and corpus gates passed on Linux, macOS, and Windows; strict Clippy, coverage, CodeQL, security scans, and link checks passed. |
| 4 | DevOps/Kubernetes candidate validation (#232) | First slice complete: [PR #239](https://github.com/aliasfoxkde/aegis/pull/239), merge `2158ee6`; broader issue remains open | `hostnetwork`/`hostpid` now match their PodSpec fields only in `.yaml`/`.yml`, reference the Kubernetes Pod Security Standards, and have vulnerable and negative fixtures. High severity reflects node network/process namespace sharing and the standard's hardening baseline. `k8s-missing-capability-drop` matched every `securityContext` and could not prove the absence of a nested `capabilities.drop` field; it was removed and pinned as a regression until structural YAML analysis is available. Workflow permissions, expression flows, and other IaC candidates remain open pending evidence. |
| 5 | MCP compatibility (#233) | Handshake support merged in PR #240 (`7fd203a`); stateless `2026-07-28` implementation is in review | Publish and fixture-test the dual-era matrix: handshake negotiation, modern discovery, required request metadata, modern response envelopes, and `-32022` counter-offers. |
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
- No new detector categories were added. Phase 4 corrects the scope of the
  existing host namespace rules and pins the behavior with realistic fixtures;
  further candidates remain gated on duplicate review and corpus evidence.
- The active ruleset requires zero approving reviews. It still protects main
  with required PRs, linear history, no bypass actors, and 22 status checks.
- MCP compatibility has two protocol eras. PR #240 added the latest
  handshake-era revision; the current implementation adds the modern
  per-request protocol behind transport-level validation and wire fixtures.
  Keep issue #233 open until CI and review pass and the published matrix is
  verified against the official specification.

## Validation record

PR #235 validation: `python3 scripts/test_release_workflow.py`,
`python3 scripts/test_fuzz_workflow.py`, `actionlint`, `shellcheck scripts/*.sh`,
and `git diff --check` passed locally. Hosted CI passed all required jobs,
including the three-platform test matrix and coverage. Main merge commit:
`85adb55968923142323f623a6f612fee6d64ebf7`.
