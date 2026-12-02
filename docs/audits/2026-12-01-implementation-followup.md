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
| 4 | DevOps/Kubernetes candidate validation (#232) | In progress: host namespace corrections merged in [PR #239](https://github.com/aliasfoxkde/aegis/pull/239), `hostPath` detector merged in [PR #244](https://github.com/aliasfoxkde/aegis/pull/244), `write-all` detector merged in [PR #245](https://github.com/aliasfoxkde/aegis/pull/245); seccomp `Unconfined` detection merged in [PR #246](https://github.com/aliasfoxkde/aegis/pull/246); this branch adds mutable GitHub Actions ref detection | `hostnetwork`/`hostpid` match PodSpec fields only in `.yaml`/`.yml`; `k8s-hostpath-volume` detects the direct `hostPath` key; `k8s-seccomp-unconfined` requires the `seccompProfile` key paired with `type: Unconfined` in block or flow form. Each selected rule has positive/negative corpus fixtures and liveness. Kubernetes warns hostPath can expose node files and privileged APIs, forbids it in Baseline/Restricted Pod Security Standards, and prohibits explicit `Unconfined` in Restricted. GitHub's `permissions: write-all` grants write access across all token scopes. High severity reflects broad token authority, potential node filesystem access, and disabled syscall filtering. `github-actions-mutable-ref` flags visible branch/tag selectors while excluding local actions, Docker actions, and full SHA pins. Each selected rule has positive/negative corpus fixtures and liveness. These lexical checks do not validate the full PodSpec, effective cluster policy, or whether SHA-shaped values are trustworthy. `k8s-missing-capability-drop` was removed because a regex cannot prove a nested field is absent. Terraform S3 public access/encryption candidates are already covered by `s3-public-access`, `tf-s3-unencrypted`, `unencrypted-storage`, and CloudFormation rules. Broad IAM, expression-to-shell flow, `pull_request_target` trust boundaries, and other relationship-dependent candidates remain deferred pending structural/context-aware evidence. |
| 5 | MCP compatibility (#233) | Complete: [PR #240](https://github.com/aliasfoxkde/aegis/pull/240) added the `2025-11-25` handshake; [PR #241](https://github.com/aliasfoxkde/aegis/pull/241), merge `2808f9c`, added stateless `2026-07-28` support | Wire fixtures cover each handshake version, legacy counter-offers, modern discovery and server identity, required per-request metadata, modern result envelopes, malformed handshakes, and `-32022` unsupported-version responses. Format, Clippy, build, rustdoc, MSRV, CodeQL, coverage, security and dependency checks, links, and all three OS test lanes passed. |
| 6 | Ruleset and coverage integration (#236) | Complete: verified `Safeguards` ruleset `20411250`; removed its unevaluated `code_coverage` rule on 2026-12-02 | The coverage job emits LCOV and uploads only to Codecov with failures non-blocking; no `CODECOV_TOKEN` is configured and no GitHub coverage upload exists. PR check-runs expose only the CI `Coverage` job, not GitHub Code Quality coverage. The native rule's documented prerequisites are therefore unmet. Removed the misleading rule; the independent 97% project and 90% patch CI floors remain enforced. |
| 7 | Cross-surface acceptance testing | Deferred | Adopt Gherkin only if a concrete CLI/MCP/daemon scenario is materially clearer and maintainable as executable acceptance coverage. |

## Known risks and decisions

- The release workflow still has workflow-level `contents: write` because
  build and publish currently share one job. This phase closes shell injection
  and validates the input; a follow-up may split jobs and permissions if the
  artifact transfer can preserve the release script's verification contract.
- `workflow_dispatch` access is restricted to repository collaborators with
  appropriate permissions, which lowers exposure but does not make unsafe
  shell interpolation acceptable.
- Phase 4 selects direct configuration signals with bounded regex scope:
  `hostPath` is a Kubernetes volume key, `seccompProfile: Unconfined` disables
  syscall filtering, and `permissions: write-all` grants broad GitHub Actions
  token authority. `hostPath` can be required for node integrations, so
  remediation is conditional and does not claim exploitability. Terraform S3
  exposure/encryption already has existing rules. More complex candidates
  remain gated on parser support, duplicate review, and corpus evidence.
  GitHub documents the scope of `write-all` and recommends minimum access
  ([workflow permissions](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#permissions));
  Kubernetes documents `Unconfined` and the Restricted Pod Security Standard
  ([seccomp](https://kubernetes.io/docs/concepts/security/pod-security-standards/#seccomp)).
- The active ruleset requires zero approving reviews. It still protects main
  with required PRs, linear history, no bypass actors, and 22 status checks.
- MCP compatibility has two protocol eras. PR #241 implements both the
  handshake lifecycle through `2025-11-25` and stateless per-request
  `2026-07-28` metadata, discovery, response envelopes, and version errors.
  The [MCP versioning rules](https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning)
  and [discovery contract](https://modelcontextprotocol.io/specification/2026-07-28/server/discover)
  informed the compatibility matrix and fixtures.
- The GitHub `code_coverage` ruleset rule was not backed by a GitHub coverage
  upload and did not represent an enforced gate. It was removed after checking
  the live ruleset and recent PR check-runs; CI's project and patch floors
  remain the enforcement source. GitHub documents that the rule requires Code
  Quality and uploaded coverage, and does not wait for upload completion:
  [coverage rule](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets),
  [coverage setup](https://docs.github.com/en/code-security/how-tos/maintain-quality-code/set-up-code-coverage).

## Validation record

PR #235 validation: `python3 scripts/test_release_workflow.py`,
`python3 scripts/test_fuzz_workflow.py`, `actionlint`, `shellcheck scripts/*.sh`,
and `git diff --check` passed locally. Hosted CI passed all required jobs,
including the three-platform test matrix and coverage. Main merge commit:
`85adb55968923142323f623a6f612fee6d64ebf7`.

PR #241 validation: hosted CI passed the full Linux, macOS, and Windows test
matrix, coverage, strict Clippy, build, rustdoc, MSRV 1.88, CodeQL, security
scans, dependency policy, Gate policy, WASM, and link checks. The wire suite
replayed modern discovery, metadata validation, result decoration, and
unsupported-version behavior alongside the existing legacy lifecycle.
Squash merge: `2808f9c3e5294b10c44d40b99cbac50f0d3df11e`.

Coverage ruleset verification: on 2026-12-02, repository API returned active
`Safeguards` ruleset `20411250` with `code_coverage` configured at minimum
70% and maximum drop 10 points. The CI workflow had no GitHub coverage
uploader or `code-quality: write` permission; repository Actions secrets
contained no `CODECOV_TOKEN`; the sampled PR check-runs included the Actions
`Coverage` job only. GitHub's documented uploader and Code Quality
prerequisites were not met. The rule was removed through the ruleset API;
read-back confirmed the remaining pull request, CodeQL, code quality, required
status, and other rules stayed active. `scripts/coverage-floor.sh` (97%) and
`scripts/patch-coverage-floor.py` (90%) remain unchanged.

Kubernetes hostPath slice: `generate_docs` refreshed the catalog and category
page; `corpus_evidence_report_is_current` refreshed the per-rule evidence
table. `cargo test -p aegis-core --test corpus_precision_recall --test
pattern_liveness` passed (8 tests, including corpus thresholds, negative
silence, and all enabled-rule examples), and `cargo fmt --all -- --check`
passed locally. Full hosted PR gates remain the merge requirement.

GitHub Actions permissions slice: the exact `permissions: write-all` rule is
YAML-scoped; the evidence corpus records one positive and one negative
observation. The generated catalog and evidence report were refreshed.
`cargo test -p aegis-patterns --test doc_count_drift --test registry_hygiene
-p aegis-core --test corpus_precision_recall --test pattern_liveness` passed
(23 tests), as did `cargo fmt --all -- --check`. The count-drift gate also
exposed and corrected stale 677-count claims across maintained project docs;
those counts now reflect 678 rules and 147 high-severity rules. The first PR
run's Ubuntu and macOS lanes failed only on those stale count claims; the
updated run passed those lanes, and the remaining platform lane passed too.

Kubernetes seccomp slice: `k8s-seccomp-unconfined` detects `Unconfined` in
block and flow `seccompProfile` forms; the positive fixture also labels the
generic Pod/security-context findings, while the negative fixture uses
`RuntimeDefault` and only mentions the unsafe form in a comment. The generated
catalog and corpus evidence now report 679 rules, 148 high severity, one
positive, and one negative observation for this rule. The same 23-test
corpus/liveness/count/docs suite passed, as did `cargo fmt --all -- --check`.
Full hosted PR gates remain the merge requirement.


GitHub Actions mutable-ref slice: `github-actions-mutable-ref` flags `uses:`
selectors containing a non-hex letter or ref separator, while preserving
full 40-hex SHAs, local actions, and Docker actions. The bounded regular
expression cannot distinguish an actual SHA from an attacker-chosen
SHA-shaped ref and does not attempt to parse YAML aliases or expressions;
the finding describes a visibly mutable selector, not a complete pin-integrity
verdict. One reusable-workflow positive and a negative fixture covering a full
SHA, local action, and Docker action were added. The official
[GitHub secure-use guidance](https://docs.github.com/en/actions/reference/security/secure-use)
recommends pinning actions to full-length commit SHAs.
