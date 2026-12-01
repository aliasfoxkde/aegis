# Aegis DevOps, SDLC, and pattern audit — 2026-12-01

## Scope and method

Audited the clean `origin/main` snapshot `8707840` (release `v0.6.6`) across pattern definitions/catalog, scanner and test contracts, CLI surfaces, workflow/configuration files, current planning/audit docs, GitHub Actions run logs, and open PR status. Read-only inspection only: no local tests, builds, or scans were run. CI facts below come from recorded GitHub run logs, not this checkout. Online standards research and direct primary-source links are in [the companion research note](2026-12-01-patterns-sdlc-research.md).

The repo is already unusually mature: 677 enabled patterns in 35 categories; every rule has a liveness example; corpus precision/recall, negative silence pins, wire fixtures, strict Clippy/rustdoc/format gates, three-OS tests, coverage, dependency policy, CodeQL, release scripts, and self-scan are present. This audit focuses on whether those controls prove the behaviors they claim and where coverage can improve without duplicating existing checks.

## Implementation progress

Updated 2026-12-01 after the audit report merged in [PR #225](https://github.com/aliasfoxkde/aegis/pull/225), merge commit `8b5ef4e`, the CLI fix in [PR #223](https://github.com/aliasfoxkde/aegis/pull/223), merge commit `07a7ad4`, workflow hardening in [PR #226](https://github.com/aliasfoxkde/aegis/pull/226), merge commit `45152f0`, compatible dependency/action refreshes in [PR #228](https://github.com/aliasfoxkde/aegis/pull/228), merge commit `9b831d7`, and [PR #227](https://github.com/aliasfoxkde/aegis/pull/227), merge commit `7f35606`, daemon protocol work in [PR #222](https://github.com/aliasfoxkde/aegis/pull/222), merge commit `2d9534b`, and the hosted benchmark correction in [PR #229](https://github.com/aliasfoxkde/aegis/pull/229), merge commit `f591245`:

- PR #223's CLI mode correction is merged after all required checks passed on Linux, macOS, and Windows. The generated `lcov.info` artifact was removed before merge.
- The scheduled fuzz target, benchmark scoping/failure propagation, benchmark baseline promotion, actionlint/ShellCheck gates, workflow command regression tests, and documented `scripts/check-fast.sh` are implemented in [PR #226](https://github.com/aliasfoxkde/aegis/pull/226). A hosted dispatch then exposed one remaining Criterion target-selection bug; [PR #229](https://github.com/aliasfoxkde/aegis/pull/229) fixed it. Fuzz run [46747367829](https://github.com/aliasfoxkde/aegis/actions/runs/46747367829) passed all four fuzz targets at 30 seconds per target. Benchmark run [46750625201](https://github.com/aliasfoxkde/aegis/actions/runs/46750625201) passed, ran all three Criterion targets, seeded the baseline, and uploaded its log artifact.
- PR #226's first Gate policy job exposed a misspelled action owner (`golang/setup-go`); it was corrected to the pinned `actions/setup-go` repository in commit `c78bf03`.
- PR #208's missing MCP function brace, pattern-state/Arc integration, and strict Clippy issues were fixed. An independent review prompted a stronger bundle-swap assertion. All required checks passed and the PR merged as `1635d1f`. CI confirmed 1011 tests/31 binaries on Linux and macOS and 980/31 on Windows.
- PR #218's grouped `parking_lot` 0.13 update was closed because it violates the declared Rust 1.88 MSRV. PR #226 adds a Dependabot rule to ignore major `parking_lot` updates while allowing compatible updates.
- PR #209 was closed as superseded by PR #226, which also fixes the incorrect Criterion target scope and adds regression tests.
- PR #228's pinned GitHub Action updates passed the full required checks, including macOS, and merged as `9b831d7`. PR #227's compatible production dependency updates and regenerated third-party notices passed the full required checks on the refreshed base, including Linux, macOS, and Windows, and merged as `7f35606`.
- The latest CI measured and verified 1011 tests/31 binaries on Linux and macOS and 980/31 on Windows; `AGENTS.md` and `docs/PLAN.md` carry the updated counts.
- PR #222's daemon category endpoint and protocol documentation passed the full required checks after reconciliation with #226, #228, and #227, then merged as `2d9534b`. CI confirmed 1012 tests/31 binaries on Linux and macOS and 981/31 on Windows; `AGENTS.md` and `docs/PLAN.md` now carry those counts.
- The first post-#226 benchmark dispatch [46747373523](https://github.com/aliasfoxkde/aegis/actions/runs/46747373523) exposed that Cargo's `--benches` selection still included the library test harness. PR #229 selects the three Criterion targets explicitly and adds command-contract assertions for seeding and comparison; its full required CI passed.
- The remaining detector, corpus-evidence, and MCP-compatibility follow-ups are tracked as [#232](https://github.com/aliasfoxkde/aegis/issues/232), [#231](https://github.com/aliasfoxkde/aegis/issues/231), and [#233](https://github.com/aliasfoxkde/aegis/issues/233), respectively.
- Independent MCP protocol review found the source supports handshake revisions only through `2025-06-18`; the official current specification is `2026-07-28` and uses a stateless per-request lifecycle. This is a compatibility and version-policy follow-up, not a safe version-string-only update; see the research note.
- Remaining items below are not complete merely because the proposed order is recorded; each still requires its listed evidence and a progress update here.

## Executive assessment

The largest near-term risks are operational and assurance gaps, not a shortage of generic regex signatures:

1. At the audit snapshot, the scheduled fuzz and benchmark workflows failed before producing useful evidence. PRs #226 and #229 repaired them; hosted runs now prove all four fuzz targets and all three Criterion targets execute, and benchmark failures remain visible.
2. DevOps coverage has good baseline indicators, but GitHub Actions security semantics and several Kubernetes/container hardening controls are not evident in the catalog. The current `shift-left` category largely detects marker presence; it does not prove that commands run or pass.
3. Aegis has strict Rust lints but no repository-level workflow/shell linter discovered (`actionlint`, ShellCheck), and no quick, non-mutating repo-health command. Current “fast” guidance is manual and easy to diverge from CI.
4. Pattern liveness is strong dead-rule protection, but most rules have limited labeled positive/negative observations. Aggregate corpus quality does not mean each new rule has proven precision in realistic contexts.
5. AI markers need scope and overlap governance. They are useful triage signals, but source patterns cannot establish authorship, runtime safety, or resistance to prompt injection.
6. Gherkin is absent. That is a conditional opportunity for user-visible CLI/MCP/daemon acceptance flows, not an automatic need to replace Rust integration tests.
7. The current plan and prior audit contain stale or contradictory status, weakening their value as an operational source of truth.

## Findings

### P1 — Scheduled fuzz job fails before fuzzing

The scheduled fuzz run `46452236064` failed in “Fuzz suppression parser” while cargo-fuzz attempted `x86_64-unknown-linux-musl`; the sanitizer reported static libc incompatibility and Rust could not find `core` for the target. No fuzz target ran and no crash artifact was produced. This was an assurance failure, not a finding that the target itself was defective.

**Resolution:** PR #226 explicitly selects the hosted GNU target. Manual run [46747367829](https://github.com/aliasfoxkde/aegis/actions/runs/46747367829), dispatched with 30 seconds per target, passed the suppression parser, ignore-rule compiler, baseline parser, and user-pattern config targets. The crash-artifact step was skipped because no crash files existed. Nightly toolchain pinning remains a separate maintenance decision.

### P1 — Benchmark workflow’s seed path fails; compare path masks errors

The scheduled benchmark run `46434170826` had no prior `target/criterion` baseline and entered the seed branch. It ran the workspace `aegis-bootstrap` harness, which rejected `--save-baseline` (“Unrecognized option”), and its baseline-present branch masked benchmark failure with `|| true`. PR #226 scoped the command to `aegis-core` and preserved failures, but the first hosted dispatch after that change, [46747373523](https://github.com/aliasfoxkde/aegis/actions/runs/46747373523), showed that Cargo's `--benches` selector still ran the library test harness, which also rejected `--save-baseline`.

**Resolution:** PR #229 runs `clone_detection`, `pattern_matching`, and `scanner_init` as separate named bench targets and extends the script regression tests to assert all three targets on both seed and compare paths. Hosted run [46750625201](https://github.com/aliasfoxkde/aegis/actions/runs/46750625201) passed, ran all three targets, promoted the completed results to the `prev` baseline, and uploaded the raw log artifact. The workflow contract tests and failure-propagation tests remain in CI.

### P1/P2 — Workflow and shell semantics are under-checked

Search found no repo-level `actionlint` or ShellCheck gate. All workflow actions in inspected CI are pinned to full SHAs, which is good supply-chain hygiene, but pinning does not validate expressions, input names, permissions, untrusted event data flow, or shell behavior. In particular, inventory and review GitHub Actions for `pull_request_target`, checkout of untrusted refs, `${{ }}` interpolation into `run`, broad token permissions, secrets in logs, and missing least-privilege permissions. No relevant match should be promoted to a finding until contextual validation.

**Next:** run actionlint and ShellCheck over workflows and scripts; add focused policy checks for high-risk Actions semantics. Use fixtures for safe and unsafe variants to bound false positives. Keep workflow syntax/command checks distinct from Aegis source-pattern detections.

### P2 — DevOps and infrastructure catalog gaps to evaluate

Current catalog counts include `devops` 15, `supply-chain` 35, `kubernetes` 11, `container` 4, and `cloud-native` 38. DevOps already covers CI bypass, debug endpoints, Docker socket, kubeconfig/env/state files, hardcoded CI secrets, missing dockerignore, privileged/root containers, Dockerfile secrets, exposed ports, and `latest` tags. Kubernetes already catches privileged mode, host network/PID, missing capability drops, missing NetworkPolicy/resources, weak non-root setting, and manifest secrets. Avoid re-adding those under new names.

Potential high-value gaps not found in the reviewed definitions: GitHub Actions SHA pinning and expression/script injection patterns; overly broad workflow permissions; `pull_request_target` trust-boundary mistakes; Kubernetes `hostPath`, `readOnlyRootFilesystem`, seccomp/AppArmor, and unsafe RBAC/RoleBinding combinations; Terraform public exposure/unencrypted storage and overly broad IAM; Docker `ADD`/mutable base image and healthcheck/user constraints. These are hypotheses from catalog search, not proof of absence across every analyzer or false-positive-safe implementation. Validate each against current rules, parser capabilities, and realistic examples before adding it.

**Next:** prioritize precise, context-aware checks in CI/Kubernetes/IaC and build labeled positive/negative examples first. Prefer structured YAML/HCL/AST validation or dedicated external linters where regex would miss relationships. Pair each rule with remediation and a clear confidence/severity rationale.

### P2 — Quick audits and “broken command/code” need command-level contracts

No `check`, `doctor`, or `audit` CLI mode and no `check-fast.sh`/pre-commit configuration were found. The CLI has `scan`, `list`, `enable`, `disable`, `update`, and `benchmark`; `--staged` and `--diff` support security scanning, not repository build/lint/command validation. `shift-left` includes broad test-marker patterns and CI/config presence markers; these can identify likely files but cannot prove a workflow command exists, is correctly scoped, or succeeds. `code_quality` also cannot replace compiler, shell, YAML, or integration checks. `docs/guides/BUILDING.md` currently presents mutating `cargo fmt --all` as its format command, while CI uses `-- --check`.

**Next:** provide one documented, fast, non-mutating local check entry point that composes the cheap deterministic checks (format check, clippy or `cargo check` as measured, actionlint, ShellCheck, policy scripts, and selected focused tests). Label exactly what it omits; retain full CI as authority. Change the formatting guide to `cargo fmt --all -- --check`. Consider `aegis doctor` only if it can report actionable environment/setup issues that the script cannot.

### P2 — Corpus evidence is asymmetric

The corpus harness has aggregate 0.95 precision/recall targets, minimum expectation/clean/negative fixtures, pinned rules, and per-rule thresholds, while every enabled rule has a liveness test. Those are strong controls. However, liveness only proves a rule can fire, and low per-rule observation counts mean many rules have weak empirical precision evidence. AI-slop informational rules are intentionally exempt from precision floors. Rule overlap across AI detection, AI slop, code quality, AI safety, and LLM guardrails is a plausible maintenance/noise risk that deserves measured review.

**Next:** publish a coverage matrix by rule/category: liveness, positive examples, negative examples, observed corpus count, precision confidence, and exemptions. Focus new labels on DevOps/AI rules with high severity or broad regexes. Deduplicate only when matched spans, intent, severity, and user remediation truly coincide; otherwise document complementary scopes.

### P2 — Gherkin is optional and currently absent

No tracked `.feature`, Gherkin, or Cucumber files were found. Executable Gherkin requires step definitions and should assert observable outcomes; feature prose alone is not a test. It could help document shared user-visible CLI/MCP/daemon workflows, but would add runner and maintenance cost to a Rust project with substantial integration tests.

**Next:** choose one cross-surface workflow only if stakeholders need readable acceptance examples (for example scan/config/report/exit status). Prototype a small executable scenario set and compare maintenance against Rust integration tests before making it a required gate. Keep parsing, pattern corpus, and internal invariants in Rust tests.

### P2 — AI pattern boundaries and missing assurance classes

Existing AI-related groups are `ai-detection` 33, `ai-safety` 25, `ai-slop` 7, and `llm-guardrails` 25. Their patterns are source-level indicators. Prompt-injection terms appear in more than one group; common code smells also overlap with general code-quality patterns. Static source scans cannot prove model provenance, safe tool execution, resistance to indirect prompt injection, data integrity, or output encoding in runtime context.

**Next:** maintain a rule map from AI risk → observable source/config signal → known blind spots → required runtime/system control. Review overlap and false-positive evidence, retain informational labels for authorship heuristics, and avoid “AI-generated” verdict language without reliable provenance evidence. Treat runtime threat-model tests as a distinct system assurance layer.

### P2 — MCP protocol support lags the current specification

Aegis's protocol module supports `2024-11-05`, `2025-03-26`, and `2025-06-18` through the initialize handshake. The official MCP specification now includes `2025-11-25` handshake behavior and the `2026-07-28` stateless lifecycle, which uses `server/discover` and self-contained per-request capability/version metadata. This is a potential client interoperability gap; the audit has no production-client failure evidence. The stateless protocol changes transport semantics and cannot be claimed by simply changing `LATEST_PROTOCOL_VERSION`.

**Next:** document the tested compatibility range, compare the existing lifecycle against `2025-11-25`, and build a compatibility/conformance matrix. Assess 2026 stateless support as a separately scoped design with request envelope, discovery, error negotiation, and fixture coverage. ([MCP specification](https://modelcontextprotocol.io/specification/2026-07-28))

### P2 — Open PR queue is stale against main

At the initial audit snapshot, open PRs included #222, #223, #208, #209, and #218. The queue has since changed: #223, #208, #226, #228, #227, #222, and #229 merged; #209 and #218 closed with reasons. PR #222's final CI verified 1012 Linux/macOS and 981 Windows tests.

**Resolution:** the remaining audit PRs are merged. The repaired fuzz and benchmark workflows were dispatched on main and passed; their run IDs and outcomes are recorded above.

### P3 — Audit and plan freshness has drifted

At the audit snapshot, `docs/PLAN.md` still identified current state as 2026-11-17 / v0.6.5 despite v0.6.6 being released on 2026-11-24. PR #226 refreshed the snapshot and linked this audit; PR #222 updated daemon docs and test counts. CI confirmed 1012 Linux/macOS and 981 Windows tests. The 2026-11-23 gap analysis contains contradictory duplicate status sections and several gaps were changed by later PRs such as #224. The archived expansion plan should not be treated as current inventory.

**Next:** refresh the plan snapshot and known-defects section from current sources; resolve contradictory audit text; add links to this audit and mark superseded findings explicitly. Keep current facts generated or gated where practical (counts and pattern catalog already have drift checks).

## Ordered work plan and completion criteria

| Order | Work item | Status (2026-12-01) | Completion evidence |
|---|---|---|---|
| 0 | Repair fuzz target selection and Criterion target/error handling | Complete: #226 and #229 merged; hosted runs 46747367829 and 46750625201 passed | All fuzz targets ran on hosted GNU; all three benchmark targets seeded successfully; command and failure-propagation tests pass; benchmark log artifact is attached to the run |
| 1 | Reconcile the open PR queue | Complete: #208, #223, #226, #228, #227, #222, and #229 merged; #209 and #218 closed | All implementation PRs passed their required checks; #222 CI measured 1012 Linux/macOS and 981 Windows tests |
| 2 | Add workflow/shell static checks | Implemented and merged in PR #226; required Gate policy passed | actionlint and ShellCheck run in the required Gate policy job; gate parity passes; fast script fixtures pass |
| 3 | Create fast local verification command | Implemented and merged in PR #226; required Gate policy passed | `scripts/check-fast.sh` is non-mutating, deterministic, documented, and explicitly excludes Rust compilation/full tests |
| 4 | Add evidence-based DevOps/Kubernetes/IaC rules | Candidate research only; tracked in [issue #232](https://github.com/aliasfoxkde/aegis/issues/232); no new detector shipped | Each selected candidate has a threat statement, scope rationale, positive and negative fixtures, liveness, precision evidence, remediation, and no unresolved duplicate |
| 5 | Improve corpus coverage and AI rule governance | Open; tracked in [issue #231](https://github.com/aliasfoxkde/aegis/issues/231) | Rule/category evidence matrix; weak high-risk rules gain realistic negatives; overlap decisions and informational boundaries are documented |
| 6 | Decide on Gherkin | Deferred: no current cross-surface acceptance need established | Reopen only with a concrete CLI/MCP/daemon use case; adopted scenarios must execute and justify runner maintenance |
| 7 | Reconcile project docs and assurance map | `PLAN.md` snapshot refreshed in PR #226; #222 updates test counts and daemon docs; runtime findings recorded here | `PLAN.md` matches current release/gates/defects; old audits clearly superseded; SSDF/SLSA map claims only evidenced controls |
| 8 | Reconcile MCP protocol compatibility policy | Open; tracked in [issue #233](https://github.com/aliasfoxkde/aegis/issues/233); no protocol bump made | State tested legacy versions; add a tested `2025-11-25` handshake path if compatible; separately design and verify `2026-07-28` stateless lifecycle before claiming support |

## Out of scope for this pass

No new pattern was added in this pass: candidate gaps need false-positive analysis and fixtures before shipping. PRs #208, #223, #226, #228, #227, #222, and #229 are merged. Candidate detector gaps, corpus evidence coverage, AI-rule overlap governance, and MCP protocol compatibility remain follow-up work; Gherkin remains deferred without a concrete acceptance-flow need. No SLSA level or runtime AI security property is claimed.
