# Aegis DevOps, SDLC, and pattern audit — 2026-12-01

## Scope and method

Audited the clean `origin/main` snapshot `8707840` (release `v0.6.6`) across pattern definitions/catalog, scanner and test contracts, CLI surfaces, workflow/configuration files, current planning/audit docs, GitHub Actions run logs, and open PR status. Read-only inspection only: no local tests, builds, or scans were run. CI facts below come from recorded GitHub run logs, not this checkout. Online standards research and direct primary-source links are in [the companion research note](2026-12-01-patterns-sdlc-research.md).

The repo is already unusually mature: 677 enabled patterns in 35 categories; every rule has a liveness example; corpus precision/recall, negative silence pins, wire fixtures, strict Clippy/rustdoc/format gates, three-OS tests, coverage, dependency policy, CodeQL, release scripts, and self-scan are present. This audit focuses on whether those controls prove the behaviors they claim and where coverage can improve without duplicating existing checks.

## Implementation progress

Updated 2026-12-01 after the audit report merged in [PR #225](https://github.com/aliasfoxkde/aegis/pull/225), merge commit `8b5ef4e`:

- The scheduled fuzz target, benchmark scoping/failure propagation, benchmark baseline promotion, actionlint/ShellCheck gates, workflow command regression tests, and a documented fast-check script are implemented in [PR #226](https://github.com/aliasfoxkde/aegis/pull/226). `scripts/check-fast.sh` passes locally. Full GitHub CI is still running; no post-fix scheduled fuzz/benchmark run has yet verified hosted behavior.
- `docs/PLAN.md` is being refreshed in PR #226 with the current release snapshot and a link to this audit.
- PR #226's first Gate policy job exposed a misspelled action owner (`golang/setup-go`); it was corrected to the pinned `actions/setup-go` repository in commit `c78bf03`. The corrected CI run is pending.
- PR #223 was refreshed against current `main`; its generated `lcov.info` artifact was removed. PR #208 was refreshed, its missing MCP function brace and pattern-state/Arc integration were fixed, and strict Clippy feedback was addressed. An independent review requested a stronger bundle-swap assertion; that was added. Their current full checks still need to finish.
- PR #218's `parking_lot` 0.13 update fails the declared Rust 1.88 MSRV gate. PR #226 adds a Dependabot rule to ignore major `parking_lot` updates while allowing compatible updates; do not merge #218 unchanged.
- Independent MCP protocol review found the source supports handshake revisions only through `2025-06-18`; the official current specification is `2026-07-28` and uses a stateless per-request lifecycle. This is a compatibility and version-policy follow-up, not a safe version-string-only update; see the research note.
- Remaining items below are not complete merely because the proposed order is recorded; each still requires its listed evidence and a progress update here.

## Executive assessment

The largest near-term risks are operational and assurance gaps, not a shortage of generic regex signatures:

1. Two scheduled workflows are currently demonstrably broken before they produce their intended evidence: fuzz never starts on its selected musl target, and benchmark seeding sends Criterion flags to the workspace bootstrap harness. The existing-baseline benchmark branch also masks benchmark failure with `|| true`.
2. DevOps coverage has good baseline indicators, but GitHub Actions security semantics and several Kubernetes/container hardening controls are not evident in the catalog. The current `shift-left` category largely detects marker presence; it does not prove that commands run or pass.
3. Aegis has strict Rust lints but no repository-level workflow/shell linter discovered (`actionlint`, ShellCheck), and no quick, non-mutating repo-health command. Current “fast” guidance is manual and easy to diverge from CI.
4. Pattern liveness is strong dead-rule protection, but most rules have limited labeled positive/negative observations. Aggregate corpus quality does not mean each new rule has proven precision in realistic contexts.
5. AI markers need scope and overlap governance. They are useful triage signals, but source patterns cannot establish authorship, runtime safety, or resistance to prompt injection.
6. Gherkin is absent. That is a conditional opportunity for user-visible CLI/MCP/daemon acceptance flows, not an automatic need to replace Rust integration tests.
7. The current plan and prior audit contain stale or contradictory status, weakening their value as an operational source of truth.

## Findings

### P1 — Scheduled fuzz job fails before fuzzing

The scheduled fuzz run `46452236064` failed in “Fuzz suppression parser” while cargo-fuzz attempted `x86_64-unknown-linux-musl`; the sanitizer reported static libc incompatibility and Rust could not find `core` for the target. No fuzz target ran and no crash artifact was produced. The workflow installs latest nightly, then invokes `cargo fuzz run` without explicitly choosing a sanitizer-compatible GNU host target. This is a failed assurance signal, not a finding that the target itself is defective.

**Next:** explicitly select the hosted GNU target for cargo-fuzz (the CLI supports a `--target` triple), make target selection visible in logs, then confirm a scheduled/manual run reaches every target and uploads crash artifacts. Consider pinning or controlled updating of nightly separately; do not conflate that drift risk with the observed failure.

### P1 — Benchmark workflow’s seed path fails; compare path masks errors

The scheduled benchmark run `46434170826` had no prior `target/criterion` baseline and entered the seed branch. `cargo bench --locked --workspace -- --save-baseline prev` also ran the workspace `aegis-bootstrap` harness, which rejected `--save-baseline` (“Unrecognized option”). The workflow comments say it runs `aegis-core` benches, but commands scope the run to `--workspace`. In the baseline-present branch, `|| true` turns a failed benchmark into a successful job.

**Next:** select only Criterion bench targets/packages (verify both seed and compare branches), retain failure status while allowing noisy timing changes to remain informational, and add a small workflow-contract check for target scope and failure propagation. Ensure the “store baseline” step cannot promote incomplete output after failure.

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

At audit time, open PRs include #222 (daemon protocol docs/list_categories), #223 (CLI mode correction), #208 (bounded MCP handling), #209 (benchmark failure masking), and #218 (dependency updates). The audit snapshot indicates all are behind current main; #222’s latest test jobs fail only because its recorded test count expects 988 while the branch measures 989. #223’s latest checks were green but need rebase/refresh. #208 had a Format failure in its latest run. #209’s latest checks were green, but its fix does not address workspace bench target scope. These are triage observations, not automatic merge recommendations.

**Next:** refresh each branch, reproduce/review its current diff and checks, update the #222 test count from CI evidence, fix #208 formatting, and ensure #209 addresses both masked errors and the actual Criterion target scope. Merge only through the documented PR-only, fully green gate process.

### P3 — Audit and plan freshness has drifted

`docs/PLAN.md` still identifies current state as 2026-11-17 / v0.6.5 despite v0.6.6 being released on 2026-11-24 and CI now reporting 988/31 Linux/macOS and 957/31 Windows tests. It also mentions a Codecov upload failure “for lack of a token”; verify whether this remains current before carrying it forward. The 2026-11-23 gap analysis contains contradictory duplicate status sections and several gaps were changed by later PRs such as #224. The archived expansion plan should not be treated as current inventory.

**Next:** refresh the plan snapshot and known-defects section from current sources; resolve contradictory audit text; add links to this audit and mark superseded findings explicitly. Keep current facts generated or gated where practical (counts and pattern catalog already have drift checks).

## Ordered work plan and completion criteria

| Order | Work item | Status (2026-12-01) | Completion evidence |
|---|---|---|---|
| 0 | Repair fuzz target selection and Criterion target/error handling | Implemented in PR #226; awaiting full CI and hosted manual runs | All fuzz targets run on hosted GNU target; benchmark seed and compare paths use Criterion targets; injected benchmark failure fails the job; run logs/artifacts are recorded |
| 1 | Reconcile the open PR queue | In progress: #208 and #223 refreshed; #222 needs count reconciliation; #209 is superseded by #226 pending its merge | Branches current with main; each has current full required checks; #222 count matches measured suite; close superseded PRs with a clear reason |
| 2 | Add workflow/shell static checks | Implemented in PR #226; CI validation pending | actionlint and ShellCheck run in the required Gate policy job; gate parity passes; fast script fixtures pass |
| 3 | Create fast local verification command | Implemented in PR #226; CI validation pending | `scripts/check-fast.sh` is non-mutating, deterministic, documented, and explicitly excludes Rust compilation/full tests |
| 4 | Add evidence-based DevOps/Kubernetes/IaC rules | Candidate research only; no new detector shipped | Each selected candidate has a threat statement, scope rationale, positive and negative fixtures, liveness, precision evidence, remediation, and no unresolved duplicate |
| 5 | Improve corpus coverage and AI rule governance | Open | Rule/category evidence matrix; weak high-risk rules gain realistic negatives; overlap decisions and informational boundaries are documented |
| 6 | Decide on Gherkin | Deferred: no current cross-surface acceptance need established | Reopen only with a concrete CLI/MCP/daemon use case; adopted scenarios must execute and justify runner maintenance |
| 7 | Reconcile project docs and assurance map | `PLAN.md` snapshot refreshed in PR #226; remaining audit cleanup open | `PLAN.md` matches current release/gates/defects; old audits clearly superseded; SSDF/SLSA map claims only evidenced controls |
| 8 | Reconcile MCP protocol compatibility policy | Open; no protocol bump made | State tested legacy versions; add a tested `2025-11-25` handshake path if compatible; separately design and verify `2026-07-28` stateless lifecycle before claiming support |

## Out of scope for this pass

No new pattern was added in this pass: candidate gaps need false-positive analysis and fixtures before shipping. PR #226 contains workflow/configuration improvements, while #208 and #223 have independent fixes in progress. No SLSA level or runtime AI security property is claimed. Scheduled CI logs and local focused checks are identified separately from pending full CI/runtime evidence.
