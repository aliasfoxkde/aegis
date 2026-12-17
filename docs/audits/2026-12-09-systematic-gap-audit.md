# Aegis systematic gap audit — 2026-12-09

## Scope and evidence

This pass reconciles the checked-out repository, existing audit plans, open
pull requests, CI results, and local worktrees. It does not treat old audit
notes as current evidence by themselves. Project gate definitions are in
`AGENTS.md`; the living implementation roadmap is `docs/PLAN.md`; detailed
Lean and DevOps design evidence remains in the dated audits linked from that
plan.

At the original 2026-12-09 snapshot, the working tree contained a large nested
`.worktrees/` directory, a dated pre-reconciliation audit backup, and a draft
note about two defects in the separate `backend-fixed` harness. The nested
worktree directory remains ignored to prevent accidental staging. Subsequent
worktree dispositions are recorded in the status update below; the harness
note remains an external issue draft pending revalidation against its active
branch.

### Status update — 2026-12-13

- Dependency advisories and notices were reconciled in [PR #255](https://github.com/aliasfoxkde/aegis/pull/255), merged as `3ed7426`; the superseded Dependabot PR #254 was closed.
- The structural `pull_request_target` analysis merged in [PR #249](https://github.com/aliasfoxkde/aegis/pull/249) as `efcf3c8`. Its full CI passed after the NIST research citations were moved to the official publication PDFs and generated pattern docs were refreshed.
- JUnit scan output merged in [PR #256](https://github.com/aliasfoxkde/aegis/pull/256) as `82781e4`. Its test counts include the Lean, structural, and JUnit suites (1042 Linux/macOS; 1011 Windows); full hosted CI passed.
- The status refresh and scanner performance roadmap merged in [PR #258](https://github.com/aliasfoxkde/aegis/pull/258) as `3e18c71`.
- Recovered MCP per-scan options and the test-bundle cache merged in [PR #259](https://github.com/aliasfoxkde/aegis/pull/259) as `3456a13`; its strict local checks and full hosted CI passed. The enforced count is now 1051 tests on Linux/macOS and 1020 on Windows across 32 binaries.
- Scanner performance phases E1–E6 and their evidence/status closeout merged in PRs #263–#271. E1–E4 have before/after or parity evidence; E5 bounds concurrent MCP directory scans; E6 guards documentation counts. The live test-count gate now records 1059 Linux/macOS and 1028 Windows tests across 32 binaries.
- Explicit local verification merged in [PR #272](https://github.com/aliasfoxkde/aegis/pull/272) as `0958bd7`. Its package-mode end-to-end run, six contract tests, fast checks, gate parity, and all required hosted checks passed. `docs/PLAN.md` now closes Phase 19.
- The current worktree audit removed two redundant local checkouts: the GraphQL `-maxdepth` fix is present in `main`, and the PR #208 helper script targeted a removed worktree while its fixes are already present. Other unique or externally owned dirty material remains preserved; a repository-wide branch/worktree purge has not been claimed.
- Lean project-audit layout fixtures merged in [PR #274](https://github.com/aliasfoxkde/aegis/pull/274) as `bc6271c`, including multi-entry Git/path manifest data, non-default source directories, nested projects, multiple workflows, and mixed action pinning. All required CI passed after fixing a Windows-native path assertion and rerunning a transient `lean-lang.org` Links failure.
- Managed-scan workload and profile-registry evidence merged in [PR #275](https://github.com/aliasfoxkde/aegis/pull/275) as `ca3ee86`. It records tracked-file preflight measurements as limited repository-shape data, confirms the local/live profile mismatch, and keeps production scan profiling open because no managed scan receipt was available. All 25 hosted checks passed.
- PR #277, [the self-scan gate fix](https://github.com/aliasfoxkde/aegis/pull/277), merged as `148054a` with all required checks passing. Its CI artifact has zero findings and a complete inspection ledger after four synthetic test-fixture values received same-line rule suppressions. The self-scan now fails on findings, missing status, or incomplete reports.
- [PR #278](https://github.com/aliasfoxkde/aegis/pull/278) records the self-scan input distribution and reconciles the audit pointers. PR #279, [the structural checkout-state fix](https://github.com/aliasfoxkde/aegis/pull/279), merged as `080d67d` with all required checks passing. It fixes a false negative where a named-path checkout could incorrectly clear untrusted default-workspace state, and documents the supported-shape matrix and regression fixtures. This closes the evidence/matrix prerequisite for the existing structural slice, not broad structural coverage.
- PR #280, [the audit closeout](https://github.com/aliasfoxkde/aegis/pull/280), merged as `949c504` with all 23 required checks passing. It reconciles the #279 structural state fix and supported-shape matrix, refreshes the performance-roadmap revision, and closes the stale hosted-CI status for the Lean Phase 4 plan.
- The managed job-manager profile discrepancy was traced to a service process started on 2026-12-04, before the current profile rename. Health showed no running or queued work; after restarting the service, its health check passed and the local client and service loaded the same registry. Aegis's own whole-tree self-scan intentionally has no local job-manager profile; the repository's GitHub Aegis Security Scan is its supported whole-tree lane. The file-size preflight and CI-derived input profile are recorded in the [performance roadmap](../planning/HILL_CLIMB_ROADMAP_2026-12-12.md#file-size-preflight-2026-12-13).

### Closeout refresh — 2026-12-13

- Aegis PR #282 merged as `ea4d75f` and PR #283 merged as `3cc1174`. The latter is the current clean, synced `main` head; no Aegis pull requests are open.
- The external Harness Phase 8–9 work in PR #28 merged as `c12a78f`; its required CI passed. Harness PR #30, readiness against open provider circuits, merged as `2bf8466` after all 14 checks passed. Its final coverage report measured 98.22% functions, above the 98.2% floor.
- Harness PR #29 merged as `29480ca` while its Coverage check was red. PR #30's later green coverage result is evidence that the current merged tree passes, but it does not make the #29 merge procedure compliant. The Harness branch-protection / merge-enforcement configuration needs a separate owner review; this is external to Aegis and is not claimed fixed here.
- Rechecked all 11 Aegis worktrees against `main`: the release-tag checkout is clean historical state; six clean topic worktrees still contain unique commits; three worktrees have local modifications and remain preserved. The platform-handoff test, Goose experiment files, and qualification artifacts were not altered. The merged local branch refs `docs/aegis-truth` and `perf/mcp-admission` were removed after verifying both were ancestors of `main`.
- The Harness checkout at `/home/mkinney/repos/backend-fixed` is clean on the merged PR #30 topic commit, whose GitHub branch was deleted. Its local topic branch remains checked out because the `master` branch is in the separate `/var/tmp/bf-consolidate` worktree. That worktree has a clean, unique planning commit (`6a34d36`) ahead of `gitforge/master`; it is preserved pending owner disposition rather than rewritten or pushed as part of Aegis cleanup.

### Closeout refresh — 2026-12-14

- At this closeout point, Aegis PR #285 merged as `c73f4ce`, and PR #286 merged as `fe414de`; the merged layout follow-up supports literal TOML manifest paths, preserves unknown status for unevaluated Lean Lakefiles, and marks symlinked project inventories incomplete.
- The Lean project audit was measured on three real repositories without invoking Lean or Lake. The Kaggle Hill Climb project had 3 Lean files and 9 manifest packages (five runs: 0.00995–0.01145 seconds, mean 0.01073). OpenAI NavierStokesAndEuler at [`f9e8bc5`](https://github.com/openai/NavierStokesAndEuler/tree/f9e8bc5b38b6e212696e8a30e3e91517af887bbd) had 2,659 Lean files and 11 manifest packages (five runs: 0.02549–0.02848 seconds, mean 0.02678); inventory was complete, with its release-candidate toolchain classified for review. LeanProject at [`a851469`](https://github.com/leanprover-community/LeanProject/tree/a85146987d52bc20d9e5d7f094c35717d9bbc6d4) had 2 Lean files, 9 manifest packages, and 4 workflows (five runs: 0.01629–0.01858 seconds, mean 0.01769); inventory was complete with pinned action and build evidence. These are CLI wall times from a local debug build, including process startup, and do not establish a general performance guarantee.
- At this closeout point, three checkouts had untracked artifacts. Those artifacts have since been classified and archived outside the repository; the refreshed inventory and dispositions are in the linked branch reconciliation below.
- The additional Lean repositories close the current diverse-project measurement item. The scanner performance roadmap remains open: representative external scan workloads, memory profiling, and before/after finding parity still require an approved managed scan receipt before any file-read or ledger changes.

### Status refresh — 2026-12-14 (after PR #289)

- Aegis PR #288 merged as `ab2927c` and PR #289 as `8cb4d74`; `main` is clean and synced at `8cb4d74755236c419463be3fe277b541733b61a8`, with no open Aegis PRs. Both PRs passed all 25 applicable checks; CodeRabbit was skipped.
- Rechecked all 11 registered worktrees; each is clean. The formerly untracked runtime-rule proposal, Goose benchmark sources/report, and stale qualification self-scan report were copied to `~/.local/share/aegis-audit-archive/2026-12-14/` and checksum-verified before removing them from the worktrees. The Goose corpus and compiled outputs were regenerable and were removed rather than archived.
- Recomputed the 35 non-main branch refs against the new `origin/main`: 34 contained patch-unique commits, while `release/v0.2.3` was patch-equivalent. Removed that redundant branch after preserving its release-preparation commit in local annotated tag `archive/aegis-release-v0.2.3-20260831`; the current 34 remaining topic refs each contain unique history. The complete evidence is in [the branch reconciliation](2026-12-13-branch-reconciliation.md).
- Harness PR #32 has 13 successful GitHub checks, zero failures, and neutral CodeRabbit. It remains open because the documented Harness merge gate requires the same-commit GitForge receipt; `gitforge auth --status` reports no token, so that receipt and the merge-enforcement configuration remain unverified.

### Branch cleanup refresh — 2026-12-14

- Removed the redundant local `release/v0.2.3` branch after preserving its release-preparation commit in annotated tag `archive/aegis-release-v0.2.3-20260831`.
- PR #169 is closed and its successor PR #179 merged the fail-closed scan-hardening stack. After verifying that #169's exact head and its fail-closed/diff-attribution predecessors were retained by the PR #169 archive tag, removed those three redundant local branches and their two clean worktrees.
- Recomputed `git cherry origin/main` for the 31 remaining historical branch refs; all 31 contain patch-unique commits. The current branch-by-branch evidence and archive decisions are in [the branch reconciliation](2026-12-13-branch-reconciliation.md). The nine long-lived worktrees are clean.

### Closeout refresh — after PR #292

- Aegis PR #292 merged as `d888d69`; `main` is clean and synced at that
  commit, and no Aegis PRs remain open. All 25 applicable hosted checks passed,
  including the three-OS test matrix, CodeQL, coverage, and Aegis security
  scan. The changed-file workflow now uses explicit `--file` mode, and
  read/decode failures produce required failed receipt units with exit 3.
- The PR added one integration test. The enforced count is now 1063 on
  Linux/macOS and 1031 on Windows across 32 test binaries; all three platform
  lanes confirmed the recorded counts. Its link gate also exposed two
  intermittent TLS failures at `www.promptguard.com`; pattern sources and
  generated docs now reference OWASP's maintained prompt-injection guidance,
  and the link gate passed.
- The clean PR worktree and local topic branch were removed after the squash
  merge. Its exact source head is preserved under the local annotated tag
  `archive/aegis-pr292-changed-file-scan-20261214`. Three superseded PR #175
  local refs were likewise archived under `archive/aegis-pr175-*` tags after
  confirming their fixes are represented in main.
- The current branch inventory has 28 active local non-main refs, each with
  at least one patch-unique commit, and nine clean long-lived worktrees. The
  branch-family content review remains open. Harness PR #32 also remains an
  external blocker: its GitHub checks passed, but its required same-commit
  GitForge receipt cannot be retrieved without a configured GitForge token.
  See the refreshed [branch reconciliation](2026-12-13-branch-reconciliation.md).

### Branch-family review update — 2026-12-14

- The benchmark workflow review found that `scripts/bench-trend.sh` ignored
  every summary grep error. It now distinguishes grep's expected no-match
  status from an execution error, with a contract test for the latter. PR #294
  merged as `15355a3` with all 25 applicable hosted checks green.
- The same link review replaced the HITRUST site root, which returns 403 to
  automated link checks, with its framework overview page; the link gate
  passed on the merged PR.
- JUnit output and `.aegis` state-directory exclusion were checked against
  current code and tests. Their old topic branches were archived locally
  because those behaviors were already integrated. The benchmark branch was
  also archived after its citation changes were confirmed in main and its
  remaining parser fix was ported to PR #294.
- Twenty-five active local non-main branches remain. Each still has
  patch-unique history; review them by feature family
  before deleting or archiving. The external Harness PR #32 receipt blocker
  remains unchanged.

### Closeout refresh — after PR #294

- Aegis main is clean and synced at `15355a3`; no Aegis PR remains open.
  There are 25 active local non-main branches and nine clean long-lived
  worktrees, including main. Exact heads for retired branches remain under
  local annotated archive tags.
- The historical branch-family review is not complete. Review each family's
  unique code and evidence before making a port/archive/retirement decision.
  Separately, Harness PR #32 still lacks the required same-commit GitForge
  receipt; the configured GitForge CLI reports no token.

### Worktree disposition snapshot — 2026-12-13

This disposition snapshot reflects the state reviewed for PR #275. Its
temporary worktree was removed after merge. The current main head is recorded
in the status update above.

| Worktree / branch | State and evidence | Disposition |
| --- | --- | --- |
| `/home/mkinney/agent-work/aegis-v0.6.3` | Clean detached checkout at release tag `v0.6.3`. | Retain as an historical release snapshot; no uncommitted work. |
| `/home/mkinney/repos/aegis/.worktrees/platform-handoff.safety-w1-01` | Detached at `v0.2.1`; untracked `runtime_safety.rs` belongs to the external GitForge platform handoff. | Preserve; external ownership and unique uncommitted test make deletion unsafe. |
| `/nas/Temp/work/aegis-diff-attribution-20261005` | Clean; one focused diff-attribution commit beyond the old base. | Preserve until mapped to a merged PR or explicitly retired; its checkout is stale. |
| `/nas/Temp/work/aegis-fail-closed-20261005` | Clean; contains old CLI/SARIF fail-closed work and many related changes. | Preserve until commit-by-commit PR mapping; do not delete from age alone. |
| `/nas/Temp/work/aegis-goose-speed-20261212` | Untracked experiment sources and report; no Aegis code change. Its fixed-array entropy result was subsequently validated in PR #261. | Preserve as experiment evidence; no port or follow-up is indicated. |
| `/nas/Temp/work/aegis-lean-fast-verification-plan-20261202` | Clean branch contains the earlier structural analyzer implementation (superseded by PR #249) and a Lean-inspired verification plan now implemented in PR #272. | Preserve until the research note is reconciled with current Lean audits; do not reuse old structural commits. |
| `/nas/Temp/work/aegis-parity-20260919` | Clean branch with an explicitly `NOT PROMOTED` Aegis/Atheon parity receipt and synthetic credential fixtures. | Preserve locally; do not promote credential fixtures into the main corpus. |
| `/nas/Temp/work/aegis-pattern-scope-20261007` | Clean; branch names PR #166, but its head contains later commits beyond the merged snapshot. | Preserve the extra commits until each is matched or retired. |
| `/nas/Temp/work/aegis-qualification-20260919` | Contains two commits plus untracked generated `self-scan.json`/stderr artifacts and qualification material. | Preserve; map commits and decide whether generated evidence belongs in an archive before cleanup. |
| `/nas/Temp/work/aegis-strict-clippy-20260910` | Clean old branch with historical lint/output/release changes. | Preserve until commit ancestry and merged equivalents are reconciled. |

### Local branch cleanup update — 2026-12-13

- Deleted `docs/index-and-roadmap-2026-11-24` after verifying PR #221 was merged and its only topic commit has a patch-equivalent commit in `main`.
- Detached `/nas/Temp/work/aegis-goose-speed-20261212` at `a710518` (already an ancestor of `main`) and deleted `exp/goose-speed-20261212`; the untracked experiment files remain preserved in the worktree.
- At the post-#277 snapshot, no Aegis pull requests were open. Other local branch heads remain because their topic history has not been proven redundant; the historical `release/v0.2.3` branch also remains as the only local pointer to that old release snapshot. Repository-wide branch reconciliation is still open.
- After PR #279 merged, its worktree and branch were removed and `main` was synced at `080d67d`; no Aegis pull requests were open at that post-merge snapshot. The broader branch/worktree inventory remains incomplete.
- The backend-fixed service restart resolved the stale local/live profile registry. The separate `hill-climb/harness-routing-exposure` branch remains three commits ahead of its upstream and has no open PR; reconcile its Phase 8–9 work independently before closing the external harness item.

Two other dirty checkouts were safely removed after direct comparison: the
GraphQL false-positive patch and fixture are already in `main`; the PR #208
helper script targeted a missing checkout and its intended code changes are
already present. This is a disposition pass, not a claim that every historical
branch has been reconciled.

## Current assessment

Aegis has unusually strong enforcement for a project of this size: strict
Rust lint and rustdoc gates, multi-platform tests, per-rule liveness and
precision evidence, project and patch coverage floors, dependency/license
parity checks, workflow/shell linting, WASM/MSRV builds, self-scanning, and
documented merge/release policy. The Lean work is correctly split into cheap
static signals and an explicit project audit; `lake build` and related checks
remain project-owned CI work rather than embedded Aegis execution.

The main remaining weakness is coordination and evidence freshness, not a
missing generic quality gate. Dependency and feature PRs through #280 have
been reconciled and merged. The current `main` checkout is clean and synced.
Several historical worktrees/branches remain because some have unique local
artifacts or lack enough merge ancestry to prove their local commits redundant.
The supported-shape matrix and focused regression fixtures for the existing
structural checkout slice now exist, including PR #279's state-preservation
regression. Broader structural detector families still need precision/recall
evidence and representative fixtures before the category grows. The
HILL_CLIMB roadmap's only open performance item is measurement on
representative production workloads
before changing file-read behavior.

## Prioritized work ledger

| Priority | Work | Next action | Exit evidence |
|---|---|---|---|
| P0 | Clear newly published RustSec findings and reconcile dependency PRs | Complete: PR #255 updated `serde_json` and `sha2`, regenerated notices, passed dependency checks, and merged; duplicate PR #254 is closed. | `cargo audit`, notices, dependency policy, and hosted required checks passed; no duplicate open dependency change. |
| P0 | Finish scoped local-verification PR without bypassing policy | Complete: PR #272 added explicit hygiene/package/workspace scopes, bounded command timeouts, and a versioned JSON receipt. | Local package run and six contract tests passed; all required hosted checks passed; Phase 19 is closed in `docs/PLAN.md`. |
| P1 | Close the harness job-manager defects and reconcile external Phase 8–9 work | The stale local/live profile mismatch is resolved. Harness PR #28 is merged with required CI green; PR #30 also merged green. The promotion gate now requires holdout evidence, nonzero thresholds, distinct fixture hashes, and finite tolerance. Runtime holdout isolation, managed-job orchestration, durable trials, authenticated approval, and measured behavioral lift remain external follow-up. PR #29's red Coverage check was merged; treat enforcement as a separate Harness branch-protection gap. | External runtime controls have an owner, implementation plan, and evidence, or are explicitly declined; required checks block merges when red. |
| P1 | Establish a durable worktree/branch reconciliation routine | Complete for the refs in the current inventory. PRs #298–#301 resolved or explicitly dispositioned the reviewed Aegis proposals; the Control Center adapter CLI was ported in #301 and the old mixed-scope branch's exact tip was archived before its remote ref was removed. The protected `release/v0.1.3` ref remains. Harness PR #32 is closed unmerged by its owner with no available same-commit GitForge receipt; it is an external owner decision. See [the refreshed branch reconciliation](2026-12-13-branch-reconciliation.md). | New topic refs are reviewed against current source/tests and then merged, archived, or retired with exact-head evidence. Do not claim Harness PR #32 merged without its required receipt. |
| P1 | Expand structural scanning only with parser-backed evidence | The bounded `pull_request_target` first slice is complete in PR #249. Keep broader checkout/artifact/reusable-workflow/permissions and later-execution analysis deferred until a supported-shape matrix and fixture corpus are ready. | Supported-shape matrix, precision/recall evidence, explicit unsupported cases, and regression fixtures precede any broadening. |
| P2 | Validate project-level Lean audit against diverse repositories | Complete for current supported layouts: the Kaggle Hill Climb project (3 Lean files, 9 packages; five-run mean 0.01073 seconds), OpenAI NavierStokesAndEuler at `f9e8bc5` (2,659 Lean files, 11 packages; five-run mean 0.02678 seconds), and LeanProject at `a851469` (2 Lean files, 9 packages, 4 workflows; five-run mean 0.01769 seconds) all produced stable, complete reports without running Lean/Lake. PR #285 adds fixtures for literal TOML custom manifest paths, three nested roots, dynamic `lakefile.lean` uncertainty, rejected unsafe paths, and symlink-heavy layouts; its focused suite and hosted CI passed. The measurements use a debug CLI and include process startup; they are not general latency guarantees. | Keep the audit read-only and do not invoke Lean. Measure new repositories when they add a supported layout class; do not generalize runtime from these samples. |
| P2 | Add cross-surface acceptance scenarios selectively | Decision: current CLI/MCP integration and output-contract suites already cover the identified wire behaviors; no uncovered scenario justified a Gherkin runtime or parallel acceptance layer in this audit. Revisit only when a concrete contract is missing. | A new user-visible contract is added in its native suite, or a future audit identifies a specific gap that benefits from Gherkin. |
| P2 | Improve operational backlog visibility | Improved, not complete: `docs/PLAN.md` is the current phase ledger and links the systematic audit plus performance roadmap; Phase 19 and E1–E6 are closed. This dated audit remains the prioritized gap ledger. | Current statuses and evidence stay synchronized; historical plans no longer present completed work as pending. |
| P2 | Measure remaining file-read/memory tradeoffs | An official PR #277 Aegis CI scan now provides a clean report and actual inspection ledger; joining its 134 required analyzed files to the exact checkout yields p95 48,004 bytes and max 158,942 bytes. This characterizes Aegis itself, not larger production repositories. The local Aegis job-manager profile is intentionally absent. Keep streaming/read changes open until representative external workloads, before/after benchmark, memory profile, and finding parity are measured. Do not infer a production win from the synthetic Goose experiment; its fixed-array entropy insight is validated and merged in PR #261. | Representative supported workload receipts with actual input sizes, before/after benchmark, memory profile, and unchanged finding parity. |

## Findings and boundaries

### CI and SDLC

- Gate coverage is broad and documented. Do not add another lint/test tool
  merely because it is common; each new gate needs a named rule, ownership,
  failure contract, and runtime budget.
- The repository is PR-only and squash-only. Branch synchronization was an
  operational gap: PR #249 needed a merge from updated main, and unrelated
  worktrees held dirty patches based on old commits. PR #272 is merged from a
  current branch; continue the same sync discipline for future work.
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

## Remaining sequence

1. Harness PR #32 is closed unmerged by its owner. No Aegis action can
   complete it without an owner reopening/renewing the change and a valid
   same-commit GitForge receipt; continue to report it as external and
   unmerged until then.
2. The current branch inventory has been reconciled. Apply the same
   evidence-based port/archive/retirement process to new topic refs; keep the
   protected `release/v0.1.3` ref intact.
3. Measure representative external scan workloads through the approved
   managed scan path before changing file reads or the inspection ledger;
   preserve finding parity and record memory use in any experiment.
4. Keep `docs/PLAN.md`, this audit, and the performance roadmap aligned as
   phases close. Do not treat a planned item as complete without its recorded
   evidence and required CI.

This audit is a prioritization record, not evidence that pending external or
future work is complete. Verify hosted checks and current branch state before
closing the corresponding ledger items.

### Current-state re-audit — 2026-12-14 (after PR #308)

- Refreshed the canonical checkout to `origin/main` at `0f41fcb`. PR #308
  merged after all 25 applicable required checks passed. No Aegis PRs are open;
  issue #304 remains open to track release adoption of the CSS hex color fix.
  The PR worktree remains registered and clean at its merged topic head.
- PRs #305–#308 closed the builder package pinning, Aegis-side runner image
  identity receipt, audit refresh, and magic-number false-positive work. The
  `GITFORGE_CONTAINER_IMAGE_ID` receipt is now validated by Aegis, but an
  end-to-end runtime digest is still unavailable until the separate GitForge
  runner supplies it.
- The remaining Aegis-controlled work is evidence-led: obtain a representative
  production scan profile through an approved managed path before changing
  file-read or ledger behavior; keep broader structural detection deferred
  until parser-backed precision/recall fixtures exist; and keep the plan,
  handoff, and branch reconciliation aligned as work lands. Control Center
  gate promotion and Harness merge/receipt policy remain external owner items.
- The per-platform test-count gate now records 1109 Linux/macOS tests and 1077
  Windows tests across 34 binaries. PR #308's integration test added one test
  on each platform, and its required platform matrix passed.

### Current-state re-audit — 2026-12-14 (main `0594bb9`)

- Reconciled the canonical checkout, worktrees, local/remote branches, open
  pull requests, current main SHA, and PR #302's required check rollup. At the
  start of this pass, main was clean at `0594bb9`; there were no open Aegis
  PRs or topic worktrees, and the protected `origin/release/v0.1.3` ref
  remained. This audit uses a separate documentation worktree/branch. PR
  #302's required checks passed before merge; its separate post-merge workflow
  run is not used as a substitute for that PR receipt.
- The managed-run registry has no Aegis-root scan profile. Its approved
  `firecraft-aegis-scan` and `vivere-aegis-scan` profiles are root-confined to
  those projects. At 08:27 UTC, the manager reported the heavy/normal lane
  blocked by an active host storage lease. No workload was submitted; the
  production profiling item remains open pending an approved representative
  profile and an available managed lane.
- Aegis-owned follow-up from PR #301 is complete: the CLI adapter command is
  present and covered by integration tests. Phase 16's failure matrix,
  receipt API/UI, and clean-pipeline promotion remain Control-Center-side.
  Harness PR #32 remains closed unmerged by its owner, without a same-commit
  GitForge receipt. Neither external item is claimed as completed by Aegis.
- Refreshed `docs/PLAN.md`, the handoff, and the performance roadmap to use
  the current `0594bb9` evidence boundary and state these limits explicitly.

### Release provenance recheck — after PR #305 (2026-12-14)

- PR #305 merged as `10836da` after all 25 applicable CI checks passed. The
  release builder now pins Bookworm and Bookworm Security to the verified
  2026-12-10 Debian snapshot, retains archive signature validation, records
  its installed package manifest, and attests the snapshot, manifest hash,
  and Dockerfile hash. Release builds refuse a builder without the expected
  snapshot and manifest.
- The actual container image digest remains open. GitForge currently passes
  the declared image tag to jobs without exposing the resolved runtime image
  ID. Its canonical checkout has 19 local commits ahead of its remote and a
  dirty workflow file, so no runner change was attempted from this Aegis
  work. Reconcile that checkout before implementing the runner contract.
- The local job manager has no approved Aegis-root scan profile, and the
  production workload/memory measurement remains open. Control Center
  promotion and Harness PR #32 also remain external items. These are the
  outstanding cross-project/evidence tasks; the Aegis-owned adapter CLI,
  current inventoried branch reconciliation, and apt snapshot pin are done.

### Closeout refresh — after PR #301 (2026-12-14)

- PR #301 merged as `dff8731` after 25 applicable checks passed. The
  Control Center adapter CLI now has current-API integration, 10 MiB limits,
  bounded file reads, documented CLI behavior, and 11 passing end-to-end
  CLI tests. The old 52-file mixed-scope branch was not replayed wholesale;
  its exact tip and the PR head are preserved in local archive tags.
- The branch reconciliation P1 is complete for the inventoried refs. Local
  and remote topic branches were cleaned up after review; `main` and the
  protected `release/v0.1.3` ref remain. Future refs should follow the same
  review routine.
- Remaining work is evidence-dependent: representative external scan
  workload/memory profiling remains open, and Harness PR #32 remains closed
  unmerged pending its external owner's decision and a valid GitForge
  receipt. Neither is represented as complete by the Aegis merge.

### Re-audit refresh — after PR #298 review (2026-12-14)

- PR #298 merged with all 23 required checks green and closes the current
  path-evidence feature candidate.
- The retained AI runtime branch was reviewed against its source claims and
  current scanner quality gates. The proposed regexes cannot establish the
  vulnerabilities they name, and its referenced source audit is absent.
  No rules were added; the exact branch head is preserved in a local archive
  tag and the topic ref was removed after documenting the reason.
- The two previously called-out proposals therefore have explicit
  dispositions. Historical branch-family review continues; the unrelated
  performance worktree remains clean and untouched. Harness PR #32 was
  closed unmerged and its head ref deleted; no same-commit GitForge receipt
  was available, so the external change is not represented as merged.

### Remote-ref cleanup refresh — 2026-12-14

- Confirmed PR #222's daemon category listing and protocol guide are present
  in main; its later count and coverage notes are superseded by current gates
  and the Dec 2 removal of the unevaluated GitHub coverage rule. Preserved
  the exact `pr222-fix` tip under
  `archive/aegis-pr222-fix-remote-tip-20261214`, then removed that remote ref.
- Rechecked and removed six other topic refs after exact behavior review:
  the benchmark parser fix is in PR #294; daemon config and error conversion
  are in current main; the sha2 update was superseded by the merged
  dependency refresh; `parking_lot` 0.13 remains incompatible with the
  declared Rust 1.88 MSRV; the Lean/structural branch's supported behavior is
  in #249/#279 and the later Lean project PRs; and the scanner-lock sharing
  optimization is in #283. Their exact remote tips are preserved in local
  annotated archive tags, including separate tags for remote tips that had
  advanced beyond earlier archived commits.
- The clean `perf/single-pass-attribution` worktree was at ancestor commit
  `fc69039`, had no tracked, untracked, or ignored changes, and contained no
  commits beyond current main. Its exact commit is preserved under
  `archive/aegis-perf-single-pass-attribution-clean-checkout-20261214`; the
  worktree and local branch were removed.
- Current refs were fetched and pruned after cleanup. The only active topic
  ref left is `origin/codex/control-center-adapter-cli`; its large combined
  diff is retained rather than replayed wholesale. `origin/release/v0.1.3`
  remains because the release namespace is protected. Local `main` is clean
  and synced; this documentation PR is the only active Aegis pull request.

### Re-audit refresh — 2026-12-14 (after PR #295)

- The authoritative checkout is clean `main` at `fc69039`; there are no
  merged changes after PR #295 at the start of this re-audit. Aegis PR #296
  is in progress for a gate-parity false negative: replacing a workflow
  command while retaining its step name was not detected. The focused Python
  suite passes 32 cases; hosted checks were pending when this record was
  written.
- Six historically unique branches were archived after source/test review;
  exact heads remain under local annotated tags. Nineteen historical local
  branches still need individual feature-family dispositions. A new clean
  `perf/single-pass-attribution` checkout was found at the same `main` commit
  and left untouched because it had no diff or attributable owner.
- The highest-priority unmerged code candidate found is the path-evidence
  treatment for `env-file-in-git`. The current content-only rule has a
  demonstrated precision and recall gap for file-path claims. An older
  implementation exists, but its scanner/staged accounting API conflicts
  with current `main`; porting it unchanged would discard newer scan stats
  and path-class behavior. Re-author the seam, add mode-specific tests, and
  preserve the distinction between working-tree presence and Git-index
  evidence before promotion.
- The same-commit GitForge receipt for Harness PR #32 remains unavailable
  because `gitforge auth --status` reports no token. All reported GitHub
  checks were successful; the external merge remains unverified and is not
  represented as complete.

### Closeout refresh — after PR #296

- Aegis PR #296 merged as `d4e2df0` after all 23 required checks passed. It
  closes the gate-parity false negative where an enforcement command could be
  replaced while preserving a workflow step's display name. Both script-backed
  and shell-only replacements are pinned by regression tests.
- The audit refresh is submitted as PR #297. Its branch is rebased onto the
  merged `main`; hosted checks for #297 are still pending at this snapshot.
- The `perf/single-pass-attribution` worktree remains a clean checkout of
  `fc69039`, one commit behind `main`, with no observed source diff.

### Branch-family refresh — after PR #296

- The fail-closed/SARIF family review confirmed that staged blob identity,
  configured size checks, receipt-path injection, stale-report retirement,
  and the SARIF classifier are represented in current source and tests.
  Five branch heads were preserved under local annotated archive tags and
  removed from active refs after mapping their behavior to merged PRs
  #167/#175/#179/#180/#219. Fourteen historical branches remain for
  individual review.
- One branch-only environment-injection validation report remains recoverable
  through its archive tag. The current gap ledger covers its runtime contract;
  no source behavior was discarded.
- The daemon/MCP config branch was verified against PR #199, including the
  initialization/configuration race regression tests, and the MCP discovery
  branch against current lifecycle and bounded-frame wire fixtures. Both
  exact heads are locally archived; twelve historical branches remain for
  individual review.
- The release remapping helper, its contract tests, and current CI wiring
  were verified against PR #205; its old branch was archived. Eleven
  historical local branches remain for review.
- The Dockerfile precision family was verified against merged PRs #113/#114
  and the current filename-scoped liveness regression; its old branch was
  archived, leaving ten historical local branches to review.
- The pattern-count correction branch was archived after confirming its
  677-pattern/35-category figures are superseded by the current catalog
  (683/36) and `doc_count_drift` gate. Its exact head is retained under
  `archive/aegis-pattern-count-source-correction-20261016-20261214`; nine
  historical local branches remain for review.
- The remaining Atheon parity, handoff reconciliation, SARIF P0, and Control
  Center W2 branches were reviewed against current main and merged PRs #42
  and #174, then archived with exact local annotated tags. Two historical
  branches remain: the environment path-evidence proposal and the AI runtime
  rule proposal. Both require re-authoring against current APIs and gates;
  neither was promoted or discarded.

### Re-audit — 2026-12-17 (after PRs #313–#315, v0.6.7)

- The full re-audit is [2026-12-17-systematic-audit-and-phased-plan.md](2026-12-17-systematic-audit-and-phased-plan.md).
  Headline deltas against the 2026-12-14 closeout above: v0.6.7 is
  published (10 assets verified live) and issue #304 is closed on the
  PR #308 fix shipping in it; PR #314 (pinned Zig on the release
  runner) and PR #315 (Dependabot actions bump, merged as `fe71aae`)
  landed; five topic refs/worktrees that accumulated after the
  "only main remains" closeout were archived under pushed
  `archive/*20261217` tags and removed. The prioritized ledger above
  is otherwise unchanged: representative-workload profiling,
  parser-backed structural expansion, GitForge runner image identity,
  and the external Control Center / Harness items remain open and are
  phased in the new audit.
