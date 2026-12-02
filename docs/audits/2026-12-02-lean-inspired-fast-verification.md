# Lean-inspired fast verification research and plan

**Date:** 2026-12-02  
**Status:** Research complete; implementation not started  
**Scope:** Borrow useful verification workflow patterns from `lean-lsp-mcp` and `lean-proof-auto-mcp` for Aegis. This does not propose adding Lean, an MCP dependency, or theorem proving to Aegis.

## Recommendation

Extract the *workflow design*, not the proof machinery. Aegis should make its existing checks easier to select and compose into a fast, honest feedback loop, with each stage reporting exactly what it checked. Do not present a successful fast check as a correctness or security proof.

Start with a measured, stable script interface. Do not begin with a new `aegis verify` product subcommand or another MCP server. Promote the interface into the CLI only if developer use shows that a repository script is insufficient.

## Source review

### `lean-lsp-mcp`

The project exposes Lean Language Server Protocol operations through MCP: diagnostics, outlines, goals, term information and code actions, as well as project-oriented verification and code execution tools. Its setup guide specifically recommends running `lake build` before starting the server because initializing the Lean server can time out for clients. It also has an optional REPL route for repeated code attempts and explicit timeout, memory, scratch-slot and output limits. Those are useful examples of separating warm-up from repeated work and making resource budgets visible. The server still requires a Lean toolchain and project; external search tools add another dependency boundary. [README setup and tool overview](https://github.com/oOo0oOo/lean-lsp-mcp/blob/main/README.md) · [tool reference](https://github.com/oOo0oOo/lean-lsp-mcp/blob/main/docs/tools.md)

### `lean-proof-auto-mcp`

The documented workflow proceeds from target discovery and triage, to a focused inspection, baseline measurement, optional bounded search, direct candidate validation, and final verification. Its tool contract gives different terminal states distinct meanings (`success`, `fail`, `partial`, `timeout`, `rejected`, `error`) so that a rejected proof candidate is not confused with a server or infrastructure failure. [Interactive workflow](https://github.com/padieul/lean-proof-auto-mcp/blob/main/docs/docs/workflows/interactive_user_flow.md) · [tool contract](https://github.com/padieul/lean-proof-auto-mcp/blob/main/docs/docs/mcp/tool_contract.md) · [overview](https://lean-proof-auto-mcp.readthedocs.io/en/latest/overview/)

The project also documents an important implementation caveat: although `none`, `worktree` and `temp` workspace providers exist, its current runtime default resolves to `none`, and the documented `verify` endpoint's `workspace_mode` argument is not wired through in composition roots. This is a useful reminder to test effective isolation rather than infer behavior from a parameter or adapter that exists. [Workspace modes](https://github.com/padieul/lean-proof-auto-mcp/blob/main/docs/docs/workspace_modes.md)

### MCP Market listing

The MCP Market page repeats the advertised tool names and use cases and reports zero GitHub stars. It is useful for discovering the server, but the project's repository and its own documentation are stronger sources for behavior. The listing adds no independent evidence of correctness, stability, adoption, or benchmark performance. [MCP Market listing](https://mcpmarket.com/server/lean-proof-auto)

## What transfers and what does not

Transfer these patterns:

- Order checks by cost and information gained: identify relevant scope, run cheap checks, validate focused behavior, then escalate to the complete gate set.
- Give a candidate a cheap, focused check before paying for a broad run.
- Keep outcomes distinct: pass, fail, partial, timed out, skipped, and infrastructure error are not interchangeable.
- Return a compact receipt with the command, scope, elapsed time, and result.
- Reuse compiled artifacts and warmed processes where safe, but make resource limits and invalidation rules explicit.
- If a check can modify files, prove its workspace behavior and report that scope.

Do not transfer the claim of proof. Lean's kernel can validate theorem proof terms. Aegis can establish only that specified checks ran against a specified file/repository scope and returned their defined result. A clean scan cannot establish that a repository is secure, and targeted Rust tests cannot establish that every workspace target or platform works.

## Aegis baseline observed on the research branch

The research was performed from the dedicated plan worktree at the current structural-analysis branch head (`af1e79d`). Recheck branch state before implementing.

- `scripts/check-fast.sh` is a narrow, non-compiling repository-infrastructure check: `actionlint`, `shellcheck`, `scripts/test_bench_trend.py`, and `scripts/test_fuzz_workflow.py`. It is not a general fast path for changed Rust code. [Script](../../scripts/check-fast.sh) · [BUILDING guide](../guides/BUILDING.md)
- BUILDING documents format, Clippy, focused test examples, and full checks separately; there is no single change-aware verification entry point.
- CI has separate format, Clippy, rustdoc, test matrix, coverage, dependency/security and repository-policy gates. A local shortcut should complement these gates, not replace or weaken them. [CI workflow](../../.github/workflows/ci.yml) · [quality-gate inventory](../PLAN.md)
- The existing structural-analysis guide already states that directory scans and complete workflow files differ from potentially partial staged/diff input, and requires positive/negative fixtures, stable IDs, evidence and bounded traversal for new structural checks. Verification should respect those scope boundaries. [Structural analysis](../guides/STRUCTURAL_ANALYSIS.md)

## Proposed verification model

Keep existing `check-fast.sh` focused on workflows, shell and scheduled-command contracts. Add a separate developer-facing `verify-change` interface only after timing and command ownership inventory. The first implementation should be a shell/script wrapper, not a new public CLI or MCP API.

| Stage | Intended question | Example checks | Meaning of pass |
|---|---|---|---|
| Preflight | Can this verification run against the intended checkout? | repository root, diff/base detection, required tool availability, clean command scope | Scope and prerequisites were resolved; no source correctness claim |
| Cheap hygiene | Are cheap deterministic repository checks clean? | format check, existing script/workflow checks, relevant policy scripts | Those named checks passed |
| Focused Rust check | Does the affected module/package still compile and satisfy its nearby tests? | package-level lint/check and selected unit/integration test targets | The selected package/targets passed on this host |
| Broader local verification | Does the full workspace pass locally? | workspace tests, Clippy, rustdoc, additional target builds as selected | The explicitly listed local workspace checks passed |
| CI/release assurance | Does the full declared gate set pass on supported environments? | multi-OS CI, coverage, dependency policy, CodeQL and platform-specific checks | Only the authoritative CI jobs provide this evidence |

The first usable release can require an explicit scope (for example, package or check group). Automatic changed-path-to-package selection is a later phase. If ownership cannot be mapped with high confidence, the tool must say `unknown` and recommend or select a broader check; it must never silently skip a gate. Always include new/untracked files and both staged and unstaged edits in scope calculation. Do not infer coverage from changed filenames alone when shared APIs, generated code, patterns, manifests or CI files are involved.

### Receipt contract

For every stage record:

- stage and command (argv, not reconstructed shell text where possible),
- selected scope and why it was selected,
- start/end or elapsed time,
- terminal state: `passed`, `failed`, `timed_out`, `skipped`, or `error`,
- exit code and a bounded pointer to logs when applicable.

Overall result is `passed` only if every required stage passed. A stage omitted by policy is `skipped` with a reason; a timeout or missing tool is not a pass. Keep JSON schema versioned if a machine-readable receipt is introduced. Avoid capturing secrets or unbounded compiler output in the receipt.

## Phased implementation plan

### Phase 0 — inventory and baseline

1. Enumerate existing local and CI commands from documentation, scripts, CI and gate-parity checks.
2. Measure cold and warm runtimes on a clean representative checkout. Record prerequisites, cache assumptions, target scope, filesystem effects and variance; do not invent a duration target before measuring.
3. Establish a change-scope map for Rust modules, patterns, CLI/MCP/WASM, workflows, scripts and docs, including shared-code fan-out and generated targets.
4. Identify where tests can run by exact test name/target without compiling the entire workspace, and determine whether compiler caches make package checks materially faster.

**Exit criteria:** dated inventory includes command, exact scope, prerequisites, median/slow-case timing and side effects; unknown mappings are explicit.

### Phase 1 — explicit fast verification interface

1. Add a stable script with named modes (`hygiene`, `package <name>`, `full-local`); reuse existing gates instead of copying their logic.
2. Begin with explicit user-selected packages/check groups. Keep the existing `check-fast.sh` separate and unchanged in responsibility.
3. Print a concise human summary and exact commands. Add the structured receipt only if it can be stable and useful to editor/agent callers.
4. Make fail, timeout, missing tool, and skipped stages distinct. Set bounded timeouts where commands support them and preserve useful output.

**Exit criteria:** clean and failing fixtures exercise each state; a run identifies exact scope and can be repeated from the printed command; no CI gate is altered.

### Phase 2 — conservative impact selection

1. Map changed paths to package/test owners using a checked-in declarative map with tests, not implicit filename heuristics spread through shell code.
2. Include rename, delete, untracked, staged and unstaged files, plus merge-base selection for branch changes.
3. Escalate shared interfaces, Cargo manifests/lockfiles, generated artifacts, patterns, workflow policy and unknown paths to the appropriate broader checks.
4. Compare selected checks against full CI on a representative history/sample of change classes; tune for false negatives before optimizing runtime.

**Exit criteria:** mapping tests cover each rule and escalation path; no sample skips a gate that CI later identifies as relevant; unknown remains fail-safe.

### Phase 3 — developer ergonomics and adoption

1. Document expected scope and what each pass does not prove.
2. Integrate with editor/agent workflows only after the script contract stabilizes; MCP exposure is optional and should merely call established local commands.
3. Track opt-in runtime and escalation data without collecting source contents or secrets.

**Exit criteria:** developers can choose a useful check quickly, understand its limits, and escalate to the existing full gate set without learning a second parallel policy system.

## Risks and decision gates

- **False confidence:** prominent scoped output and full-CI language are required; never summarize a partial check as “verified.”
- **Missed impact:** path-based selection is unsound for shared behavior without conservative fan-out and fallback; do not ship automatic narrow selection before Phase 2 evidence.
- **Duplicate policy:** call existing scripts and gates, and test parity; do not maintain a second copy of gate definitions.
- **Nondeterminism:** record environment/prerequisites and distinguish test failure from timeout/infrastructure failure.
- **Mutation or concurrency:** checks that write into a shared target directory can race with active worktrees. Verify target-dir isolation and use the repository's build admission/lease workflow for local builds.
- **Overbuilding:** a fast script may be sufficient. Defer CLI/MCP surface area until users demonstrate a concrete need.

## Next steps

1. Run Phase 0 timing/ownership inventory and publish the measured baseline.
2. Select one representative Rust change, one pattern change, one CI/script change and one docs-only change; compare focused versus full gate runtimes and coverage.
3. Decide explicit package modes and receipt format from that evidence.
4. Implement Phase 1 in a separate PR; defer automatic mapping until Phase 2 can demonstrate conservative behavior.

No Lean services were executed for this research. The source review supports workflow design observations; it does not independently validate either server's runtime behavior or benchmark claims.
