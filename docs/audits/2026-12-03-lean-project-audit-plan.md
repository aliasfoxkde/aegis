# Lean project auditing and fast Lean integration plan

**Date:** 2026-12-03
**Status:** Complete; PR [#252](https://github.com/aliasfoxkde/aegis/pull/252) squash-merged on 2026-12-03 as `80d3918fe01f01a03d3e3d9f0bc83f830c82b503`
**Base:** `origin/main` at `773db5f3e2cf84ad895c05d6cac0f1ce45e425fb`

## Decision

Keep `aegis scan` fast and static. Add a separate read-only `aegis audit lean` command that discovers Lean project roots, inventories their toolchain/Lake/manifest setup, and reports observable CI configuration. It will not load Lake files, invoke `lake`, install Lean, download dependencies, or claim that observed workflow commands succeeded.

Do not embed/link Lean in Aegis. Lake already owns project-aware incremental builds, dependency resolution, and caches; a bundled runtime would add toolchain and platform packaging to Aegis without removing the need for project context. For actual elaboration/build checks, use the project's pinned toolchain through the official `leanprover/lean-action` in a separate, explicit CI job. Cache policy and untrusted PR permissions must follow GitHub's cache rules. Add an Aegis-side Lake subprocess only if measurements later show the external action cannot meet a concrete use case and a portable isolation/timeout contract is designed.

## Research basis

The detailed primary-source review is in [Lean integration research](2026-12-03-lean-fast-integration-research.md). Key evidence:

- Lake incrementally reuses build traces and can run a targeted `lake lean <file>` or `lake build <target>`; a single-file check is not a full reverse-dependency build.
- Mathlib's `lake exe cache get` can fetch only selected files and transitive imports. Its cache identity includes configuration, toolchain, manifest, compiler, source, and imports.
- `lakefile.lean` is executable Lean configuration; project lint/test are configured workflows, not universal commands. Static audit must not evaluate them.
- `leanprover/lean-action` supports explicit build/test/lint choices, toolchain selection via `lean-toolchain`, Mathlib cache, and a Lake cache. Aegis should inspect these settings as evidence, not duplicate their runtime.
- Low-trust GitHub triggers must not write a cache later consumed in a privileged context. Workflow recommendations use read-only permissions, no secrets, SHA-pinned actions, and cancellation/time limits.

## Current gap

The merged `formal-verification` rules scan `.lean` source for incomplete-proof and trust-policy markers. They do not discover project boundaries, inspect `lean-toolchain`/Lake manifests, or tell whether CI config mentions build, test, lint, Aegis scanning, or an axiom audit. The normal scan/report contract is pattern-oriented; absence-based project checks should not be disguised as regex patterns or silently added to every scan.

## Phases and gates

### Phase 0 — architecture and source research (complete)

- Inspect the merged scanner, CLI, ignore handling, project docs, and CI workflows.
- Review official Lean/Lake/Mathlib/GitHub sources and record direct links.
- Use a dedicated command/report rather than changing default scan work or per-pattern liveness semantics.

### Phase 1 — fast read-only project inventory (complete)

- Add `aegis audit lean PATH` with human and JSON output and a versioned schema.
- Discover zero, one, or multiple nested roots using `lean-toolchain`, `lakefile.toml`, and `lakefile.lean`; associate `.lean` source counts without reading source bodies.
- Honor `.gitignore` and `.aegisignore`; never follow symlinks during traversal, and mark skipped symlinks as incomplete/unknown; skip known build/cache directories.
- Report versioned toolchain pins versus mutable selectors; report Lake config kind without evaluating it; validate manifest JSON object shape and package count without printing dependency URLs or credentials. Honor literal relative TOML `manifestFile` paths; leave dynamic paths in unevaluated `lakefile.lean` as unknown.
- A no-project result is an explicit successful `not_detected` status unless the caller requests `--require project`.

### Phase 2 — CI configuration evidence (complete for GitHub Actions)

- Parse supported GitHub Actions YAML and report observed evidence for Lean setup, explicit Lake build/test/lint or `leanprover/lean-action` inputs, full-SHA pinning of that action, Aegis's source category, and project-owned axiom audit.
- Treat script indirection, dynamic expressions, and unrecognized CI providers as `unknown`/`unsupported`, never as proof that a check is absent.
- Add `--require` policy selectors so projects may gate only the controls they choose. Missing checks remain informational by default.
- Tests cover the official action's build/test inputs, nested roots, root ignore rules, malformed manifests, no-project behavior, privacy, indirect GitHub workflow scripts, and a GitLab CI file. GitLab, Azure Pipelines, and Jenkins are listed but not interpreted.

### Phase 3 — Lean-backed verification integration (complete; no embedded runtime)

- Ship a copyable CI recipe that pairs `aegis scan --categories formal-verification` and `aegis audit lean` with `leanprover/lean-action` for actual Lake work.
- Keep source audit, project inventory, and Lean build/test/lint/axiom audit as separately named stages with distinct results.
- Pin actions to reviewed full commit SHAs; use read-only `contents` permissions for PR jobs; never expose secrets to untrusted project code; scope caches to OS, architecture, toolchain, and lock/config state.
- Do not run Lean builds in Aegis CI because Aegis itself has no Lean project. Exercise the project auditor through fixtures in Aegis CI.
- Do not implement native embedding or implicit subprocess execution in this phase. Future Aegis orchestration requires a concrete latency need plus verified toolchain preflight, network denial, process-tree cleanup, resource bounds, and platform behavior.

### Phase 4 — validation and rollout (complete; PR #252, layout coverage extended in PR #274)

- Focused project-audit fixtures and CLI contracts; no Lean installation required.
- Full workspace tests, count gate, focused final-source tests, changed-crate Clippy/Rustdoc, `check-fast`, and hosted three-OS CI.
- Measure a representative static project audit; target under 5 seconds for ordinary projects and publish the measured result, not a promise.
- Review report privacy (no manifest URLs/secrets), deterministic ordering, and exit semantics; record the merge receipt.

### Layout follow-up — static manifest and symlink boundaries (complete)

- PR #285 merged as `c73f4ce`, adding literal relative TOML `manifestFile` inspection, unknown status for unevaluated `lakefile.lean` configuration, symlink-incomplete inventory semantics, and Lakefile-excluding source counts.
- Regression fixtures cover three nested project roots, custom and default manifests, dynamic Lean Lake configuration, rejected unsafe paths, and repeated symlinked project paths.
- The focused Lean project suite passed (6 tests); `scripts/check-fast.sh` passed; the Aegis self-scan found 0 high-severity issues across 136 files. All 25 reported hosted checks passed, with one expected skip; required Linux, macOS, Windows, coverage, Clippy, MSRV, Rustdoc, dependency, and CodeQL checks are green.
- The current supported-layout measurement set includes three real repositories: the Kaggle Hill Climb project, OpenAI NavierStokesAndEuler, and LeanProject. Their results and limits are recorded below; future repositories are useful when they add a new layout class, not as a prerequisite to claiming these current fixtures work.

## Explicit non-goals for this delivery

- Proving theorem correctness or deciding whether a theorem matches its intended informal claim.
- Running `lake update`, downloading a toolchain/dependency, building arbitrary project code, or running project-defined lint/test scripts inside `aegis scan`.
- Generic CI provider support in the first project profile. Unsupported providers are surfaced, not silently treated as missing.
- Automatic cache writes or Aegis-specific cache keys before end-to-end measurements justify them.

## Task ledger

| Task | Status | Evidence / next action |
|---|---|---|
| Official-source research and architecture inventory | Complete | Research artifact plus CLI/scanner inventory |
| Define no-embed/fast-path boundary | Complete | Lake/Mathlib cache evidence; runtime remains separate CI action |
| Read-only project discovery and configuration report | Complete | Core report, nested roots, root ignores, toolchain/manifest checks, and CLI requirement selectors |
| GitHub Actions evidence and policy selectors | Complete for supported evidence | YAML workflow inspection, Lean Action inputs and pinning, indirect-script `unknown`, and unsupported-provider list |
| CI recipe and documentation | Complete | Read-only CI example with SHA-pinned Lean Action; Aegis CLI commands documented separately |
| Quality gates, independent review, PR, merge | Complete | Final PR checks passed on all three OSes; coverage, CodeQL, security, lint, docs, and gate policy passed; merged as PR #252 |

## Validation record

- Final PR CI passed the Linux, macOS, and Windows workspace test lanes and the test-count gate (1030 tests across 32 binaries on Linux/macOS; 999 on Windows). Patch and project coverage gates, CodeQL, Clippy, Rustdoc, formatting, build, WASM, MSRV, security/dependency policy, gate policy, and the Aegis scan all passed.
- The first final-source coverage run identified uncovered CLI policy/rendering paths. Three unit tests were added; the subsequent patch-coverage run passed. The documentation link job initially hit transient network failures for Kubernetes URLs and passed on retry.
- Local focused core/CLI tests, changed-crate Clippy (`-D warnings`), Rustdoc, `scripts/check-fast.sh`, `cargo fmt --all -- --check`, and `git diff --check` passed before merge.
- `scripts/check-fast.sh`, `cargo fmt --all -- --check`, and `git diff --check` passed.
- On `/nas/Temp/repos/Kaggle-Hill-Climb-Exp-The-Elf-Calculator/formal-verification`, the JSON report completed five runs in 0.00995–0.01145 seconds (mean 0.01073), found one project, counted three `.lean` files, and reported a valid Lake manifest with nine package entries. No Lean/Lake command ran. This is one measured tree, not a general latency guarantee.
- At OpenAI's [NavierStokesAndEuler snapshot `f9e8bc5`](https://github.com/openai/NavierStokesAndEuler/tree/f9e8bc5b38b6e212696e8a30e3e91517af887bbd), five reports were identical and complete. The project had 2,659 Lean source files and 11 Lake manifest packages; the Lakefile was TOML and its release-candidate toolchain was classified for review. CLI wall times ranged 0.02549–0.02848 seconds (mean 0.02678).
- At [LeanProject snapshot `a851469`](https://github.com/leanprover-community/LeanProject/tree/a85146987d52bc20d9e5d7f094c35717d9bbc6d4), five reports were identical and complete. The project had two Lean source files, nine Lake manifest packages, and four GitHub Actions workflows; the audit detected Lean setup, full-SHA action pins, and build evidence. CLI wall times ranged 0.01629–0.01858 seconds (mean 0.01769).
- These are wall times from the local debug CLI and include process startup. No Lean or Lake command was executed. The two public snapshots broaden the measured tree sizes and CI evidence, but the measurements do not establish a general latency guarantee.
- A synthetic inventory of 500 nested Lean projects and 5,000 `.lean` files completed three runs in 0.8376–0.8902 seconds (mean 0.8595). The fixture used ordinary directories, toolchain files, and TOML Lakefiles; it characterizes traversal at that shape only and does not establish production-repository latency or symlink-heavy behavior.
- Independent review identified and drove fixes for config symlink reads, incomplete traversal semantics, and substring-based CI false positives. The final implementation rejects symlinked config, marks incomplete evidence and fails explicit requirements closed, and structurally examines supported commands/action inputs.
- Merge receipt: PR #252, head `f2d2cc2e3f844be3134ea38650a346c1cda1f9af`, squash commit `80d3918fe01f01a03d3e3d9f0bc83f830c82b503`.
