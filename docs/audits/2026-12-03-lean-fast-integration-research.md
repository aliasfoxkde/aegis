# Lean project checks and fast integration research

**Date:** 2026-12-03
**Scope:** Evidence for project-level Lean checks and optional Lean-backed verification in Aegis, with speed, compatibility, and CI safety as design constraints.
**Accessed:** 2026-12-03

## Recommendation

Keep ordinary Aegis scans static and cheap. Add project discovery and configuration checks as a separate, opt-in project audit that reads files only. Add Lean execution later as an explicitly requested mode that launches the project's own pinned `lake`/`lean` toolchain as a bounded subprocess. Do not embed a Lean runtime or install toolchains implicitly in the normal scanner.

Use three distinct levels so callers can choose their cost and trust boundary:

1. **Source scan (existing, default):** byte-oriented source markers, no subprocesses, no dependency resolution.
2. **Project audit (next):** discover Lean project roots; inspect the toolchain pin, Lake configuration/manifest, selected source files, and CI evidence without evaluating project code. Report positive evidence and “not detected” separately; absence is not proof of a defect.
3. **Lean check (opt-in follow-up):** run only when the caller explicitly requests it and Lean is already installed. Use Lake's incremental single-file command for changed files or an explicit configured target for CI. Never silently download a toolchain or dependencies.

The third level is a researched future option, not selected for this delivery. This implementation stops at static project inventory and recommends the official Lean GitHub Action for Lean-backed CI. Reconsider an Aegis-managed Lake subprocess only when measurements show a concrete user need that the CI action and existing Lake cache cannot meet.

For a strict formal trust policy, the project should supply an auditable Lean target that enumerates selected declarations and computes their axiom dependencies against a policy. `lake build` alone checks elaboration/build targets; it does not establish that the proposition states the intended requirement or that its transitive axioms meet Aegis's generic policy. Aegis should orchestrate such a target, not invent a universal theorem-selection or axiom allow-list policy.

## Evidence and design implications

### Lake is already the incremental build layer

**Verified:** The Lean toolchain includes `lean`, `lake`, `leanc`, and related tools; Lake is the supported build tool that incrementally invokes Lean while tracking dependencies. Lake stores input hashes and build traces, reuses matching artifacts, and provides local artifact caching across local copies/toolchain-associated packages. Its remote cache support is evolving; the current reference marks artifact caching experimental. [Lean build tools](https://github.com/leanprover/reference-manual/blob/main/Manual/BuildTools/Lake.lean), [Lake incremental builds and caching](https://github.com/leanprover/reference-manual/blob/main/Manual/BuildTools/Lake.lean)

**Verified:** Lake's `lake lean file` command builds the file's imports, then invokes `lean` in the workspace environment. A targeted `lake build Module.Name` is also supported. This provides better local checks than starting a bare `lean` command without project search paths or already-built imports. A single-file check does not rebuild reverse dependents, so it is a fast developer check rather than a complete project gate. [Lake commands](https://github.com/leanprover/reference-manual/blob/main/Manual/BuildTools/Lake.lean)

**Recommendation:** For local edit feedback, run `lake lean <changed-file>` on changed Lean files, one project at a time, reusing the project's `.lake` state. For merge CI, run an explicit project target or configured `lake build` command once. Avoid running a full project build once per source file. Lean/Lake can emit an exit status and diagnostics, but Aegis should distinguish parse/elaboration/build failures from its own setup or timeout errors.

### Dependency caches reduce cold starts, but cache policy matters

**Verified:** Mathlib's `lake exe cache get` downloads precompiled `.olean` artifacts; it accepts file/module/path selections and includes their transitive imports. Its cache key includes Lake config, toolchain, manifest, compiler identity, source path/content, and imported-file hashes. It covers Mathlib and named upstream dependencies, not arbitrary downstream project artifacts. [Mathlib cache documentation](https://github.com/leanprover-community/mathlib4/blob/master/Cache/README.md)

**Verified:** GitHub Actions caches are shared by branch/ref scopes. GitHub treats caches as untrusted inputs, warns about cache poisoning, and makes low-trust event cache access read-only by default; setting write-capable cache mode on an untrusted trigger reintroduces poisoning risk. [GitHub dependency-cache security](https://docs.github.com/en/actions/concepts/workflows-and-actions/dependency-caching), [cache access rules](https://docs.github.com/en/actions/reference/workflows-and-actions/dependency-caching)

**Recommendation:** Prefer Lean/Lake's own dependency hashes and Mathlib's selective cache where available. If Aegis CI adds GitHub caching, treat it as a transport optimization, not a correctness authority: include OS, `lean-toolchain`, Lake config, and `lake-manifest.json` in a narrow key; allow read-only restores for untrusted PRs; never save cache from `pull_request_target` or a workflow that executes fork code with write permissions. Do not cache credentials or executable code produced by an untrusted workflow into a trusted cache scope. Measure cold and warm runtimes before making the Lean check a required gate.

### Lean can be linked or called, but direct Rust embedding is the wrong first interface

**Verified:** Lean exposes frontend/elaboration APIs, including `Lean.Elab.runFrontend` and an incremental command-processing API. Lean/Lake can also build native executables and shared libraries that link the Lean runtime; Lake documents platform differences, including dynamic shared-library requirements on Windows and `-rdynamic` behavior on other systems. [Lean frontend API](https://github.com/leanprover/lean4/blob/master/src/Lean/Elab/Frontend.lean), [Lake executable/linking API](https://github.com/leanprover/lean4/blob/master/src/lake/Lake/Config/LeanExe.lean), [Lake shared-library build API](https://github.com/leanprover/lean4/blob/master/src/lake/Lake/Build/Common.lean)

**Verified:** Lean's language server is a persistent watchdog with per-file workers and reuses snapshots across edits; the Lean source describes incremental reuse and per-file process isolation. This is the best existing interface to study for interactive/IDE feedback, but it is not a drop-in batch verifier and assumes an editor-like workspace session. [Lean language server design](https://github.com/leanprover/lean4/blob/master/src/Lean/Server/README.md), [Lean incremental processing API](https://github.com/leanprover/lean4/blob/master/src/Lean/Language/Basic.lean)

**Inference:** Aegis could technically embed or link Lean, but a production Rust integration would need to ship or locate a matching Lean runtime, preserve compatibility with the project's exact toolchain and compiled `.olean` files, handle OS-specific linking, and initialize the project's search paths/plugins. The official docs expose Lean APIs and linking support, but do not establish a stable, version-independent Rust embedding ABI. This would increase Aegis's binary/package matrix and maintenance surface while bypassing Lake's project-aware incremental build/cache layer.

**Recommendation:** Use an argument-vector subprocess boundary (`lake ...`), not shell concatenation and not an in-process runtime. Keep the Aegis default binary free of a bundled Lean runtime. If latency later proves unacceptable, add a persistent worker or Lean server adapter behind the same structured protocol; do not start there.

### Project configuration needs conservative semantics

**Verified:** A Lake project commonly has `lean-toolchain` plus either `lakefile.toml` or `lakefile.lean`; the manifest records resolved dependencies. TOML is declarative. `lakefile.lean` is executable Lean configuration and supports custom build logic and side effects. Lake may elaborate/reload the configuration when building. `lake update` can fetch and update Git dependencies. [Lake configuration and builds](https://github.com/leanprover/reference-manual/blob/main/Manual/BuildTools/Lake.lean), [Mathlib project setup](https://github.com/leanprover-community/mathlib4/wiki/Using-mathlib4-as-a-dependency)

**Recommendation:** In project-audit mode, use file presence and parse only declarative formats with bounded readers. Recognize roots by `lean-toolchain` plus a Lake config; accept nested roots and monorepos; report ambiguous or unsupported layouts as such. Do not execute `lakefile.lean`, `lake update`, package hooks, Lake lint/test drivers, or arbitrary scripts during a static project audit. For CI evidence, report only observed workflow commands/configuration and avoid claiming that a workflow reliably covers every theorem.

## Suggested implementation plan

### Phase A — project discovery and configuration inventory (fast, no Lean process)

- Add a `formal-verification` project-audit surface distinct from per-file pattern findings.
- Discover zero, one, or multiple Lean roots under a scanned directory; honor `.aegisignore`, maximum depth/size, symlink policy, and cancellation.
- Record evidence: root path, toolchain pin, Lake config kind, manifest presence, Lean source count, GitHub Actions references to Lake, and selected user policy files.
- Emit normalized statuses such as `detected`, `not_detected`, `ambiguous`, and `unsupported`. Do not convert a missing workflow/lockfile into a claim that proofs are invalid.
- Add fixtures for nested projects, monorepos, missing pins, TOML/Lean configs, malformed manifests, symlink escapes, ignored directories, and workflow command variants.

### Phase B — explicit fast Lean check (no implicit setup)

- Add a separate CLI switch/subcommand (for example, `aegis verify lean`) and a policy object with `mode = never | changed | target | full`, timeout, target allow-list, executable path, and optional offline mode. Keep `never` as default.
- Require a detected root and a parseable exact `lean-toolchain` pin. Resolve an already-installed toolchain; return `toolchain_missing`/`toolchain_mismatch` instead of invoking elan to download one.
- First prove `lake lean <file>` for changed-file local checks. For CI use explicit Lake module/target names supplied by the repository profile; use `lake build` only where a full build is intentionally accepted.
- Execute from the project root with an argv array, bounded output, timeout/process-group cleanup, controlled environment, no inherited credentials where possible, no network by default, and isolated writable build/cache paths for untrusted runs.
- Use structured result states: `passed`, `lean_failed`, `setup_failed`, `timed_out`, `cancelled`, and `unsupported`; include toolchain, target, duration, and source/manifest hashes. Do not collapse setup errors or “no Lean installed” into a pass.
- Incrementality belongs to Lake's traces and caches. Add Aegis-side caching only after profiling; key it by full toolchain/config/manifest/target/dependency closure, never by a weak filename-only key.

### Phase C — theorem axiom policy adapter (project-owned semantics)

- Offer an optional project-provided Lean audit executable/module or documented convention for printing selected declarations and transitive axiom sets.
- Let the project provide theorem names and allowed axioms. Preserve Lean's standard axioms as policy-controlled entries; separately classify `sorryAx`, custom axioms, and native evaluation assumptions.
- Treat successful `lake build` as compilation evidence only. Keep claim-to-proposition review outside automated pass/fail.
- Validate this adapter against a small real Lean project and deliberate positive/negative axiom fixtures before suggesting it as a required gate.

The current Lake reference's external-checker example (`lake comparator`) follows this project-owned shape: a theorem configuration, an allowed-axiom policy, kernel acceptance, and explicit assumptions about trusted imports/configuration and sandboxed builds. It is a precedent for the contract, not a universal Aegis dependency. [Lake external checker documentation](https://github.com/leanprover/reference-manual/blob/main/Manual/BuildTools/Lake.lean)

### Phase D — CI integration and performance qualification

- Ship a reusable example workflow using `pull_request`/`push`, read-only `contents: read`, SHA-pinned actions, no secrets, explicit timeout and target selection, and cache permissions appropriate for untrusted forks.
- Keep the source scanner and project inventory on every normal Aegis run. Make Lean execution opt-in initially; let repository owners promote it to a required status check after runtime measurements.
- Measure no-Lean, warm-cache, and cold-cache paths, including setup time, cache hit rate, bytes downloaded, and p50/p95 duration. Set a published budget before broad rollout (suggested initial target: under 5 seconds for the static project audit; under 60 seconds warm for a small configured Lean target, to be validated rather than assumed).
- Test with multiple toolchains, Mathlib and non-Mathlib projects, a fork PR, cancelled/time-limited builds, malformed manifests, and absent Lean. Prove that process trees and temporary files are cleaned up.

## Risks and unknowns

- Lake artifact cache APIs are evolving/experimental in the current reference; Aegis should not depend directly on an unstable internal cache format.
- A generic Aegis policy cannot know which theorem declarations matter or which custom axioms a project accepts. That mapping must be supplied by the project.
- Dynamic Lake configuration and custom syntax/plugins mean source-only parsing cannot fully infer targets, dependencies, or behavior.
- Public Mathlib cache availability, transfer size, hit rate for arbitrary downstream commits, and latency depend on project/toolchain/cache state; benchmark before promising a speedup.
- No Lean executable or project was installed/run as part of this research. Runtime compatibility, exact timing, and a stable embedding/ABI contract remain unverified.

## Primary sources

- Lean build tools and Lake overview: <https://github.com/leanprover/reference-manual/blob/main/Manual/BuildTools/Lake.lean>
- Lake reference (incremental builds, caches, project config, commands): <https://github.com/leanprover/reference-manual/blob/main/Manual/BuildTools/Lake.lean>
- Lean frontend API and incremental state: <https://github.com/leanprover/lean4/blob/master/src/Lean/Elab/Frontend.lean>
- Lean language-server architecture and incremental reuse: <https://github.com/leanprover/lean4/blob/master/src/Lean/Server/README.md>, <https://github.com/leanprover/lean4/blob/master/src/Lean/Language/Basic.lean>
- Lake executable configuration/linking: <https://github.com/leanprover/lean4/blob/master/src/lake/Lake/Config/LeanExe.lean>
- Lake shared library/executable linking: <https://github.com/leanprover/lean4/blob/master/src/lake/Lake/Build/Common.lean>
- Mathlib cache README: <https://github.com/leanprover-community/mathlib4/blob/master/Cache/README.md>
- Mathlib dependency setup: <https://github.com/leanprover-community/mathlib4/wiki/Using-mathlib4-as-a-dependency>
- GitHub Actions dependency caching and cache security: <https://docs.github.com/en/actions/concepts/workflows-and-actions/dependency-caching>
- GitHub Actions dependency cache reference: <https://docs.github.com/en/actions/reference/workflows-and-actions/dependency-caching>
- GitHub Actions secure use: <https://docs.github.com/en/actions/reference/security/secure-use>
