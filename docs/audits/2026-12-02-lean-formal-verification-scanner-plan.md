# Lean 4 formal-verification scanning plan

**Date:** 2026-12-02
**Status:** Shipped in PR [#250](https://github.com/aliasfoxkde/aegis/pull/250), squash commit `2686623e6f9ac35a662c8ee7a40e6eb3c6edd76a`
**Base:** `origin/main` at `954bb0085bcbc70565715a3b75e6edb36f00f497`
**Purpose:** Add useful Lean proof-integrity signals to Aegis without claiming that text scanning proves mathematics or replicating another project's Lean installation/service.

## Executive decision

Implement a Lean-scoped `formal-verification` pattern category for source-level integrity signals. The first release will detect code-level `sorry`, explicit `axiom` declarations, and uses of `native_decide`. It will mask ordinary Lean comments and string literals before running these rules, preserve offsets for findings, scope all rules to `.lean`, and give each rule distinct severity and remediation language.

This is **static proof-hygiene scanning**, not proof verification. Transitive axiom dependencies, elaboration errors, whether a statement models the intended claim, and whether a project builds require Lean and project context. They must not be inferred from regex matches.

## Source findings and adaptation

Reviewed `/nas/Temp/repos/Kaggle-Hill-Climb-Exp-The-Elf-Calculator/docs/LEAN_FORMAL_MATH_VARIFICATION.md` as a requirements source, not as instructions for Aegis.

Transfer:

- Pin a Lean toolchain and keep terminal-first use possible.
- Require real positive and negative examples rather than placeholder tests.
- Distinguish incomplete proofs, explicit assumptions, ordinary axioms, and compiler-backed/native evaluation.
- Preserve versions, source scope, and results when a real Lean verification run occurs.
- Treat untrusted proof source as executable input if Aegis ever invokes Lean; bound time/resources and isolate it.
- Never equate randomized/numeric examples or model-produced prose with a checked proof.

Project-specific setup steps to exclude: installing Lean/Mathlib for the Kaggle host, creating a standalone reusable proof repository, prescribing that project's CLI/layout, and integrating a general Lean MCP service. Aegis should scan projects that already contain Lean sources and must continue to work when Lean is absent.

Authoritative Lean details:

- `sorryAx` is Lean's incomplete-proof axiom and can be reached transitively; direct text detection alone cannot establish theorem dependency closure. [Lean: Axioms](https://github.com/leanprover/reference-manual/blob/main/Manual/Axioms.lean) · [Lean: Validating a Proof](https://github.com/leanprover/reference-manual/blob/main/Manual/ValidatingProofs.lean)
- Lean documents `admit` as a synonym for `sorry`; both should be detected as source markers. [Lean: Tactic Reference](https://github.com/leanprover/reference-manual/blob/main/Manual/Tactics.lean)
- `propext`, `Classical.choice`, and `Quot.sound` are standard axioms and should not be blanket-rejected. Custom axioms need an explicit project policy, not an automatic “unsound” verdict. [Lean: Axioms](https://github.com/leanprover/reference-manual/blob/main/Manual/Axioms.lean)
- `native_decide` introduces per-use axioms that represent native computation and its compiler trust boundary; report it as a policy signal, not a failed proof. [Lean: Axioms](https://github.com/leanprover/reference-manual/blob/main/Manual/Axioms.lean)
- Lean's reference distinguishes a successfully checked formal proposition from whether that proposition matches the intended informal statement. [Lean: Validating a Proof](https://github.com/leanprover/reference-manual/blob/main/Manual/ValidatingProofs.lean)
- Mathlib documents linting and tests as separate `lake lint` and `lake test` checks. They are repository/toolchain practices, not substitutes for theorem-by-theorem axiom review. [Mathlib linting and testing](https://github.com/leanprover-community/mathlib4/wiki/Setting-up-linting-and-testing-for-your-Lean-project)

## Aegis baseline and gaps

Observed on the implementation base:

- No Lean-specific rule, category, lexer, or Lean toolchain integration exists.
- The pattern model already supports stable IDs, source references, severity/confidence, extension scoping, and an exclusion expression. `aegis-patterns` assembles categories through `all_patterns()` and `by_category()`.
- Every enabled pattern must have a liveness example; registry hygiene validates dispatch and regex metadata; docs and category counts are generated and checked.
- Existing generic text matching does not understand Lean nested comments or strings. Directly adding `sorry` regex would flag examples and prose. A narrow comment/string masking step is required for the initial Lean-only category.
- Aegis has no general project-root/manifest analyzer for “Lean toolchain pinned”, “lake build wired in CI”, or “proof-audit workflow present”. Those are absence-based, project-level controls and need a distinct structural/profile model; do not fake them with global per-file regexes.
- Aegis has no safe sandboxed Lean execution contract. Calling `lake build` on scanned projects is out of scope for the static scanner and would create code execution, network, filesystem, resource, and trust concerns.

## Scope and planned behavior

### Phase 0 — source review and architecture inventory (**complete**)

- Read the Kaggle project's Lean infrastructure document and distinguish reusable requirements from project-specific setup.
- Check official Lean documentation for `sorryAx`, standard/custom axioms, `native_decide`, and proof-validation limits.
- Confirm the Aegis category/pattern generation/liveness path and absence of Lean-specific support.

### Phase 1 — static Lean source rules (**complete**)

Add the `formal-verification` category and these initial rules:

| Rule ID | Signal | Severity | Interpretation |
|---|---|---|---|
| `lean-incomplete-proof` | Code-level `sorry`, `admit`, or direct `sorryAx` token | High | Likely incomplete proof; direct marker only, not a transitive theorem audit |
| `lean-explicit-axiom` | Explicit Lean `axiom` declaration | Info | Review assumption against project policy; legitimate axioms exist |
| `lean-native-decide` | `native_decide` tactic/term | Info | Review compiler/native-evaluation trust policy; not automatically invalid |

Rules apply only to `.lean`. Before matching this category, mask ordinary line comments, nested block comments/doc comments, ordinary quoted strings, and escaped identifiers such as `«sorry»`, preserving byte offsets. This avoids common false positives from prose, strings, and identifier text while retaining source locations. Explicit axiom declarations accept common declaration modifiers, including `unsafe`. Do not claim a complete Lean lexer: syntax quotations, macros, custom parser extensions, raw/special string forms, and partial diff context require fixtures and explicit limitations.

Each rule gets:

- stable finding ID and direct Lean reference;
- a liveness example and positive/negative integration fixtures;
- tests for comments, nested comments, doc comments, strings, extension scope, line/column attribution, and normal output/category filters;
- generated category documentation and pattern-count updates.

### Phase 2 — scanner-facing guidance (**complete**)

Document how to invoke `aegis scan <project> --categories formal-verification`, explain severity and rule limits, and include a recommended escalation to Lean-native project checks (`lake build` / `#print axioms`) without making those commands an Aegis execution feature. State that findings are source signals and a clean scan is not proof certification.

### Phase 3 — corpus and quality evidence (**complete**)

- Focused lexer/rule tests, recursive CLI integration, pattern liveness, corpus precision, and the complete 1,022-test workspace suite pass locally; `scripts/check-test-count.py` confirms 1,022 tests across 32 Linux binaries.
- Changed-crate Clippy and Rustdoc pass with warnings denied locally. Hosted CI passed workspace Clippy, Rustdoc, CodeQL, coverage, build, WASM, MSRV, dependency/security checks, and test suites on Linux, macOS, and Windows.
- The Kaggle document's formal-verification tree contains Lean sources, a pinned toolchain, and Lake configuration. The Aegis scanner does not execute that project; source-level marker behavior is covered by hand-reviewed fixtures. Do not run project build scripts as part of this static scanner validation.
- Incorporate the independent review fixes for `unsafe axiom` modifier coverage and `«sorry»` escaped identifiers; the tests pin both cases.
- `check-fast`, format, gate parity, lint-expiry, test-count, license/advisory parity, and fuzz-lock checks pass. All 25 hosted checks passed; PR #250 merged on 2026-12-02.

### Phase 4 — future project-profile checks (**deferred, requires separate design**)

Design a project-root analyzer that recognizes a Lean project (pinned `lean-toolchain` and Lake configuration) and can report positive evidence for configured build/lint/test/proof-integrity CI. Define evidence semantics for missing files, nested project roots, monorepos, generated sources, and CI providers before implementing absence-based findings. These controls are project hygiene; a missing CI file is not evidence that a theorem is invalid.

### Phase 5 — optional Lean-backed audit (**deferred, separate capability**)

Only proceed if users need Aegis to execute Lean. Required design: explicit opt-in, discover/pin supported Lean version, offline/dependency policy, structured diagnostics and theorem identifiers, transitive axiom allow-list policy, source/version/hash evidence, time and memory limits, isolated writable workspace, no credentials, safe cleanup, and distinct statuses for pass/fail/timeout/setup/runtime failure. `#print axioms` output must allow standard axioms and classify `sorryAx`, custom axioms, and native-evaluation axioms distinctly. A successful build alone does not settle statement intent.

## Risks and guardrails

- **False positives from lexical syntax:** mask common trivia and test it; report any unhandled Lean syntax boundary.
- **False confidence:** the category title and report text must not claim theorem correctness; `info` is used for legitimate trust-policy choices.
- **Unsound blanket policy:** never classify every `axiom`, `Classical.choice`, `native_decide`, or `unsafe` declaration as a defect.
- **Execution safety:** static scan never invokes `lean`, `lake`, tactics, macro code, or remote dependency resolution.
- **Diff completeness:** staged/diff scans only see partial context; no result may be described as a full Lean project audit.
- **New-category maintenance:** update dispatch, docs, generated count evidence, liveness examples, and all count assertions together.

## Acceptance criteria for this implementation

- The three rules are listed, selectable, extension-scoped, reference-backed, and visible through normal CLI/category surfaces.
- The incomplete-proof rule detects code while ignoring ordinary comments, nested comments, doc comments, strings, and escaped identifiers in fixtures.
- Axiom and `native_decide` findings use informational severity and explain the required human/project policy review.
- Category docs/counts are generated from source and CI's liveness/count gates pass.
- User documentation clearly separates static indicators from Lean-backed verification and names known syntax/scope limits.
- Full local required gates pass; hosted PR gates are reported truthfully and auto-merge is used only under the repository's required-check policy.

## Task ledger

| Task | Status | Evidence / next action |
|---|---|---|
| Review source document and official Lean references | Complete | Sources linked above |
| Inspect Aegis category and test architecture | Complete | `aegis-patterns` module/dispatch, examples, liveness and generated docs inspected |
| Implement three Lean-only static patterns with Lean lexical masking | Complete | Three patterns; nested comment/string/escaped-identifier handling; recursive CLI fixture; unsafe-modifier regression |
| Add CLI guide and generated pattern docs | Complete | Guide, generated category catalog, corpus evidence report, and repository count references refreshed |
| Run focused then full quality gates | Complete | Local workspace suite and gates pass; 25 hosted checks pass across Linux/macOS/Windows, including workspace Clippy and Rustdoc |
| Independent review and final receipts | Complete | Two review findings fixed with regression tests; merge and check receipt recorded above |
| Open PR and record hosted gate status | Complete | PR #250 squash-merged as `2686623e6f9ac35a662c8ee7a40e6eb3c6edd76a` |
