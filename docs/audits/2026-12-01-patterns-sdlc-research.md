# Aegis patterns and SDLC research — 2026-12-01

Access date for all linked online sources: **2026-12-01**. This note records primary-source facts, the repository snapshot inspected, and recommendations inferred from their intersection. It is not a new code audit or a claim that a framework is fully implemented.

## Repository snapshot

- The repo documents 677 shipped patterns across 35 categories. A pattern uses the Rust `regex` syntax plus scopes, excludes, severity/confidence metadata, and (for some analyses) AST checks. Each shipped pattern has an example exercised by a liveness test. The pattern docs explicitly explain regex limits such as no lookarounds and the bounded context visible to excludes ([`docs/PATTERNS.md`](../PATTERNS.md), [`docs/patterns/README.md`](../patterns/README.md)).
- CI already runs format, Clippy with `-D warnings`, rustdoc, workspace tests on Linux/macOS/Windows, release build, WASM build, coverage, dependency audit/deny, CodeQL, and scheduled fuzz targets ([`.github/workflows/ci.yml`](../../.github/workflows/ci.yml), [`docs/CODING_STANDARDS.md`](../CODING_STANDARDS.md)). Workflow actions are pinned to full commit SHAs in the inspected CI workflow.
- The docs describe multiple test contracts, including pattern liveness, corpus precision/recall, wire conformance fixtures, and test-count drift checks ([`docs/PLAN.md`](../PLAN.md), [`AGENTS.md`](../../AGENTS.md)). A repository file-list search for `*.feature`, `*gherkin*`, and `*cucumber*` returned no matches. That is evidence that no such files are currently tracked under the searched tree, not a claim about every possible generated or ignored file.

## 1. Gherkin / Cucumber as executable behavior specifications

### Source facts

- Cucumber describes Gherkin as structured plain text for executable specifications. Cucumber executes scenarios through step definitions and reports scenario success/failure; feature files are typically versioned beside software. Its reference characterizes scenarios as examples, tests, documentation, and executable specifications; `Given` establishes context, `When` an event, and `Then` an observable result. The reference recommends short scenarios and hiding implementation details in step definitions. ([Cucumber introduction](https://cucumber.io/docs/), [Gherkin reference](https://cucumber.io/docs/gherkin/reference/))
- Gherkin syntax alone does not execute behavior: the implementation must provide matching step definitions. Cucumber reports undefined steps when no definition matches. ([Cucumber API reference](https://cucumber.io/docs/cucumber/api/))

### Recommendation / inference

Because this repository has no tracked Gherkin feature files but already tests many contracts directly, introduce Gherkin only if it improves shared review of user-visible workflows. Good candidate scenarios would assert observable CLI or wire behavior (input/configuration, invocation, exit status or response/report), while leaving low-level parser, rule corpus, and invariant coverage in Rust tests. Keep each scenario small and ensure every step is bound to executable code; a prose-only `.feature` file would not provide the promised behavior check. In this Rust workspace, compare the maintenance and toolchain cost of a Cucumber runner against direct Rust integration tests before making it a required CI gate.

## 2. Software supply-chain / DevOps controls and scanning

### Source facts

- NIST SSDF 1.1 groups practices as Prepare the Organization, Protect the Software, Produce Well-Secured Software, and Respond to Vulnerabilities. It is designed to be integrated into an SDLC and covers protection of software components, verification of third-party components, build/packaging security, testing, and vulnerability response. ([NIST SP 800-218](https://csrc.nist.gov/pubs/sp/800/218/final), [NIST SSDF project](https://csrc.nist.gov/Projects/ssdf))
- SLSA separates Source and Build tracks. Its build provenance records which entity built a package, the process, and inputs; higher levels add signed provenance and stronger hosted-build protections. SLSA says consumers need expectations against which to verify provenance. ([SLSA levels v1.1](https://slsa.dev/spec/v1.1/levels), [SLSA provenance v1.1](https://slsa.dev/spec/v1.1/provenance), [SLSA source requirements v1.2](https://slsa.dev/spec/v1.2/source-requirements))
- GitHub documents that pinning workflow actions to verified commit SHAs keeps the referenced action code fixed; tags can move. ([GitHub: locking workflow dependencies](https://docs.github.com/en/actions/how-tos/secure-your-work/lock-workflow-dependencies))
- `actionlint` validates GitHub Actions workflow syntax, expressions, action inputs/outputs, and several security-sensitive patterns; it can invoke ShellCheck for embedded shell. ShellCheck analyzes shell scripts for likely bugs and portability issues. ([actionlint](https://github.com/rhysd/actionlint), [ShellCheck](https://github.com/koalaman/shellcheck))
- In the inspected tree, CI pins actions by SHA, runs dependency advisory/license/bans checks and CodeQL, and Aegis has a supply-chain scan workflow. `AGENTS.md` describes cargo-audit/cargo-deny as CI gates. These are concrete controls but do not, by themselves, establish a SLSA level or prove release provenance verification.

### Recommendation / inference

Use SSDF as a practice checklist and SLSA as an artifact/source provenance model, rather than treating a repository scanner as a complete supply-chain program. For Aegis, map the existing gates to SSDF tasks, then identify uncovered controls such as release provenance generation and consumer verification, dependency update/response ownership, or source-history protections. Treat full-SHA action pinning, dependency scanning, static analysis, and artifact provenance as complementary controls: each addresses a different part of the chain. Any claim of a SLSA level should be made only after checking the applicable track requirements and evidence. Add `actionlint` and ShellCheck as workflow/script quality gates after checking their findings against the existing pinned-action and least-privilege policy.

## 3. Strict Rust linting / fast test workflows

### Source facts

- Clippy is a collection of Rust lints for common mistakes and code improvement. The official docs distinguish lint groups; `clippy::all` and `clippy::pedantic` are not the same as the `restriction` group, whose lints intentionally restrict language constructs. ([Clippy overview](https://doc.rust-lang.org/stable/clippy/), [lint list](https://doc.rust-lang.org/stable/clippy/lints.html), [usage](https://doc.rust-lang.org/stable/clippy/usage.html))
- Cargo's `--locked` option fails if dependency resolution would modify the lockfile, supporting deterministic CI dependency selection. Cargo's `--jobs` controls build jobs, while test-harness threads control test execution; these are separate concurrency controls. Cargo also documents `cargo build --tests --keep-going` to compile many test targets and `cargo test --tests --no-fail-fast` to run them while collecting failures. ([Cargo test command](https://doc.rust-lang.org/cargo/commands/cargo-test.html))
- `cargo-nextest` is an alternative Rust test runner with per-test process execution, configurable fail-fast/retries, JUnit output, and test partitioning/sharding. Its project documents these features; its performance statement (up to 3x faster) is the project’s own claim and should be measured on the target repository. ([nextest running tests](https://nexte.st/docs/running/), [CI partitioning](https://nexte.st/docs/ci-features/partitioning/), [nextest home](https://nexte.st/))
- cargo-fuzz exposes an explicit target-triple option, so CI can select the GNU host target where the sanitizer runtime is available rather than relying on its default target selection. ([cargo-fuzz target option source](https://raw.githubusercontent.com/rust-fuzz/cargo-fuzz/main/src/options.rs), [cargo-fuzz sanitizer requirements](https://github.com/rust-fuzz/cargo-fuzz))
- Aegis already applies `-D warnings` with the workspace lint policy, checks formatting/docs, uses locked CI commands, and runs the full suite across three operating systems. Its full test gate and explicit count checks make broad coverage a deliberate existing contract.

### Recommendation / inference

Keep the current full-workspace, multi-OS gate as authoritative. If local feedback time is a concern, measure the current test/build bottlenecks first, then pilot a faster runner or local profile without silently dropping doctests, integration tests, target coverage, or platform-specific tests. `cargo-nextest` can improve test scheduling/reporting and partition CI, but it does not remove compilation cost and should be compared empirically with Cargo's runner. Retain strict linting as an enforced gate; use narrowly scoped, owned suppressions rather than blanket lint-group changes. A warning-free lint run is evidence about selected static rules, not proof that the program is vulnerability-free.

## 4. AI security / limits of pattern matching

### Source facts

- OWASP's LLM Top 10 identifies distinct risks including prompt injection, insecure output handling, training data poisoning, model denial of service, and supply-chain vulnerabilities. Its 2025 supply-chain entry discusses compromised model repositories and dependency risks and recommends component scanning, management, and patching. ([OWASP Top 10 for LLM Applications](https://genai.owasp.org/llm-top-10/), [LLM03:2025 Supply Chain](https://genai.owasp.org/llmrisk/llm032025-supply-chain/))
- NIST's Generative AI Profile recommends governing, mapping, measuring, and managing GAI risks, and explains that suggested actions depend on actor and use context. It is a risk-management profile, not a source-code signature catalog. ([NIST AI 600-1](https://www.nist.gov/publications/artificial-intelligence-risk-management-framework-generative-artificial-intelligence))
- NIST's developer verification guidance notes that analyzer findings can be false positives or insignificant in context and often require assessment to determine whether a weakness is real or mitigated. NIST's static-analysis research also describes both false positives and false negatives as inherent limitations. ([NIST IR 8397](https://nvlpubs.nist.gov/nistpubs/ir/2021/NIST.IR.8397.pdf), [NIST evaluation of bug finders](https://www.nist.gov/publications/evaluating-bug-finders-test-and-measurement-static-code-analyzers))
- Aegis documents AI-related source-pattern categories, including `ai-detection`, `ai-safety`, `ai-slop`, and `llm-guardrails`; it labels AI-generation markers as informative and explicitly says they are triage signals, not verdicts ([pattern catalog](../patterns/README.md)).

### Recommendation / inference

Maintain a clear boundary: Aegis can identify source-level indicators and known code/configuration shapes, but regex or static AST analysis cannot determine model intent or reliably establish runtime safety from source text alone. Do not present AI markers as proof that code was generated by AI, or a clean scan as evidence that an AI system resists prompt injection, data poisoning, unsafe tool use, or output-handling failures. Tie AI-related rules to a stated threat model, precise examples and counterexamples, rule-level precision/false-positive review, and runtime/system testing appropriate to the deployment. Keep risk-management obligations (governance, data/model provenance, access controls, monitoring, and incident response) distinct from pattern detections.

## 5. MCP protocol version freshness

### Source facts

- The official MCP specification currently describes a stateless base protocol with self-contained requests and per-request capability negotiation. The 2026-07-28 release introduced that modern protocol era; prior revisions use the initialize handshake. ([MCP 2026-07-28 specification](https://modelcontextprotocol.io/specification/2026-07-28), [official 2026-07-28 release](https://blog.modelcontextprotocol.io/posts/2026-07-28/))
- Aegis's MCP protocol module currently lists `2024-11-05`, `2025-03-26`, and `2025-06-18` as supported, with initialize-handshake negotiation. It does not list `2025-11-25` or implement the 2026 `server/discover` / per-request envelope lifecycle ([`crates/aegis-mcp/src/protocol.rs`](../../crates/aegis-mcp/src/protocol.rs)).

### Recommendation / inference

Treat this as an interoperability/version-policy gap, not as a version-string change. Compare Aegis's initialize path, capabilities, errors, and wire fixtures to the latest handshake revision first; then assess the 2026 stateless lifecycle as a separate transport/API design. Until a compatibility matrix and conformance evidence exist, document only the revisions the server has actually tested.

## Sources and date

All online sources above were accessed **2026-12-01**. They are linked directly to the standards bodies or project documentation that own the guidance; repository statements are based on the working tree present on that date.
