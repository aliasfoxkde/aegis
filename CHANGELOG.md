# Changelog

All notable changes to Aegis are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versioning follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). Binary assets for
every release are attached to the matching GitHub release.

## [Unreleased]

## [0.6.7] - 2026-12-14

### Fixed

- CSS hexadecimal color literals are treated as complete tokens by the
  `magic-number` rule, so colors no longer trigger numeric-literal findings;
  genuine numeric controls such as a 15,000 ms timeout remain detectable.
- The scheduled benchmark trend script now propagates report-parser errors
  while still accepting grep's normal no-match status.
- The HITRUST pattern now links to its framework overview page instead of
  the site root, which rejects automated link checks.
- The changed-file security workflow now invokes the CLI in explicit
  `--file` mode. A bare file path selected directory-scan mode and returned
  exit code 1 before writing a receipt; because the workflow accepts 1 as
  the findings result, unsupported files could pass without being inspected.
  Per-file read and decoding errors now produce incomplete receipts with
  exit code 3 as well, rather than generic exit 1 errors.
- Prompt-injection pattern references now point to OWASP's maintained
  prevention guidance instead of the intermittently failing
  `www.promptguard.com` host.

### Added

- The CLI can emit JUnit XML with `--format junit` for CI test-report
  ingestion. Findings become failed testcases; clean scanned files are
  represented by a passing summary testcase. Matched source content is omitted.

- Path classification now reaches every finding, not only the ones a
  file scan produced. `--env`, `--diff`, `--stdin`, `--staged`, and the
  statistical anomaly pass classify their findings against the same
  rules as a directory scan, so a `--classify-path` rule applies to
  content that arrives through any entry point.

### Changed

- Release and runtime container images now pin multi-platform base image
  digests. The release builder pins `cargo-zigbuild` and verifies the Zig
  archive checksum; Debian apt package resolution remains time-dependent.

- **The scan modes are exclusive.** `--file`, `--env`, `--stdin`,
  `--diff`, and `--staged` may not be combined: doing so is a usage
  error (exit code 2). The modes used to be picked by a silent
  precedence chain, so a user who asked for two scans got one of them
  and no notice that the other was dropped.

- **`--file` refuses a directory.** The flag means "scan this one
  file"; a directory under it was scanned as a whole tree, which
  reported work nobody asked for. Drop `--file` to scan the tree.

- **Scanning an empty directory exits 0.** The receipt records the
  scan root as an analyzed inspection unit, so "nothing to inspect" is
  reported as a completed inspection rather than as an unproven one.
  Pipelines that scan an empty build directory no longer fail with
  exit code 3.

### Removed

- **`aegis update --force`.** Patterns ship inside the binary, so there
  is nothing for the flag to force. It was accepted and ignored; it is
  now a usage error.

- **The core `ScanOptions::diff_file` field.** It was set by the CLI
  and read nowhere in `aegis-core`, because the diff route calls
  `Scanner::scan_diff` directly.

## [0.6.6] - 2026-11-24

### Fixed

- A release is now byte-reproducible regardless of the directory it is
  built in. The absolute build path was compiled into the binaries - it
  appears in the panic locations - so two builds of one tag at different
  paths produced different binaries and different tarball digests even
  though the code was identical; the `v0.6.5` cross-build measured
  exactly that, for the workspace path and for the dependency sources
  under the cargo home alike. `scripts/release/build.sh` now remaps both
  prefixes out of the compiled paths, so the same tag yields the same
  bytes wherever it is built.

- The two XXE rules (`xml-external-entity` and
  `security-hardening-xml-external-entity`) no longer read prose as an
  entity declaration. They matched `SYSTEM\s+"` and `PUBLIC\s+"`, and
  `\s` matches a newline, so a line that ended in the word "system"
  followed by a quoted string on the next line was reported as an
  external-entity payload - the matched content was the text
  `system\n    "`. The whitespace between the keyword and the quoted
  identifier is horizontal and on the same line in a real declaration,
  so the rules now accept only `[ \t]+`. A real
  `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>` is
  still reported critical by both rules.

## [0.6.5] - 2026-11-17

### Added

- **Path classes.** `--classify-path GLOB=KIND` classifies a path so
  the findings below it are reported at low severity instead of at the
  pattern's own severity, and carry the class as a tag. `KIND` is `docs`
  or `fixture`; the flag repeats for more rules, and a profile file
  carries the same rules. A rule is validated before use: a glob that
  does not compile is an error, not a rule that quietly matches
  nothing. Secret findings keep their severity under a path class — a
  credential in a documentation file is still a credential — and carry
  the class as a tag.

- **Inline synthetic annotations.** `aegis:synthetic -- <reason>` on a
  line, or `aegis:synthetic-file -- <reason>` for a whole file, marks
  a deliberate example. The finding is kept, tagged `synthetic`, and
  reported at low severity: visible in the report, no longer competing
  with real signals.

- **Secret triage.** A finding in the `secrets` category now carries a
  verdict — `likely_real`, `likely_placeholder`, or `uncertain` — with
  the confidence behind it and the signals that produced it: published
  vendor examples, placeholder markers, template shapes, repeated
  characters, and entropy. The verdict never quotes the value it
  judged; the reasons name the signal only, because a report that
  names a fragment of the credential is itself a disclosure. The
  verdict appears in the human and JSON reports and in the SARIF
  output. See `docs/guides/TRIAGE.md`.

- A patch-coverage floor now runs on every build. The project-wide floor
  barely moves when a change adds one uncovered file, so a pull request
  could add uncovered lines and stay green, and `codecov.yml`'s `patch`
  target was never evaluated by anything (no `CODECOV_TOKEN`, so every
  Codecov upload fails and is ignored). `scripts/patch-coverage-floor.py`
  intersects the lines a diff adds with the hit counts in the same lcov
  report and fails the Coverage job below the floor, which starts at the
  90% `codecov.yml` already declares. The diff is taken against the merge
  base, so a branch that lags its base still measures against the fork.
  `scripts/check-gate-parity.py` tracks the floor, so it cannot be
  lowered or removed quietly — and its codecov-target reader, which
  stopped a scope's body at the next key of any kind and therefore never
  reached the `target:` line, now reads a scope's body to the next line
  at the same indentation.

- New `ai-slop` detection category (7 rules) flagging LLM-prose style
  tells in source trees: em dashes and other typographic punctuation
  (curly quotes, the single-character ellipsis), AI attribution footers
  (`Generated with …`, `Co-Authored-By: …` — medium confidence, since
  they are provenance records), chat-transcript openers ("You're
  absolutely right", "Certainly!"), and the recycled narrative/hype
  lexicon ("delve into", "rich tapestry", "harness the power"). Every
  rule is `info` severity — reported, but never contributing to the
  risk score or the exit code — with low confidence per the honesty
  contract of the sibling `ai-detection` category: triage signals, not
  verdicts. A file where several slop rules fire at once is the real
  signal.

- The daemon and the MCP server now take an operator configuration at
  startup. `AEGIS_DAEMON_CONFIG` and `AEGIS_MCP_CONFIG` name the same JSON
  profile document the CLI reads with `aegis --config <file>`; the
  categories, severity threshold, anomaly detectors, and path classes in
  it are applied before the daemon binds its socket and before the MCP
  server answers, so a deployment can choose what it scans for without a
  code change. A configuration that cannot be applied stops the process
  rather than leaving it serving scans it was not configured for, and an
  empty variable is refused instead of being read as "no configuration".
  The configuration stays operator-side: no request over either protocol
  changes it, because a client that could set the severity threshold or
  the category list could weaken the scan it was asked for. Applying a
  configuration also marks the rule set as built, so the first request no
  longer compiles the whole rule set a second time.

### Changed

- Scan exit status now honors both receipt completeness and the finding
  policy, decided from the scan's own `ScanReceipt` so the exit can never
  disagree with the evidence a downstream gate validates. A complete scan
  exits `0` (clean, informational findings excluded) or `1` (blocking
  findings) as before; a scan whose receipt does not certify that every
  required inspection completed — an unreadable required file, a
  size-limit skip, a binary no analyzer covers, or nothing inspected at
  all — now exits `3` instead of passing as clean with zero findings.
  Consumers that branch on non-zero fail closed unchanged; exit `3` makes
  "findings reported" separable from "the scan could not inspect what it
  was asked to inspect", and `ScanReceipt::allows_safe()` alone still
  never means clean. `--staged` scans now record the same style of
  inspection-ledger evidence as every other mode (the index enumeration
  as a required analyzed unit, per-blob analyzed/excluded/unsupported
  units), so a pre-commit receipt proves what the pass inspected and a
  staged binary blob no longer exits as a clean commit. `docs/guides/CLI.md`
  and `PLATFORM_INTEGRATION.md` document the new code; the GitHub scan
  workflows already classified any exit beyond `0`/`1` as `BLOCKED`.

### Fixed

- A path class never matched anything on Windows. A rule is written with
  `/`, the separator a configuration file carries on every platform, but
  the path the scanner matched it against was the one the operating system
  built, which uses `\` on Windows. Every rule was therefore inert there,
  and a documentation or fixture path stayed reported as an ordinary
  finding. The path is now put into `/` before it is matched. A backslash
  is still a legal character in a file name on Unix, so only the
  platform's own separator is replaced.

- The daemon and the MCP server each held a configuration they never
  applied. The categories, severity threshold, anomaly detectors, and path
  classes it named had no effect on any scan, and no caller could change
  it: the field was written once at startup and never read again. Both
  surfaces now publish the configuration in force (`config()`), apply it
  when the scanner is built, and rebuild the scanner around a new
  configuration (`set_config()`), so a host process that retunes scanning
  sees the change in what is reported. A configuration that cannot be
  applied — an unknown category, a path-class rule whose glob does not
  compile, a severity threshold no severity name matches, or an unknown
  anomaly detector — is rejected with the reason, and the configuration
  already in force keeps serving. Installing a bundle now builds around
  the configuration in force as well, so the rule set and the
  configuration cannot disagree. The daemon's `DaemonState::config` field
  is now private: read the configuration in force with `config()` and
  change it with `set_config()`, so the field can no longer be written
  behind the scanner's back.
- A secret-triage verdict no longer names the placeholder marker it
  matched. The reason read "contains the placeholder marker `changeme`",
  so every placeholder finding put a fragment of the matched credential
  into the report — the disclosure the triage contract exists to
  prevent. The reason now names the signal only ("contains a known
  placeholder marker"), and a regression test asserts that no reason
  names the marker the verdict matched.

- A scanner built from a configuration whose path-class rule names a
  glob that does not compile is now rejected instead of built. The
  matcher drops a rule it cannot compile, so the caller went on
  believing a path class was in force while the rule classified
  nothing. `Scanner::from_config` now returns
  `PatternError::InvalidPathClass` naming the offending glob. The
  command line already rejected such a rule before use.

- The `llm-guardrails` PII-output marker no longer fires on the three
  letters inside an ordinary identifier. The rule matched a bare token
  anywhere on a line, so the camel-case rendering of React's `className`
  attribute was reported as a high-severity PII marker on every JSX
  element in an application. The marker now requires the token to start
  at a word boundary (or after an underscore), so the standalone forms
  (`SSN`, `ssn:`, `ssn_field`, `user_ssn`, `social security number`) and
  the camel-case field name (`ssnNumber`) still fire while `className`,
  `classNames`, and `assignment` stay silent.

- Diff scans now attribute findings to the target file's actual line from
  each unified-diff hunk, reject additions without a trustworthy file/hunk
  anchor, correctly decode Git C-quoted paths, and apply baselines only
  after location identities are remapped. Malformed or out-of-range octal
  path escapes are rejected rather than truncated into a different path.

- CLI scans: a scan that could not inspect every required unit exited 0
  whenever it reported no findings, so an incomplete scan passed a CI
  gate as clean. That covers an unreadable file or walk error (counted
  in `stats.files_failed`) and every required inspection-ledger unit
  that did not finish as `Analyzed` or `Suppressed` — the same
  required-unit rule `InspectionLedger::allows_safe` applies. The core can
  record a tree-sitter parse error as `Failed` when its optional feature is
  enabled (the default CLI dependency does not enable that feature), a
  size limit lands as a required `Skipped` unit, and a binary file as a
  required `Unsupported` unit. These required incomplete inspections now
  produce `EXIT_INCOMPLETE` (3) from the scan's receipt instead of passing
  as clean; complete scans with findings remain exit 1, while failures
  before a receipt is produced still propagate as errors. Optional units
  and out-of-scope exclusions (`Excluded`, ignore rules) stay non-gating.
  The scan renders and persists the evidence, including uninspected units
  in the receipt ledger. Found by the 2026-10-05 audit of
  `run_scan_and_get_exit_code`.

- The `graphql-batch-limit` pattern no longer mistakes the Unix `find
  -maxdepth` option for a GraphQL depth setting. The scanner's false-positive
  regression corpus now pins the FireCraft packaging-script shape.

- The MCP server (`aegis-mcp`) no longer serializes request handling.
  Requests now run as concurrent tasks and responses are written as
  each completes (matching the reference MCP SDK's delivery model), so
  a long `scan_dir` no longer blocks a `ping` or other tools; heavy
  work (directory walks, bundle compilation) moved onto
  `spawn_blocking` so the async runtime never stalls behind a
  filesystem-bound scan. At most 32 request handlers run concurrently,
  and a bounded response queue applies backpressure; excess requests get
  `-32001`. Clients can now cancel in-flight requests with
  `notifications/cancelled` (the server stops waiting and emits no
  response, while already-running blocking work keeps its admission slot
  until it finishes), every request is walled by a
  server-side tool timeout (`AEGIS_MCP_TOOL_TIMEOUT_MS`, default
  600000 ms, `0` disables; timeouts answer `-32000` and leave the
  session alive), JSON-RPC batch lines are refused with a single
  `-32600` (MCP stdio is one message per line), and
  `resources/templates/list` answers with an empty list so probing
  clients do not misreport the server as broken. `aegis-mcp --version`
  exists to detect stale installs — a real cause of `-32601 Method not
  found` storms from MCP clients that launched a pre-lifecycle binary.
  The wire conformance suite grew cases for all of the above, matching
  frames by request id in arrival order.

- Release builds: the tarball mtime pin now reads the tag commit's time
  (`git show -s --format=%ct` on the commit, not the tag — on an
  annotated tag the command prints the whole tag-object display, and
  tar silently substituted a garbage date instead of failing). The
  build now also rejects a non-numeric epoch outright. The v0.6.4
  tarballs carry a constant `INT64_MIN` mtime as a result; extraction
  is unaffected (GNU tar 1.35, busybox tar, and python tarfile all
  verified), and the digests are stable, so the release stands as
  published.

- Release builds: cross-compiled windows binaries embedded the link
  wall clock in the PE `TimeDateStamp`, so two builds of the same tag
  drifted by 3 bytes per binary while the linux/wasm/source artifacts
  reproduced exactly. `build.sh` now exports `SOURCE_DATE_EPOCH`
  pinned to the tag commit time; measured byte-identical across
  independent builds. The darwin targets keep one disclosed exception:
  their `LC_UUID` (and its page-0 hash in the ad-hoc code signature)
  varies per link in the builder image's zig — execution-irrelevant
  metadata, now noted in the attestation instead of silently breaking
  reproducibility. Found by the v0.6.4 pipeline reproducibility
  cross-check: 5 of 8 artifacts byte-identical to the published
  release, windows reproducible after the pin, darwin differing only
  in the UUID field.

- Secret-rule dynamic-value exclusion no longer swallows committed
  literals hidden in command substitution or backticks. The shared
  exclusion used to suppress `$(...)` and backtick values wholesale, so
  `api_key="$(cat<<<…)"` was silently dropped by both rules that carried
  it; only an argument-free single command word (`$(read_router_key)`,
  `` `read_router_key` ``) is provably a runtime lookup now, and anything
  else (arguments, pipes, heredocs, quoting) stays reported — a false
  positive is preferred over a missed credential. The exclusion is also
  attached to `hardcoded-password`, `hardcoded-credential`, and
  `password-field` (previously only `hardcoded-tf-secrets` and
  `rust-hardcoded-secret` had it), so one assignment line gets one
  verdict from every rule that matches it; `hardcoded-credential` and
  `password-field` additionally gained the closing quote in their match
  (their spans used to end mid-value, which defeated even
  `password-field`'s own placeholder exclude). The exclusion's
  case-insensitive flag is scoped (`(?i:...)`) so Python-based tooling
  accepts the combined regexes. Regression tests added in the same
  cycle pin empty fallbacks under every accepted operator (`-`, `=`,
  `+`, `?`, `:=`, `:+`, `:?`) in the suppression direction, and the
  scanner fixtures pin exact per-rule finding sets instead of
  existence checks. Closing the 2026-10-10 follow-up: the nested
  single-dash fixture was one closing brace short (`${A-${B-}}` needs
  two; the regex correctly rejected the unclosed expansion), and the
  exact-set assertion surfaced `env-credential-assignment` correctly
  reporting a literal fallback the expectation omitted — one line, one
  verdict from all three matching rules. Focused suites green:
  `aegis-patterns` lib 30 passed/0 failed, `aegis-cli`
  `pattern_fixtures` 12 passed/0 failed; scoped clippy `-D warnings`
  and fmt clean on both crates.

## [0.6.4] - 2026-09-27

### Added

- CI lanes for every declared-but-untested surface: the optional
  `tree-sitter` feature (compile + its dedicated tests), the MSRV
  (rust-version 1.88 — a bump now must change the job in the same
  commit), cargo-machete unused-dependency checks, and a lychee link
  check over README and docs (config in `lychee.toml`).
- `THIRD-PARTY-NOTICES.md`, generated from `Cargo.lock` by the pinned
  cargo-about 0.9.2 (`scripts/release/generate-notices.sh`; its
  accepted-license list mirrors `deny.toml`). Every release tarball now
  ships it alongside aegis's own `LICENSE`, and a `notices` CI job
  regenerates and diffs the committed file so it cannot go stale
  behind a dependency bump.
- The workspace `repository` metadata now points at the real public
  mirror (`github.com/aliasfoxkde/aegis`) instead of the nonexistent
  `aegis/aegis`.
- Two CI drift checks close documented "keep in sync by hand" gaps:
  `scripts/check-license-parity.sh` (in the `notices` job) fails unless
  `deny.toml`'s allowed licenses and `about.toml`'s accepted list are
  identical, and `scripts/check-fuzz-lock.sh` (in the Dependency Policy
  job) fails when `fuzz/Cargo.lock` pins an `aegis-core` version other
  than the workspace's.

### Fixed

- The `.aegis` state directory is now a built-in exclusion, like
  `node_modules`, `target`, and `.git`. A baseline tracked at
  `.aegis/baseline.json` quotes the findings it documents, so any scan
  that included it re-flagged those contents under fingerprints naming
  the baseline file — which can never appear in the baseline itself —
  and every refresh compounded the artifact (one repository's baseline
  grew 2,721 → 13,143 entries, ~80% self-referential). The skip applies
  to directory scans, single-file scans, and `--staged` (which now
  consults ignore rules via the new `Scanner::should_ignore`), and it
  cannot be re-included by `.aegisignore` or `!` rules. The baseline
  can now live at the conventional `.aegis/baseline.json` inside the
  scanned tree with no out-of-tree dance.
- 25 dead `reference:` URLs shipped inside pattern definitions (and the
  generated pattern docs), including `soxlaw.com`, whose domain had been
  taken over and now redirects to unrelated sites; SOX patterns now
  point at the official govinfo.gov text. Found by the new link-check
  lane's first run (43 broken links).
- Release tarballs are byte-reproducible across builders: `build.sh` now
  pins tar owner/group to `0:0`, normalizes member modes, sets every
  member's mtime to the tag's commit time, and gzips with `-n`, so the
  digests no longer depend on which uid/gid or clock ran the build.
  Found by the v0.6.3 cross-check, where two independent builds of the
  same tag produced byte-identical binaries but differing tarball
  digests.
- The release builder image is pinned to `rust:1.88-bookworm` (matching
  the runtime image) instead of floating `rust:1-bookworm`, and every
  GitHub Actions ref — including the `@nightly` toolchain ref and the
  bench cache/artifact actions — is now SHA-pinned.

## [0.6.3] - 2026-09-24

### Added

- `aegis-mcp` now speaks the Model Context Protocol lifecycle:
  `initialize` (version negotiation across 2024-11-05, 2025-03-26, and
  2025-06-18), `notifications/initialized`, `tools/list` (all seven
  scanning tools with JSON-Schema input schemas), `tools/call` (results
  as text content; tool failures as `isError: true` results), and
  `ping`. Generic MCP clients such as Claude Desktop can now use the
  server without a translation shim; the original custom JSON-RPC
  method set is unchanged and dispatches to the same implementations.
- Wire-conformance fixture suites replayed against the real binaries
  pin both integration surfaces: `aegis-mcp`'s stdio handshake,
  discovery, sandbox rejection, unknown-tool, and parse-error semantics
  (`crates/aegis-mcp/tests/fixtures/`), and `aegis-daemon`'s
  Unix-socket JSON-lines protocol — error envelopes, sandbox refusal
  without content leakage, blank-line framing, and scan receipts
  (`crates/aegis-daemon/tests/fixtures/`).
- The corpus harness now measures per rule, not just in aggregate: any
  rule with enough corpus observations must hold a per-rule precision
  floor (0.80 at ≥ 2 observations), and hand-assigned `confidence`
  labels are calibrated against measured precision demote-only
  (`high` ≥ 0.95, `medium` ≥ 0.80 at ≥ 3 observations — the gate can
  force a label down or a regex fix, never a promotion). A new
  `tests/corpus/negative/` section pins the 2026-09-22 false-positive
  audit: each fixed rule (hipaa-phi, mesa-optimization,
  k8s-run-as-non-root, code-injection-request, executable-file-upload)
  keeps a regression fixture where it must stay silent, preserving the
  shape that made the old regex fire.
- `aegis-core::clone` now detects Type-3 (near-miss) clones —
  copy-paste with reordered or inserted statements — instead of only
  labelling them. Similarity is a longest-common-subsequence ratio over
  the two blocks' token sequences (identifiers and literals compared by
  role), scored on the best-aligned of a block stride's window phases,
  so order and multiplicity count; the previous bag-of-tokens score
  ignored both and rated unrelated same-shape functions as Type-1 at
  1.0. Blocks grew from 20 to 40 tokens because a near-miss claim
  cannot rest on a statement and a half of role-normalized code, so
  regions shorter than 40 tokens are no longer compared, overlapping
  windows are no longer compared with each other, a file yielding more
  than 256 windows is sampled rather than paired in full, and reported
  clone locations carry real line numbers (they were always line 1).
- Clone detection is wired into the CLI: `aegis scan --detect-clones`
  runs the detector on every analyzed file and reports the pairs in a
  `Code clones` section of the human output and under `stats.clones` in
  JSON output (kind, description, similarity, token count, and the two
  locations with real line numbers). Clones are a separate output
  channel, not findings: they never enter the finding list, risk score,
  SARIF document, or exit code, and default scans serialize
  byte-identical JSON to previous releases. A `clone_detection`
  criterion bench feeds the weekly trend.

### Security

- Both wire servers now cap request frames at 10 MiB. Previously a
  single authorized peer could exhaust server memory with one
  arbitrarily long line (`read_line`/`next_line` grow without limit).
  `aegis-mcp` answers an oversized line with JSON-RPC `-32600` and ends
  the session; `aegis-daemon` answers once with a size error and drops
  the connection while continuing to serve other clients.

### Changed

- The workspace denies `clippy::unwrap_used`, `clippy::expect_used`, and
  `clippy::panic` in production code: errors must be values. The 29
  `unwrap()`/`expect()` call sites the gate surfaced were removed — 27
  by converting internal lock state to `parking_lot`, which does not
  poison and so needs no unwrap-on-lock idiom, and 2 by propagating the
  error properly — and the 3 deliberate exceptions (a compile-time
  constant regex, epoch arithmetic, a documented panicking convenience
  constructor) carry an inline `#[allow]` naming the invariant it
  protects. Test code is exempt through `clippy.toml`'s
  `allow-…-in-tests` flags.
- A new `[lints.rustdoc]` table denies broken and private intra-doc
  links, and CI gains a `Rustdoc` job that runs `cargo doc` with
  `RUSTDOCFLAGS=-D warnings` so the gate is actually exercised.
- The bounded newline framing shared by both wire servers lives in one
  place: `aegis-core::transport` (`read_bounded_line`, `FrameRead`,
  `MAX_FRAME_BYTES`) is now the single implementation behind the MCP
  stdio server and the daemon socket server, which previously carried
  byte-identical copies plus duplicate test suites.
- `-c/--config` resolution is deterministic: a value with a path
  separator or a `.json` extension is a file path (a typo'd path now
  fails with the real I/O error instead of the preset list); a bare
  name is always a preset, even if the working directory happens to
  contain a file with that name.
- `.aegis.yml` loading probes the scan root once: callers that already
  located the file use `load_user_pattern_definitions_from_path`
  instead of re-running the directory probe inside
  `load_user_pattern_definitions`.
- The daemon's `list_patterns` no longer builds a JSON description of
  every pattern only to throw it away; it reports the registry count,
  which is what the daemon protocol documents. Full pattern metadata
  remains the MCP server's `list_patterns` response.
- The CLI's internal scan dispatcher refuses `--stdin` with an
  explicit error instead of silently scanning a decoy empty string;
  real stdin content flows through the async entry point, which is
  unchanged.
- A coverage floor now actually gates: the Codecov upload has been
  failing on every run for lack of a token, so `codecov.yml`'s targets
  were never evaluated. The Coverage job computes a native floor from
  the lcov report with `scripts/coverage-floor.sh` — 97.0% lines
  against the CI-measured 97.61% over the counted set (2026-09-24),
  ignoring `crates/aegis-wasm` and the root shim binary exactly like
  `codecov.yml`, whose project target is synced. The gate logs a
  per-crate breakdown of what it counted; the floor ratchets up, never
  down to pass.

### Removed

- Dead `Scanner` state and config surface that no shipped binary could
  observe: the never-read `suppression_manager` field (the scan path
  already builds its own), the `Config` fields `strict_mode`,
  `performance_mode`, `exit_on_findings`, `max_file_size_mb`,
  `binary_file_detection`, `gitignore_respect`, `aegisignore_respect`,
  and `timeout_seconds`, and the `StrictMode`/`PerformanceMode` enums
  only those fields carried. Three of the fields were applied in
  exactly one place, `Scanner::from_config`, which no binary in this
  workspace calls — the CLI builds scanners from flags instead — so a
  `gitignore_respect: false` in a profile never actually disabled
  ignore handling anywhere; keeping parse-but-ignore fields was the
  lie. Existing user profiles still load because serde skips unknown
  keys by default. The dead `is_path_dangerous` / `get_sandbox_root`
  sandbox helpers are gone too.
- The `DEFAULT_CATEGORIES` constant, `Pattern::regex_matches` helper,
  and the unused `parse_source` AST wrapper — all unreferenced.

### Fixed

- Pattern-finding columns are now 1-indexed within the match's own line.
  They previously carried the byte offset within the whole file, so
  `file.rs:42:18513`-style locations could not be opened in an editor and
  SARIF `startColumn` values were meaningless on anything but tiny files.
  `fingerprint` (the baseline key) never included the column, so existing
  baselines still match; `stable_id` values change because the column is
  part of their material.
- `env-file-in-git` matched a `.env` path at a line start by consuming the
  preceding newline character, which attributed the finding to the previous
  line — where an `aegis:ignore:env-file-in-git` directive does not sit —
  so a deliberately committed-and-suppressed `.env` mention in
  `docker/.dockerignore` still failed the scan. The rule now uses `^` in
  multiline mode for the line-boundary case, so the match starts at the
  `.env` itself and inline suppression works.
- An unrecognized `--severity-threshold` value (or the `severity_threshold`
  key of a `-c` profile) silently disabled the severity filter — a typo
  like `hihg` reported *more* findings than requested at exit code 1,
  with no diagnostic. The value is now validated the way `--categories`
  and the anomaly allow-list always were: the CLI rejects it before any
  scan mode runs (including `--env`/`--stdin`/`--diff`), and the
  `aegis-core` scan entry points return
  `ScanError::InvalidOptions`; `ScanOptions::validate` offers the same
  check to library callers.
- Clone reports are bounded: pairing stops at 256 clone pairs per file
  (`MAX_REPORTED_CLONES`), so a minified or generated file where nearly
  every window pair qualifies can neither flood the report with a
  multi-gigabyte `stats.clones` list nor pay for the rest of the
  quadratic pairing pass behind it. Previously the per-file pair count
  was unbounded (up to 32,640 with a full block grid).
- A clone-detector failure on a file is now recorded in the inspection
  ledger (`<path>#clones`, status `Failed`) instead of only being
  logged, so a failed pass cannot masquerade as "no clones found" in
  SARIF run properties and receipts.
- Anchored ignore rules (`.aegisignore` / `.gitignore`) now match when
  the scan root is absolute: rules are evaluated against the path
  relative to the configured root, so `"docs/files/js/"` fires on
  walker paths like `/workspace/docs/files/js/mock.js` where it
  previously silently never matched. Path separators are normalized to
  `/` before matching, which also makes these rules work on Windows
  (`strip_prefix` yields backslash relatives there).
- The CLI now honors `RUST_LOG`. The container images set
  `RUST_LOG=info` and documented it as the log-level control, but the
  binary never read it — it hard-coded `aegis=info` (`aegis=debug`
  under `-v`). `RUST_LOG` now wins when set; `-v` remains the
  verbosity switch otherwise.

## [0.6.2] - 2026-09-22

### Removed

- The never-wired `output-pipeline` feature of `aegis-core` (file,
  SQLite, webhook, PostgreSQL, and MySQL outputs plus the parallel YAML
  preset configuration world). The PostgreSQL and MySQL implementations
  logged what they "would insert" and returned success — fake
  implementations — and no binary consumed any of it. Code that needs
  database sinks should call `serde_json` and its own client.

### Fixed

- `aegis disable <pattern>` / `aegis enable <pattern>` now persist to
  `<config dir>/aegis/pattern-state.json` and are honored by scans and
  `aegis list`; previously both subcommands printed a confirmation and
  changed nothing. Unknown pattern names fail loud with the valid-name
  hint. Integration tests run against an isolated `XDG_CONFIG_HOME`.
- `ScanOptions::workers` now actually sizes the scan thread pool (rayon's
  global pool ignored it), pool-build failures warn and fall back once,
  and `workers_used` merges as a maximum across shard stats instead of
  being lost.
- Silent-failure paths: an unscannable pattern is logged with its name
  instead of vanishing from scans; the clone tokenizer advances by
  UTF-8 width instead of one byte (panicked on multibyte escapes);
  `trim_string` truncates on character boundaries; MCP and daemon
  response writes surface transport errors instead of `.ok()`-ing them.

### Security

- Container/deploy hardening: the Docker image now builds (rust 1.88,
  `--locked`, non-root) and the Kubernetes phantom HTTP daemon
  (endpoints that never existed) was replaced by a scan CronJob with no
  Kubernetes API access.

## [0.6.1] - 2026-09-10

### Changed

- Releases are built by the GitForge pipeline (`.gitforce.yml`) and synced
  to the GitHub release by `scripts/release/publish.sh`; the GitHub
  `Release` workflow remains as a manual-dispatch fallback running the same
  scripts. Every release now ships `attestation.json`
  (`aegis.release-attestation/v1`) recording the tag, commit, builder
  platform, toolchains, and the SHA-256 of every other asset, and the WASM
  asset is published as `aegis-wasm.wasm` — previously the crate-mangled
  `aegis_wasm.wasm` — to match the `aegis-<target>` naming of the platform
  archives. Release titles are the bare tag. darwin binaries are
  cross-linked with zig on the build host rather than built on Apple
  hardware; the attestation states this instead of hiding it.

### Fixed

- The `secrets-in-dockerfile` rule is anchored to line-oriented Dockerfile
  directives — `^\s*(ARG|ENV)\s+…` under multiline matching, where it
  previously matched `ARG`/`ENV` and a secret-ish word anywhere in a file —
  so Rust, Markdown, and test prose containing words like `ENV` or `TOKEN`
  are no longer reported as Dockerfile secrets.
- The `ci-bypass` rule now requires explicit bypass syntax (`--no-verify`,
  `continue-on-error: true`, or a direct verb–target pairing such as
  `skip tests`) and fires only in CI, configuration, and shell file types,
  instead of flagging any line of prose where a bypass-like word appears
  near a CI-like one.

## [0.6.0] - 2026-09-08

### Added

- Ten PHI-handling rules in `healthcare`, which previously only held
  identifier-format detectors: three more provider identifiers (NPI,
  DEA registration, Medicare MBI/HICN) plus seven HIPAA
  technical-safeguard hazards — PHI in log or print output, hard-coded
  patient-identifier literals, patient resources referenced over
  plaintext HTTP, PHI routed through email, `SELECT *` over PHI tables
  (the minimum-necessary standard), patient identifiers in URL query
  strings, and encryption explicitly disabled next to patient data.
  660 → 670 patterns.

### Changed

- Statistical anomaly z-scores are now computed per language group —
  the eligible files sharing an extension — instead of across the whole
  repository. Comment conventions differ too much between languages for
  a mixed baseline to mean anything: a narrated Python file judged
  against terse Rust siblings was a false outlier waiting to happen. A
  group smaller than eight files supports no z-score, so files in
  minority languages are not judged rather than judged against someone
  else's norm; the Pareto comment-concentration detector remains
  repository-total by definition.
- The statistical anomaly layer is configurable:
  `ScanOptions::anomaly_detectors` in the core API, `--no-anomalies` and
  `--anomaly-detectors <list>` on the CLI (unknown names fail loudly
  with the valid list), and an `anomaly_detectors` field in
  `-c/--config` profile JSON. `null`/unset runs all four detectors, an
  empty allow-list disables the layer entirely, and a non-empty list
  runs exactly the named detectors. A disabled layer also skips metric
  collection during the walk.

### Fixed

- Release pipeline `checksums.txt` is now a usable verification file: it
  lists every published archive (platform tarballs, WASM, source) in
  standard `sha256sum -c` format, computed from the final assembled
  assets. Previously each platform job hashed its unpacked binaries, the
  Windows job stripped filenames from its lines, and artifact merging
  let the Windows file silently overwrite all the others — so v0.5.0
  shipped four bare Windows binary hashes that matched nothing
  downloadable (release assets are immutable once published, so that
  file cannot be corrected in place; it is superseded from the next
  release on).

## [0.5.0] - 2026-09-08

### Added

- Statistical anomaly layer in the engine: directory scans now collect
  per-file metrics (line counts, comment share under a line-prefix
  heuristic, identifier diversity) and emit `Severity::Info` findings in
  the new `statistical-anomaly` category for files far outside their own
  repository's baseline — `comment-ratio-outlier` (z > 2.5), Pareto-style
  `comment-concentration` (one file holding ≥ 60% of repo commentary),
  `identifier-diversity-outlier` (heavy token reuse below 0.2 diversity),
  and `file-size-outlier` (z > 2.5). Each detector reports only its most
  extreme file; prose, dotfiles, lockfiles, and minified bundles are
  excluded. Grounded in the detection-brittleness literature, the
  observations are triage signals, not verdicts.
- `Severity::Info` across the engine: weight 0 in risk scoring, `info`
  accepted by `Severity::parse` and custom `.aegis.yml` patterns, an INFO
  label in text output, SARIF `note` level, and exclusion from the exit
  code — informational findings are reported in every format but can
  never fail a CI run. They also respect category, severity-threshold,
  and baseline filters like every other finding.
- Seven money-correctness rules in `finance`, which previously only held
  PII/credential detectors: money in binary floating-point fields,
  `toFixed` currency rounding, `Math.round` on money, exact-equality
  money comparisons, `parseFloat` money parsing, unsynchronized
  read-modify-write balance updates, and wall-clock settlement/expiry
  timestamps. Counting-shaped identifiers (`total_findings == 0`) are
  excluded from the equality rule. 653 → 660 patterns.
- New `cryptography` category with ten primitive-misuse rules: MD5/SHA-1
  password hashing, weak HMACs, ECB mode, legacy ciphers (DES/3DES/RC4/
  Blowfish), sub-15000-iteration PBKDF2, RSA without OAEP, key material
  derived from non-cryptographic PRNGs (including Go `:=` assignments),
  all-zero IVs/nonces, hard-coded salts, and timing-unsafe MAC
  comparisons. 644 → 653 patterns.
- Removed the byte-identical duplicate of `jwt-none-algorithm` that also
  shipped as `security-hardening-jwt-none-algorithm` (same regex,
  severity, and confidence in two categories); the web-security rule
  remains.
- Five hallucination-artifact markers in `ai-detection`: retired OpenAI
  `/v1/engines` endpoint, doc-example placeholder credential assignments,
  placeholder environment variable reads, imports of placeholder package
  names, and comment-marked stub implementations — the shapes left behind
  when generated code is pasted in unverified, each a silent-failure risk.
  639 → 644 patterns.
- Six research-grounded AI-writing markers in `ai-detection` (assistant-conversation
  remnants, formulaic verbs, marketing vocabulary, hedging boilerplate, academic
  phrasing, emoji-led Markdown headings), informed by the detector-ablation
  literature; the category page now states explicitly that these are triage
  signals rather than verdicts, since formulaic human writing triggers them and
  paraphrasing defeats them. 633 → 639 patterns.
- `scripts/generate_examples.py` now emits the lint attributes on the generated
  `example_for` lookup, so regenerating liveness examples no longer produces a
  file that fails `clippy -D warnings`.
- Hierarchical pattern catalog under `docs/patterns/`: a high-level index
  (scoring, scoping, severity distribution) linking one generated page per
  category with every pattern's regex, metadata, and liveness-verified
  example. Regenerated by `cargo run -p aegis-patterns --example
  generate_docs`; a freshness test fails CI when the pages drift. Long
  credential-shaped runs in rendered examples are elided so the catalog can
  live in the repository without tripping secret scanners; the exact inputs
  stay compiled in `crates/aegis-patterns/src/examples.rs`.

### Changed

- Documentation count refresh: the README category table now lists all 34
  categories with per-category counts (the previous 15-row table predates
  `ai-detection`, `cryptography`, and the finance expansion), and the wiki
  mirror, `docs/README.md`, `docs/PLAN.md`, and the quick-start guide carry
  the 660/34 totals with the current severity distribution.
- Wiki and documentation audit: replaced stale references (invented install
  paths, flags, config formats, release asset names) with the real CLI/MCP
  surface, corrected pattern counts, and rewrote the six wiki pages to match
  v0.4.0 behavior.

## [0.4.0] - 2026-09-07

### Added

- `-c/--config` is wired on every scan invocation: a built-in preset
  (`production`, `pipeline`, `development`, `mcp-integration`) or a path to a
  JSON profile file supplies defaults for flags the operator did not set
  (output format, categories, severity threshold); explicit flags always win.
  Unknown names fail with the list of valid presets, and the built-in presets
  are tested field-by-field against the shipped `config/profiles/*.json` so
  they cannot drift.
- Rule-liveness harness: 633 provably-firing example matches, one per bundled
  pattern, so a pattern that cannot match anything fails CI.
- Custom user patterns via `.aegis.yml` in the scan root, merged into the
  registry before the walk.

### Fixed

- **Baseline rescans stay green**: `scan` no longer scans the baseline file
  itself. A baseline records findings verbatim, so a rescan that included it
  re-flagged every documented secret and kept the exit code red even when no
  new findings existed. The baseline path is now excluded from the walk, and
  the exit-code contract is verified end-to-end (0 = no new findings,
  1 = new findings only).
- **`stats` agrees with `findings`**: stdin (`--stdin`), env (`--env`), and
  diff (`--diff`) scans folded findings into ad-hoc counters, so
  `--format json` could emit `finding_count: 0` next to a non-empty
  `findings` array. All scan paths now aggregate through
  `ScanStats::add_finding`; reports and receipts agree with the finding list.
- **WASM scanner works**: `scan_content` previously scanned nothing; the WASM
  build now bundles the full pattern set.
- **Vendor-prefixed secret rules are file-active** again after the noise
  audit.
- **Noise audit round two**: repaired noisy patterns and deduplicated AST
  rules, cutting the project's self-scan from 941 to 817 findings and the
  CI-parity self-scan (secrets, security-hardening, web-security at high+) to
  0 findings.
- Suppression fixtures in the MCP and daemon suites now name the rules that
  actually fire and sit on the finding's own line, so inline suppression is
  genuinely exercised.

### Changed

- Lazy per-extension pattern compilation: patterns are grouped and compiled
  once per file extension, so a TypeScript rule never runs against a Rust
  file and unreachable regexes are never compiled.
- Workspace-wide strict lint enforcement (`clippy` all + pedantic,
  `rust_2018_idioms`, `unused_qualifications`, `missing_docs`) with
  `-D warnings` in CI; fail-closed scanner initialization.
- Test coverage swept to 98% line coverage across the workspace, with a
  coverage gate in CI.
- Documentation accuracy audit: every user-facing claim re-verified against
  the built binaries; public API fully documented (`missing_docs` enforced).

## [0.3.0] - 2026-09-06

### Added

- `--staged` pre-commit mode: scan the git index instead of the working tree.
- `--baseline` filtering: record a scan with `--format json`, then rescan with
  `--baseline` so the exit code reflects new findings only.
- Inline suppression directives with reasons (`aegis:ignore:<patterns> --
  why`), suppression ranges (`ignore-start`/`ignore-end`), file-level
  ignores, and expanded AST coverage.
- Coverage gate, Criterion benchmarks, fuzz targets, and a corpus harness.

## [0.2.7] - 2026-09-06

### Fixed

- Release pipeline fixes; supersedes the poisoned v0.2.6 draft release.

[Unreleased]: https://github.com/aliasfoxkde/aegis/compare/v0.6.6...HEAD
[0.6.7]: https://github.com/aliasfoxkde/aegis/compare/v0.6.6...a6a6d13677039aab9981b5e46b3971faf1b18394
[0.6.2]: https://github.com/aliasfoxkde/aegis/compare/v0.6.1...v0.6.2
[0.6.1]: https://github.com/aliasfoxkde/aegis/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/aliasfoxkde/aegis/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/aliasfoxkde/aegis/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/aliasfoxkde/aegis/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/aliasfoxkde/aegis/compare/v0.2.7...v0.3.0
[0.2.7]: https://github.com/aliasfoxkde/aegis/compare/v0.2.6-final...v0.2.7
