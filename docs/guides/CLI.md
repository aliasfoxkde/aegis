# CLI Reference

<!-- currency: current 2026-12-14 -->

## Commands

### aegis scan

Scan directories, files, or environment variables for security issues.

```bash
aegis scan [path] [options]
```

**Options:**

| Flag | Description | Default |
|------|-------------|---------|
| `path` | Path to scan | `.` |
| `-f, --file` | Treat the path as a single file. A directory is refused: drop `--file` to scan the tree | `false` |
| `-e, --env` | Scan environment variables | `false` |
| `--stdin` | Read the payload to scan from stdin; findings carry the source label `stdin` | `false` |
| `--follow-symlinks` | Follow symbolic links | `false` |
| `--categories` | Comma-separated category list to include | all |
| `--severity-threshold` | Minimum severity: `critical`, `high`, `medium`, `low` (`info` observations sit below every threshold and never fail the exit code) | all |
| `--output-file` | Also write results to this file, rendered in the selected `--format`; stdout output is unaffected | none |
| `--baseline` | Filter out findings recorded in this baseline — JSON output from a previous `--format json` scan; the exit code then reflects new findings only. The `.aegis/` state directory is always excluded from scans, so the baseline can live at `.aegis/baseline.json` inside the scanned tree | none |
| `--diff` | Scan only the changed lines of a unified diff file | none |
| `--staged` | Scan the staged (index) content of the git repository instead of files on disk; `<path>` selects the repository | `false` |
| `--all` | Include disabled patterns | `false` |
| `--anomaly-detectors` | Comma-separated allow-list of statistical anomaly detectors: `comment-ratio-outlier`, `comment-concentration`, `identifier-diversity-outlier`, `file-size-outlier`; unknown names fail with the valid list | all |
| `--no-anomalies` | Disable the statistical anomaly layer entirely (conflicts with `--anomaly-detectors`) | `false` |
| `--detect-clones` | Also detect copy-paste code clones (Type 1–3) within each scanned file. Pairs render in a `Code clones` section (human) and under `stats.clones` (JSON) with kind, description, similarity, token count, and line ranges. Pairing stops at 256 pairs per file, so pathological minified or generated files stay bounded. SARIF omits them; they never affect findings or the exit code | `false` |
| `--classify-path` | Classify a path so findings below it are reported at low severity; repeat the flag for more rules. The value is `GLOB=KIND`, where KIND is `docs` or `fixture`. Secret findings keep their severity and carry the class as a tag. See [Triage](TRIAGE.md) | none |

File and directory scans also run relationship-aware structural checks over
selected repository configuration. The initial check evaluates a complete
GitHub Actions `pull_request_target` workflow; it is reported in the existing
`devops` category and is included by default. Use `--categories devops` to
focus on it. It does not run for staged or diff scans. See
[Structural analysis](STRUCTURAL_ANALYSIS.md) for scope and limitations.

### aegis baseline refresh

Record a complete directory scan as a new JSON baseline. Existing findings are
included; an incomplete scan fails without replacing the previous file.

```bash
aegis baseline refresh [path] --output <baseline.json>
```

The output belongs outside the scanned tree or under `.aegis/`. Profiles may be
selected with the global `--config` option. See [Finding baselines](BASELINES.md)
for metadata, staleness, and compatibility behavior.

**Global flags:** `-f, --format <human|json|sarif|junit>` is a top-level
option, so it must come **before** the subcommand
(`aegis --format json scan .`). `-c, --config <profile>`, `-q, --quiet`,
and `-v, --verbose` are marked global in clap and may appear anywhere.

**The scan modes are exclusive.** `--file`, `--env`, `--stdin`, `--diff`,
and `--staged` each name a different source of content, and only one of
them may be given: combining two is a usage error (exit code 2) rather
than a scan that silently drops one of them.

`--config` resolves a built-in preset name (`production`, `pipeline`,
`development`, `mcp-integration`) or a path to a JSON profile file, and
supplies defaults for anything you did not set explicitly: the profile's
`enabled_categories` become the `--categories` allowlist, its
`output_format` becomes the render, its `severity_threshold` the
threshold, and its `anomaly_detectors` the anomaly-detector allowlist.
Flags given on the command line always win over profile
values. See [Configuration](CONFIGURATION.md) for the profile schema.

**Examples:**

```bash
# Scan current directory
aegis scan .

# Review Lean proof-integrity and trust-policy markers
aegis scan . --categories formal-verification

# Audit Lean project/toolchain/CI configuration without running Lean or Lake
aegis audit lean .

# Scan with JSON output
aegis -f json scan .

# Emit JUnit XML for CI test-report ingestion
aegis --format junit scan . --output-file aegis-results.xml

# Scan with severity filter
aegis scan . --severity-threshold high

# Scan and save to file
aegis -f sarif scan . --output-file results.sarif

# Scan environment variables
aegis scan --env

# CI gate over new findings only: refresh a baseline, then
# compare every subsequent scan against it. The `.aegis/` state
# directory is always skipped, so the baseline can live at
# .aegis/baseline.json inside the scanned tree.
aegis baseline refresh . --output .aegis/baseline.json
aegis scan . --baseline .aegis/baseline.json

# Pre-commit: scan exactly what would be committed (the git index),
# even if the working tree has since changed
aegis scan . --staged

# Also surface copy-paste code clones; reported separately, never
# part of the exit code
aegis scan . --detect-clones

# Quiet documentation prose and test fixtures: findings below a
# classified path are reported at low severity, and secrets keep
# their severity
aegis scan . --classify-path "docs/**=docs" --classify-path "**/tests/**=fixture"
```

### aegis audit lean

Inventory Lean project roots, pinned toolchain declarations, Lake configuration,
manifest shape, and supported GitHub Actions evidence. The audit is read-only;
it does not evaluate `lakefile.lean`, read Lean source bodies, or run Lean/Lake.
Use `--require` to make selected evidence mandatory. A requirement passes only
when configuration is observed; an incomplete scan fails closed. See the
[Lean project audit guide](LEAN_PROJECT_AUDIT.md) for CI integration and its
trust boundaries.

```bash
aegis audit lean [path]
aegis --format json audit lean [path]
aegis audit lean . --require project --require toolchain --require ci-build
```

Requirements: `project`, `toolchain`, `manifest`, `ci-build`, `ci-test`,
`ci-lint`, `ci-action-pin`, and `axiom-audit`.

### aegis list

List available detection patterns.

```bash
aegis list [options]
```

**Options:**

| Flag | Description |
|------|-------------|
| `--category` | Filter by category |
| `--enabled` | List only enabled patterns |
| `--disabled` | List only disabled patterns |

`aegis list` prints the rule id, severity, and description for each
pattern, preceded by a `Total: N patterns` line.

**Examples:**

```bash
# List all patterns
aegis list

# List secrets patterns
aegis list --category secrets

# List only disabled patterns
aegis list --disabled
```

### aegis enable / aegis disable

Enable or disable a pattern by id. The choice persists to
`<config dir>/aegis/pattern-state.json` and is honored by every later
scan and by `aegis list`. The daemon and the MCP server read the same
file when they are pointed at it with `AEGIS_PATTERN_STATE`; see
[Persisted Pattern State](CONFIGURATION.md#persisted-pattern-state).

```bash
aegis enable <pattern-id>
aegis disable <pattern-id>
```

Use `scan --all` to include disabled patterns in a single scan without
changing stored state. Unknown pattern names fail with the valid-name
hint.

### aegis update

Report the state of the compiled-in pattern set. Patterns ship inside
the binary — there is no bundle download, so this never fetches
anything:

```bash
aegis update
```

The command takes no options. A `--force` flag used to be accepted and
did nothing; it was removed rather than left as a flag that could never
change the outcome.

### aegis benchmark

Run a benchmark comparison against a path.

```bash
aegis benchmark [path]
```

**Options:**

| Flag | Description | Default |
|------|-------------|---------|
| `--warmup` | Number of warmup runs | `1` |
| `--runs` | Number of benchmark runs to average | `3` |
| `--compare` | Compare with Atheon-Enhanced if available | off |

## Custom Patterns

A scan root may contain a `.aegis.yml` (or `.aegis.yaml`) file with a
`patterns:` list. Directory scans (`aegis scan <dir>`, MCP `scan_dir`,
daemon scans) merge these rules with the bundled patterns; every field
is validated up front and an invalid file aborts the scan with a
descriptive error rather than silently skipping a rule.

```yaml
patterns:
  - name: internal-token
    category: secrets          # optional, default: custom
    severity: high             # required: critical | high | medium | low
    match: 'INTT_[A-Za-z0-9]{24,}'
    match_target: content      # optional: content (default) or path
    exclude: 'INTT_EXAMPLE'    # optional: suppress matching spans
    description: Internal service token committed to source
    remediation: Load the token from an environment variable
    reference: https://internal.example.com/token-policy  # optional
    confidence: medium         # optional: high | medium | low (default medium)
    min_entropy: 3.5           # optional: 0.0–8.0 Shannon entropy gate
    file_extensions: [rs, py, ts]  # optional: bare extensions, empty = all
```

| Field | Required | Notes |
|-------|----------|-------|
| `name` | yes | Unique; the rule id shown in findings, suppressions, and baselines |
| `severity` | yes | `critical`, `high`, `medium`, or `low` (`info` is a bundled-rule severity only; custom patterns must be actionable) |
| `match` | yes | Regex (Rust `regex` crate syntax) |
| `match_target` | no | `content` (default) or `path`; path rules require established filesystem, Git-index, or diff evidence |
| `description` | yes | Shown with every finding |
| `category` | no | Defaults to `custom`; unknown categories use a neutral risk weight |
| `exclude` | no | Suppress a candidate span when this regex also matches |
| `confidence` | no | Defaults to `medium` |
| `remediation` | no | Fix guidance surfaced with the finding |
| `reference` | no | URL shown with the finding |
| `min_entropy` | no | Skip matches below this Shannon entropy |
| `file_extensions` | no | Bare extensions (`rs`), no leading dot |

Names must be unique across the file and must not collide with bundled
pattern names. Suppressions (`aegis:ignore:<name>`) and baselines work
for custom patterns exactly as for bundled ones.

For path rules, write the regex against a normalized slash-separated source
path. A source label passed to an in-memory string scan is not evidence that
the path exists. See [path-scoped rule semantics](../architecture/PATH_SCOPED_RULES.md)
for the evidence supplied by each scan mode.

### aegis adapter scan

Run the Control Center pre-pipeline adapter over a single work request.
This is the fail-closed surface for Control Center and GitForge; every
input error, scanner failure, or reused work-request ID is reported as
`blocked` so callers never accidentally promote a partial scan.

```bash
aegis adapter scan [options]
```

**Required flags:**

| Flag | Description |
|------|-------------|
| `--work-request-id` | Stable identifier for the work request (must be non-empty) |
| `--source` | Source identifier (file path, PR number, etc.) |

**Content (exactly one required):**

| Flag | Description |
|------|-------------|
| `--content` | Inline content to scan (at most 10 MiB) |
| `--content-file` | Path to a file whose contents will be scanned (at most 10 MiB, read with a hard bound) |

The same 10 MiB limit applies to `WorkRequest` values passed through the
core adapter API. Oversized content is blocked before hashing or scanning.

**Optional flags:**

| Flag | Description |
|------|-------------|
| `--evidence-output` | Persist redacted evidence records to this JSON path |

**JSON response fields (`stdout`):**

| Field | Description |
|-------|-------------|
| `work_request_id` | Echoes the input ID |
| `scan_result` | `pass`, `fail`, or `blocked` |
| `allows_work` | True for `pass`/`fail`, false for `blocked` |
| `evidence_ref` | SHA-256 hash of the scanned content |
| `finding_count` | Number of findings detected |
| `highest_severity` | Highest severity among findings (omitted when none) |
| `lifecycle_state` | Final lifecycle state of the work request |
| `transition_count` | Number of lifecycle transitions recorded |
| `evidence_path` | Path to persisted evidence (only when `--evidence-output` is set) |
| `error` | Human-readable failure detail (only present on `blocked`) |

**Exit codes:**

| Code | Meaning |
|------|---------|
| 0 | `pass` — no findings, work may proceed |
| 1 | `fail` — findings present, work may proceed |
| 2 | Invalid command-line arguments (Clap usage error) |
| 3 | `blocked` — adapter failed closed; do **not** proceed |

**Examples:**

```bash
# Inline content
aegis adapter scan \
  --work-request-id wr-123 \
  --source src/lib.rs \
  --content "fn main() { println!(\"hi\"); }"

# Read content from a file and persist evidence
aegis adapter scan \
  --work-request-id wr-124 \
  --source src/lib.rs \
  --content-file src/lib.rs \
  --evidence-output /tmp/aegis-evidence.json
```

## Exit Codes

| Code | Description |
|------|-------------|
| 0 | Complete scan, no blocking findings (informational findings do not count) |
| 1 | Complete scan with findings. Also used when a scan itself fails before producing a receipt (for example an unreadable scan root or an invalid `.aegis.yml`) |
| 2 | Usage error: unknown subcommand or flag, or an invalid value for a global flag such as `--format` |
| 3 | Incomplete scan: the receipt does not certify that every required inspection completed (`ScanReceipt::allows_safe()` is false — a required file could not be read, was skipped by the size limit, or had no analyzer such as a binary). Reported findings stay in the output and receipt, but an unproven inspection never passes as clean |

The exit code is decided from the scan's own receipt, so it always agrees
with both the inspection completeness and the finding policy the receipt
records; informational (`info`) severity findings never affect it. With
`--baseline`, code 1 means the scan produced findings that are not in the
baseline; findings already recorded there do not affect the exit code.

A scan of an empty directory has completed every inspection there was,
so it exits 0 rather than 3: "nothing to inspect" is not the same as
"nothing was proven".

### Binaries and unsupported files

Aegis analyzes text sources. Binary files have no analyzer and are not
scanned, and the CLI exposes no flag that changes this. A binary is
still a required inspection in the receipt, so one unignored binary
anywhere in the scanned tree leaves the receipt incomplete and the scan
exits 3 — even when zero findings were reported. Findings from the
files that were inspected remain in the output and receipt.

For directory scans, the supported remediation for a binary or other
unsupported asset that is intentionally present is an explicit
`.aegisignore` rule in the scan root. A directory scan loads
`.aegisignore` from the scan root before it walks, and ignored paths are
excluded before inspection and recorded as excluded — never as a
required failure — so they do not block the receipt. Rules are
gitignore-style globs; see
[Configuration](CONFIGURATION.md#ignoring-files) for the full syntax:

```text
# Intentionally shipped binaries and assets with no analyzer
assets/logo.png
fixtures/*.bin
```

This remediation applies to directory scans only. Single-file scans —
`scan --file <file>`, or `scan <file>` naming a file — do not read
`.aegisignore`: there is no tree to exclude from, and the named file is
the whole required inspection. A binary named on the command line
therefore fails closed either way: `scan --file <file>` exits 3 with an
incomplete receipt, while bare `scan <file>` uses directory-walk mode and
returns a scan error (exit 1, no receipt) when that lone required file is
unsupported. Keep
`.aegisignore` rules narrow so they cover only the named assets. The
fail-closed exit is the guarantee that everything the scan was asked to
inspect was actually inspected, and there is no flag that turns it off.

## Configuration

There is no global configuration *settings* file that Aegis reads
automatically — a run's settings come from CLI flags, plus optional JSON
profile documents selected with the top-level `-c/--config` flag. The
one auto-read state file is `<config dir>/aegis/pattern-state.json`,
written by `aegis enable`/`aegis disable` and applied to every scan and
`aegis list`. The daemon and the MCP server read the same file when
`AEGIS_PATTERN_STATE` names it. The config directory follows the XDG
convention: it is `$XDG_CONFIG_HOME` when set, otherwise `~/.config`. See
[Configuration](CONFIGURATION.md) for the profile schema and the
presets shipped in `config/profiles/`.
