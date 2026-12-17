# Path-scoped rules

<!-- currency: current 2026-12-14 -->

## Contract

Pattern definitions may set `match_target: path`. The regex then evaluates
the normalized source path of the scanned unit and is never run against the
unit's content. Definitions written before this field existed default to
`content`; the default is omitted when serializing to preserve existing
bundles and reports.

A path label alone is not proof that a file exists. The scanner evaluates
path rules only when the entry point has path evidence:

| Scan mode | Evidence recorded in a finding | What it establishes |
|---|---|---|
| `scan_file` / `scan_dir` | scanned filesystem path; Git tracking is not verified | A readable, non-ignored file exists at that path. Untracked files may be included. |
| CLI `--staged` | path and content read from Git's index | The path is staged for commit. The index, not the working tree, supplies content. |
| `scan_diff` | diff target path | The patch adds content to that path. Deletions do not create a path finding. |
| `scan_string` | none | Content is scanned; the caller-supplied source label cannot trigger path rules. |
| explicit path-evidence API | caller-selected provenance | The caller must establish the stated source before invoking the API. |

Staged scans do not apply `.gitignore` to index entries: force-added tracked
files remain visible. Built-in exclusions and Aegis ignore rules still apply.
Working-tree walks use the configured ignore behavior. Paths skipped as
ignored, binary, or oversized do not produce path findings; the scan receipt
records their disposition.

Path findings use the normal rule identity, category/severity filters,
suppression, baseline, and path classification pipeline. They anchor at line
1 for filesystem and index scans, and at the first added target line for a
diff. Reports include the evidence source in the finding description.

## `env-file-in-git`

The rule matches a final path segment named `.env` or `.env.<suffix>`
case-insensitively, with either slash style accepted. `.envrc`, `env.prod`,
and `settings.env` are not candidates. The exact suffixes `example`, `sample`,
and `template` are excluded as conventional templates. Other suffixes remain
candidates; the scanner does not infer safety from an unfamiliar suffix.
Secret-shaped values inside a template remain covered by the independent
credential rules.

This rule name is retained so existing `aegis:ignore:env-file-in-git`
directives remain valid. Its description and evidence text distinguish a
working-tree presence check from authoritative Git-index evidence.

## User-defined rules

`.aegis.yml` supports `match_target: content` (default) or `match_target: path`.
For path rules, write the regex against a normalized slash-separated path.
`exclude` applies to the matched path span. `file_extensions`, when present,
continues to restrict the source unit by its extension.

```yaml
patterns:
  - name: private-config-path
    category: devops
    match: '(?:^|/)private\\.toml$'
    match_target: path
    severity: high
    confidence: high
    description: Private configuration file is present
```
