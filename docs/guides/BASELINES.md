# Finding baselines

<!-- currency: current 2026-12-13 -->

A baseline lets a CI gate report only findings that are new since the baseline
was recorded. Aegis matches findings by their exact fingerprint; a matching
finding is filtered from the report and counted in
`stats.baseline_suppressed_count`.

## Create or refresh

Refresh a baseline from a complete directory scan:

```bash
aegis baseline refresh . --output .aegis/baseline.json
```

The command writes JSON regardless of the global output format. Findings do
not make refresh fail: the point is to record the current findings. An
incomplete scan does fail, and leaves the existing destination intact. The
output must be outside the scanned directory or below `.aegis/`, which the
scanner excludes from the walk.

Profiles can be selected with `--config`, for example:

```bash
aegis --config production baseline refresh . --output .aegis/baseline.json
```

The profile's categories, severity threshold, anomaly detectors, symlink
setting, clone setting, and path classifications determine which findings are
recorded. A profile's existing baseline is deliberately ignored during
refresh.

Use the baseline in subsequent scans:

```bash
aegis --config production scan . --baseline .aegis/baseline.json
```

## Metadata and compatibility

JSON reports include `baseline_metadata` with a schema version, creation time
in Unix seconds, and the Aegis version. A baseline older than 90 days produces
a stale-baseline warning. Staleness is advisory: exact fingerprints remain
active and are never expired automatically. Refresh it after reviewing the
current scan's findings.

Aegis continues to read both legacy arrays of findings and older JSON reports
without metadata. Unknown metadata schema versions also remain usable by exact
fingerprint; Aegis warns so an operator can review compatibility. The metadata
field is additive, so consumers that ignore unknown JSON fields continue to
work.

For integrations that merge scan reports into a checked-in baseline, keep the
existing merge flow and refresh the artifact when adopting a release that
supports this command. The current known direct consumer in
`backend-fixed` is pinned to Aegis 0.6.3; upgrade that pin and re-record through
its merge script as a separate rollout. Do not hand-edit its baseline format
or bypass its stable-ID merge behavior.
