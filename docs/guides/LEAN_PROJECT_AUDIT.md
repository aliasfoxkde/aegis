# Lean project audit and CI

<!-- currency: current 2026-12-14 -->

`aegis audit lean` inventories Lean project configuration and supported GitHub Actions workflow evidence. It is a fast, read-only check: it does not parse Lean source bodies, evaluate `lakefile.lean`, start Lean/Lake, install toolchains, or download dependencies. It reports what configuration is present; it cannot prove that CI ran successfully.

## Local commands

```bash
# Project and workflow inventory (human output)
aegis audit lean .

# Versioned machine-readable report
aegis --format json audit lean .

# Make selected configuration evidence required
aegis audit lean . --require project --require toolchain --require ci-build

# Scan Lean source markers independently
aegis scan . --categories formal-verification
```

Supported requirements are `project`, `toolchain`, `manifest`, `ci-build`, `ci-test`, `ci-lint`, `ci-action-pin`, and `axiom-audit`. Without `--require`, missing evidence is informational. A requirement passes only when the auditor observes matching configuration. Workflow text is evidence of configuration, not execution or success. The `ci-action-pin` requirement checks that every observed Lean Action reference uses a full commit SHA. GitLab CI, Azure Pipelines, and Jenkins configuration files are listed as unsupported; workflow scripts and dynamic construction may hide individual checks and are reported as unknown when recognized. Inspect the report and keep the actual required CI status check enabled.

The JSON report has `schema_version: 1`. It separates discovered project metadata from CI evidence and gives evidence statuses (`detected`, `review`, `not_detected`, `unknown`). Manifest URLs and raw contents are not returned. Lean source counts exclude `lakefile.lean` configuration files and assign files to their nearest discovered project root. The scanner skips common generated trees and honors root `.gitignore`/`.aegisignore` rules. It never follows symlinks; if it encounters any, traversal is marked incomplete so a symlinked project cannot be mistaken for an exhaustive inventory.

For a declarative `lakefile.toml`, the audit honors a literal relative `manifestFile` setting and reads that manifest only when the path stays inside the project and contains no symlink. Absolute paths, parent traversal, malformed settings, and symlinked paths are reported as unknown. Lake's Lean configuration remains unevaluated, so a project with `lakefile.lean` always has an unknown manifest status: it may configure a different path, even when the default manifest exists. Lake documents `manifestFile` as a package layout option ([Lake configuration options](https://github.com/leanprover/lake/blob/master/README.md#package-configuration-options)).

## Lean-backed CI

Use the project's pinned `lean-toolchain` and Lake configuration for authoritative elaboration/build checks. The following is a minimal GitHub Actions example. It uses a read-only token, no secrets, a bounded job, a full SHA for both actions, and explicitly asks the maintained Lean action to build and run the project's configured tests. Review and update the action pins through the normal dependency-update process. The Aegis commands are shown separately because the project must first install Aegis using its own trusted version-pinning policy.

```yaml
name: Lean verification
on:
  pull_request:
  push:
    branches: [main]
permissions:
  contents: read
concurrency:
  group: lean-${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: true
jobs:
  lean:
    runs-on: ubuntu-latest
    timeout-minutes: 20
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: leanprover/lean-action@ba3fdfe5c4476c925da13bf11a005ddb47e47aee # v1.7.1
        with:
          auto-config: false
          build: true
          test: true
          lint: false
          axiom-audit: false
```

After installing Aegis from a trusted, pinned release, run its source and project checks in the same or a separate job:

```bash
aegis scan . --categories formal-verification
aegis audit lean . --require project --require toolchain --require ci-build --require ci-test
```

Set `lint: true` only when the project has configured `lake lint`. Axiom checking should follow the project's theorem-selection and allowed-axiom policy; the action can run an axiom audit, but Aegis cannot decide which declarations or custom axioms the project intends to trust. The source scan, project inventory, Lake build/tests, lint, and axiom policy are distinct checks and should appear as distinct CI evidence.

GitHub caches are an optimization, not verification evidence. Keep permissions read-only on pull-request jobs, do not expose secrets to PR-controlled code, and do not let untrusted runs write cache entries consumed by privileged jobs. Lean/Lake already provide incremental build behavior; measure cold and warm CI before adding a second cache layer.

References: [Lean Lake build reference](https://github.com/leanprover/reference-manual/blob/main/Manual/BuildTools/Lake.lean), [leanprover/lean-action](https://github.com/leanprover/lean-action), [GitHub dependency-cache security](https://docs.github.com/en/actions/reference/workflows-and-actions/dependency-caching).
