# Scoped local verification implementation — 2026-12-13

## Goal

Provide a fast, repeatable local entry point that tells contributors exactly
which checks ran and what scope they covered. This complements CI; it cannot
replace gates that depend on another operating system, coverage collection,
MSRV, WASM, dependency services, or GitHub analysis.

## Interface and behavior

`scripts/verify-change.py` has three explicit modes:

- `hygiene`: format, workflow/shell checks, and scheduled-command contracts.
- `package --package NAME`: validates `NAME` against offline Cargo metadata,
  then runs hygiene, strict package Clippy, and that package's tests.
- `workspace`: runs hygiene, workspace Clippy and tests, and Rustdoc.

Package scope is selected by the caller. The command does not guess package
impact from changed paths. Cargo commands use `--locked`; metadata inspection
is offline and does not resolve or download dependencies. Each command has a
configurable timeout, and a timeout terminates its process group where the
platform supports it. Exit statuses distinguish passed, failed, timed out,
error, skipped, and (for dry runs) not run. `--json` emits a versioned receipt;
diagnostic tails go to stderr so stdout remains parseable JSON.

## Evidence

- `python3 scripts/test_verify_change.py`: 6 contract tests passed, covering
  explicit package scope, selected commands, invalid arguments, and timeout
  termination.
- `scripts/check-fast.sh`: passed, including actionlint, ShellCheck, and the
  scheduled-workflow contract tests.
- `python3 scripts/check-gate-parity.py origin/main`: passed; no existing gate
  was weakened.
- End-to-end `package --package aegis-patterns --json`: passed metadata,
  formatting, repository checks, strict package Clippy, and package tests.
- `python3 -m py_compile scripts/verify-change.py
  scripts/test_verify_change.py` and `git diff --check`: passed.

## Limits and follow-up

This command does not calculate a change graph or recommend an affected
package. That choice stays explicit until dependency-impact inference has a
sound model and regression evidence. It does not run coverage, MSRV, WASM,
security audits, CodeQL, or the platform matrix. CI required checks remain the
merge authority. Review the receipt schema if downstream automation begins
consuming it; schema version 1 is currently a local diagnostic contract.

The implementation phase closes only when the PR is merged with required CI
green. See [the project plan](../PLAN.md#phase-19--scoped-local-verification--in-implementation)
for phase status.
