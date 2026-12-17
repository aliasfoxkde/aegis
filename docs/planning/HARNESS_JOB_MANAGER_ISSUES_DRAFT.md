# Harness job manager issues (draft, not yet filed)

<!-- currency: current 2026-12-12 -->

Two defects found while validating Aegis work in a NAS worktree
(`/nas/Temp/repos/aegis/.claude/worktrees/...`) on 2026-11-26. Both are in
`scripts/harness_job_manager.py` in the separate `backend-fixed` repository.
These remain unfiled external issues; this note records the evidence and
regression expectations so they are not lost.

## Issue 1: `cargo-clippy` profile cannot stage an Aegis workspace

**Symptom.** `submit cargo-clippy --cwd <aegis worktree>` fails with
`Amortyx source is outside an allowed checkout: <workdir>`; exit without
running clippy.

**Cause.** Workspace staging is dispatched per profile at the spawn site
(`harness_job_manager.py` around line 2047): only `aegis-workspace-tests`
routes to `stage_aegis_workspace`. Other compiling-cargo profiles fall into
the Amortyx branch (`stage_amortyx_workspace` →
`amortyx_checkout_root_for_workdir`), which rejects an Aegis worktree.

**Fix shape.** Resolve the workspace root kind once and dispatch to the
matching stager, so compiling-cargo profiles can serve supported Aegis
checkouts.

**Regression check.** Submitting `cargo-clippy --cwd <aegis worktree>` stages
the Aegis snapshot and runs clippy to completion.

## Issue 2: `wait` returns immediately for a queued job

**Symptom.** `harness_job_manager.py wait <job-id> --timeout 3600` prints the
current `queued` status and exits 0 instead of waiting for completion.

**Impact.** Callers that trust `wait` treat a queued job as finished. A local
workaround used a bounded status-poll loop.

**Fix shape.** Poll with a bounded interval until the job reaches a terminal
state (`succeeded`, `failed`, or `cancelled`) or timeout; report final state
and return non-zero on failure or timeout.

**Regression check.** `wait` on a fresh queued job does not return before a
terminal state or the timeout.
