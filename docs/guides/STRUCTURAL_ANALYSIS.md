# Structural repository analysis

Aegis combines per-file patterns with checks that need relationships between
configuration fields. File and directory scans can analyze complete workflow
documents; staged and diff scans do not claim structural coverage because
their content may be partial or limited to changed lines.

## Current check

`github-actions-pull-request-target-untrusted-code` is emitted in the
`devops` category when the same GitHub Actions job has all of these:

1. A `pull_request_target` trigger.
2. An `actions/checkout` step whose `ref` uses a pull-request head expression
   and whose checkout path is the default workspace (or `.`).
3. A later `run` command recognized as code execution, or a local action.

This is a high-confidence risk indicator, not proof of exploitability. The
detector checks common package/build/test commands and local actions. It does
not evaluate arbitrary shell aliases, reusable workflows, composite-action
contents, artifact handoffs, multiple checkout paths, job dependencies,
conditions, permissions, secrets, or whether a checkout ref expression is
attacker-controlled through an alias. A clean result is not a workflow
security certification. Use
`actionlint` and GitHub's workflow security guidance alongside it.

The detector intentionally does not flag `pull_request_target` alone: GitHub
runs it with base-repository trust and the default checkout is the trusted
base revision. The trust boundary changes when a workflow explicitly checks
out a pull request head and executes its content. Aegis reports the workflow
file at line 1 because the finding describes a multi-field relationship,
not one exact source span. See [GitHub's guidance on
securely using `pull_request_target`](https://docs.github.com/en/actions/reference/security/securely-using-pull_request_target).

Structural checks are separate from the regex `PatternRegistry`: this rule is
not counted by `aegis list`, included in the shipped-pattern total, or
individually switched by `aegis enable/disable`. Category filtering and
baseline suppression still apply. The current rule is included whenever the
`devops` category is scanned.

## Extension criteria

Add structural checks only when they express a relationship that per-file
patterns cannot establish and the analyzer has enough context to avoid
guessing. For each detector, require:

- A concrete security or correctness property and authoritative references.
- Structured parsing or an established analyzer when nesting or data flow
  matters; do not approximate absence or relationships with regex.
- Positive and negative fixtures, including safe neighboring cases.
- A stable rule identity, explainable evidence, remediation, and an explicit
  scope/limitations statement.
- Bounded traversal and per-scan memory, with findings passed through the
  normal category, severity, path classification, and baseline filters.

The next candidate families are cross-file GitHub Actions trust/data-flow,
Kubernetes RBAC object joins, and repository QA command/CI consistency. Each
needs a dedicated parser or verifier and corpus evidence before implementation.
Gherkin remains optional: add it only when it clarifies an operator-visible
acceptance contract and has executable bindings.
