# Structural repository analysis research — 2026-12-02

## Scope and method

Reviewed the current Aegis tree and the four user-named skill repositories on
2026-12-02. Source facts below come from project READMEs and inspected skill
files; security guidance comes from the owning standards/documentation. The
recommendations are inferences for Aegis, not claims that any source project
has a complete or universally suitable SDLC.

## What the references contribute

| Source | Observed design | Aegis application |
|---|---|---|
| [t3dotgg/tstack](https://github.com/t3dotgg/tstack) | Skills are small, composable workflows; PR filing checks the branch diff against its goal, follows repo title conventions, describes the problem before implementation, and checks the submission for secrets. Its larger workflows chain implementation, review, filing, and CI follow-up. | Make each scanner capability a small contract with an explicit owner, evidence, and review boundary. PR hygiene is an agent workflow, not a source-code detection category. |
| [Cursor pstack](https://github.com/cursor/plugins/tree/main/pstack) | Playbooks classify work, use worktrees, make one PR one verifiable unit, and define a verification result. Its PR playbook expects ready PRs with a short Why/What/Scope/Tradeoffs/Blast Radius/Verification briefing. | Keep scanner changes isolated in a worktree and PR. Record exact local checks and wait for hosted gates; do not claim source inspection equals live workflow validation. |
| [mattpocock/skills](https://github.com/mattpocock/skills) | The repository describes its skills as small, adaptable, composable, and model/framework agnostic. The PR skill prioritizes concise evidence, a compact change model, merge risk, and blast radius. | Prefer a reusable analyzer seam over a hard-coded second walker. Preserve portable scan behavior and explain findings in terms operators can review. |
| [GauntletQA](https://github.com/aliasfoxkde/GauntletQA) | QA starts from project instructions, manifests and CI; tasks have observable outcomes, scope, dependencies, and acceptance checks. It maps user-visible Gherkin scenarios to executable tests, uses risk-based layers, and requires exact evidence. | Use positive and negative workflow fixtures for a structural rule. Gherkin is not warranted for this library-level YAML relationship; preserve it as an option for an actual user-facing CLI/service scenario. |

The GauntletQA project is explicitly a work in progress. Its own repository
setup note distinguishes settings verified through an API from settings that
remain unverified, and its integration model says an adapter is supported only
after positive and failure paths have evidence. This is a useful evidence
discipline; it does not establish that Aegis should adopt its toolchain or
quality targets wholesale.

## Aegis baseline and gap

Observed in this checkout:

- Aegis already recursively walks directories with `walkdir`, honors ignore
  and symlink boundaries, records failed inspection units, scans files in
  parallel, and runs a statistical post-pass over file metrics.
- Normal regex patterns are file-local. They cannot reliably establish that
  an event, checkout ref, and later execution step compose into one workflow
  trust-boundary violation.
- The current audit explicitly deferred `pull_request_target` trust analysis,
  Kubernetes RBAC joins, and Terraform IAM breadth because these require
  relationships or data flow rather than a line-level match
  ([2026-12-01 audit](2026-12-01-devops-sdlc-pattern-audit.md)).
- Aegis already has format, strict Clippy, rustdoc, three-OS, coverage,
  dependency, CodeQL, workflow-lint, shell-lint, and quick-check contracts.
  A new generic “add more gates” proposal would duplicate existing controls.

The useful gap is therefore **relationship-aware analysis over a bounded set
of repository files**, not another recursive walker or another broad set of
regexes. The initial implementation adds a structured GitHub Actions check to
the existing directory-walk pipeline and reports it as a structural finding
in the existing `devops` category. A separate category is premature while
there is only one detector and category filters already provide the right
operator-facing routing.

## First structural rule

The first detector reports only when a single GitHub Actions job contains all
three signals:

1. the workflow is triggered by `pull_request_target`;
2. `actions/checkout` explicitly checks out a recognized pull-request head
   expression into the default workspace; and
3. a later step executes a recognized build/test/package command or invokes a
   local action.

GitHub documents that `pull_request_target` has base-repository token/secrets
trust and that explicitly checking out pull-request head code and running it
creates the dangerous boundary. GitHub's own unsafe example uses
`github.event.pull_request.head.sha` followed by `make test`.
[Securely using `pull_request_target`](https://docs.github.com/en/actions/reference/security/securely-using-pull_request_target)
is the primary basis for the rule.

The first implementation uses the existing `serde_yaml` dependency and
file/directory scanning path. It is intentionally narrower than a general
workflow taint engine. Known limitations: it does not follow aliases, indirect expressions,
composite/reusable action bodies, artifact transfers between jobs, job
conditions, permissions, or arbitrary command wrappers. It can miss execution
commands outside its known prefixes. It must not be described as a complete
GitHub Actions security validator. Keep `actionlint` and GitHub's platform
guidance as complementary controls.

## SDLC and DevOps recommendations

NIST SSDF is a high-level set of secure-development practices designed to be
integrated into an SDLC; it is a program framework, not a repository scanner
rule catalog ([NIST SP 800-218](https://nvlpubs.nist.gov/NISTpubs/SpecialPublications/NIST.SP.800-218.pdf)).
Use it to map organizational practices and evidence, while Aegis remains
limited to properties that can be observed from source/configuration.

Recommended staged roadmap:

| Phase | Work | Acceptance evidence | Gate / deferral |
|---|---|---|---|
| 1 | Bounded workflow structure analyzer and `pull_request_target` head-execution detector | Unsafe positive; event-only, base-ref and non-execution negatives; directory-scan integration; CLI and API report as `kind=structural` | Land as one focused PR; hosted full gates must pass. |
| 2 | Workflow data-flow model: permissions, untrusted event expressions, shell inputs, reusable/composite workflows, artifact/job edges | Parsed graph fixtures; safe counterexamples; explicit unsupported syntax; comparison to actionlint and GitHub examples | Do not elevate to high confidence until it proves the risky path through indirection and avoids safe cases. |
| 3 | Kubernetes structural joins (Role/ClusterRole → RoleBinding/ClusterRoleBinding → subjects and namespace) | Multi-document YAML tests including shadowed names, namespace boundaries, wildcard rules and safe cases | Prefer an established policy engine/parser if existing dependency size and maintenance are better than a local partial implementation. |
| 4 | Repository QA/SDLC inventory and command-consistency checks | Detect commands in workflow/scripts that do not resolve within the correct package/workspace; fixture for monorepos, generated files, aliases, and conditional commands | Report as diagnostics first; no “missing tests/CI/docs” security finding without a project profile and explicit policy. |
| 5 | Evaluate a `project-structure` category | At least several independently useful structural rules with stable severities, configuration, docs, and per-rule precision evidence | Create only when operator filtering and category reporting are materially clearer than `devops`, `git-hygiene`, or existing categories. |
| 6 | User-visible acceptance scenario pilot | One CLI/MCP flow where Gherkin improves shared contract readability and each scenario is bound to executable tests | Gherkin remains optional; do not add a runner solely for prose coverage. |

Repository hygiene such as PR naming, branch/worktree lifecycle, review, and
merge controls belongs in contributor guidance, CI policy, and repository
rulesets. Aegis can validate some concrete configuration but cannot infer
whether a branch was reviewed or a worktree was safe to delete from source
files. Do not manufacture scanner findings for process claims that require
GitHub/runtime state.

## Sources inspected

- tstack README and `skills/file-pr/SKILL.md`:
  https://github.com/t3dotgg/tstack and
  https://github.com/t3dotgg/tstack/blob/main/skills/file-pr/SKILL.md
- Cursor pstack README and playbooks:
  https://github.com/cursor/plugins/tree/main/pstack
- mattpocock skills README and `skills/engineering/pr/SKILL.md`:
  https://github.com/mattpocock/skills and
  https://github.com/mattpocock/skills/blob/main/skills/engineering/pr/SKILL.md
- GauntletQA README, QA procedures, repository setup and strict-linting
  reference: https://github.com/aliasfoxkde/GauntletQA
- GitHub Actions security reference:
  https://docs.github.com/en/actions/reference/security/securely-using-pull_request_target
- NIST SSDF 1.1:
  https://nvlpubs.nist.gov/NISTpubs/SpecialPublications/NIST.SP.800-218.pdf
