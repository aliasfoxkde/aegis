# Aegis Documentation

<!-- currency: current 2026-12-17 -->

Comprehensive security scanning tool for DevOps, CI/CD pipelines, and AI systems.

## Getting Started

- [Installation Guide](guides/INSTALLATION.md) - Install via binary releases or source
- [Quick Start](guides/QUICK_START.md) - Basic usage and common workflows
- [Configuration](guides/CONFIGURATION.md) - Profiles and options

## Usage

- [CLI Reference](guides/CLI.md) - All available commands
- [Finding baselines](guides/BASELINES.md) - Metadata, refresh, staleness, and CI use
- [Structural analysis](guides/STRUCTURAL_ANALYSIS.md) - Repository-level checks and their limits
- [Lean formal-verification signals](guides/LEAN_FORMAL_VERIFICATION.md) - Static Lean source markers and their limits
- [Lean project audit and CI](guides/LEAN_PROJECT_AUDIT.md) - Fast project inventory and Lean-backed CI boundaries
- [Triage](guides/TRIAGE.md) - Path classes, synthetic values, and secret verdicts
- [CI/CD Integration](guides/CICD_INTEGRATION.md) - GitHub, GitLab, Jenkins, Azure
- [MCP Server](guides/MCP.md) - Model Context Protocol integration

## Patterns

- [Detection Patterns](patterns/README.md) - Index of 683 patterns across 36 categories
- [Category pages](patterns/categories/) - Per-category detail: regex, scoping, and verified examples for every pattern
- [Pattern Specification](PATTERNS.md) - How patterns work
- [Adding Patterns](guides/ADDING_PATTERNS.md) - Contribute new patterns

## Development

- [Architecture Overview](architecture/OVERVIEW.md) - System design
- [Modules](MODULES.md) - What each crate does and how they fit together
- [Coding Standards](CODING_STANDARDS.md) - Rust conventions
- [Building from Source](guides/BUILDING.md) - Contributor setup
- [Releases](guides/RELEASES.md) - The release pipeline and the assets it ships

## Planning

- [Project Plan](PLAN.md) - Roadmap and milestones
- [Enhancement Roadmap](ENHANCEMENT_ROADMAP.md) - Archived research snapshot
- [Expansion Plan](planning/EXPANSION_PLAN.md) - Where the work goes next
- [Planning Handoff](planning/HANDOFF.md) - State of play for the next agent
- [Hill-climb roadmap, 2026-12-12](planning/HILL_CLIMB_ROADMAP_2026-12-12.md) - Ordered scanner, baseline, throughput, MCP, and documentation work

## Audits and evidence

- [Systematic re-audit and phased plan, 2026-12-17](audits/2026-12-17-systematic-audit-and-phased-plan.md) - Current baseline (v0.6.7, PR #315), findings, and the ordered work plan
- [Systematic gap audit, 2026-12-09](audits/2026-12-09-systematic-gap-audit.md) - Implementation evidence and cross-repository follow-up (status refreshes through 2026-12-17)
- [Gap analysis, 2026-11-23](audits/2026-11-23-gap-analysis.md) - The
  current open findings and the ordered work to close them
- [Lean project audit plan](audits/2026-12-03-lean-project-audit-plan.md) - Implementation decisions, scope, and validation record
- [Lean integration research](audits/2026-12-03-lean-fast-integration-research.md) - Official-source research on Lake, caching, and CI safety
- [Gap analysis, 2026-11-16](audits/2026-11-16-gap-analysis.md) - The
  pass whose work order was executed in full
- [R7 consumer qualification](audits/2026-09-19-R7-consumer-qualification.md)
- [GitForge integration evidence](audits/2026-11-16-gitforge-integration-evidence.md)
- [Stale branch cleanup](audits/2026-11-16-stale-branch-cleanup.md)

## Receipts and handoffs

- [v0.6.5 release receipt](progress/AEGIS_V0_6_5_RELEASE_RECEIPT_2026-11-17.md)
- [R0 identity inventory](progress/AEGIS_R0_IDENTITY_INVENTORY_2026-10-12.md)
- [Dockerfile scope precision receipt](progress/DOCKERFILE_SCOPE_PRECISION_RECEIPT_2026-09-14.md)
- [Atheon parity and rollout handoff](handoffs/2026-10-11-aegis-atheon-parity-and-rollout.md)

## Resources

- [Project Plan](PLAN.md) - Roadmap and milestones
- [GitHub Repository](https://github.com/aliasfoxkde/aegis)
- [Report Issues](https://github.com/aliasfoxkde/aegis/issues)
