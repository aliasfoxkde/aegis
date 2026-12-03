//! CLI rendering and gate policy for Lean project inventory.

use aegis_core::lean_project::{audit, EvidenceStatus, LeanProjectReport};
use anyhow::{bail, Result};
use std::path::Path;

/// Run a static Lean project audit and render its report.
///
/// # Errors
///
/// Returns an error when the root cannot be audited, report serialization fails,
/// or an explicitly required check is not detected.
pub fn run(root: &Path, json: bool, required: &[String]) -> Result<()> {
    let report = audit(root)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        render_human(&report);
    }
    if !report.complete && !required.is_empty() {
        bail!("cannot verify required Lean checks because the project audit was incomplete");
    }
    let missing = unmet_requirements(&report, required);
    if !missing.is_empty() {
        bail!(
            "required Lean project evidence not detected: {}",
            missing.join(", ")
        );
    }
    Ok(())
}

fn render_human(report: &LeanProjectReport) {
    println!("Lean project audit (static; no Lean or Lake commands run)");
    println!(
        "Traversal: {}",
        if report.complete {
            "complete"
        } else {
            "incomplete"
        }
    );
    if report.projects.is_empty() {
        println!("Projects: none detected");
    }
    for project in &report.projects {
        println!(
            "Project {} ({} Lean source files)",
            project.root, project.lean_source_files
        );
        println!("  toolchain: {}", display(&project.toolchain));
        println!("  Lake config: {}", display(&project.lake_config));
        println!("  manifest: {}", display(&project.manifest));
    }
    println!("GitHub Actions workflows: {}", report.ci.workflows.len());
    for provider in &report.ci.unsupported_providers {
        println!("  unsupported CI provider config: {provider}");
    }
    for (name, status) in [
        ("Lean setup", &report.ci.lean_setup),
        ("Lean Action SHA pin", &report.ci.lean_action_pin),
        ("lake build", &report.ci.build),
        ("lake test", &report.ci.test),
        ("lake lint", &report.ci.lint),
        ("Aegis source scan", &report.ci.aegis_source_scan),
        ("axiom audit", &report.ci.axiom_audit),
    ] {
        println!("  {name}: {}", display(status));
    }
    for notice in &report.notices {
        println!("Notice: {notice}");
    }
}

fn display(status: &EvidenceStatus) -> String {
    match status {
        EvidenceStatus::Detected { detail } => format!("detected — {detail}"),
        EvidenceStatus::Review { detail } => format!("review — {detail}"),
        EvidenceStatus::NotDetected => "not detected".into(),
        EvidenceStatus::Unknown { detail } => format!("unknown — {detail}"),
    }
}

fn unmet_requirements(report: &LeanProjectReport, required: &[String]) -> Vec<String> {
    required
        .iter()
        .filter(|requirement| match requirement.as_str() {
            "project" => report.projects.is_empty(),
            "toolchain" => {
                report.projects.is_empty()
                    || report
                        .projects
                        .iter()
                        .any(|project| !is_detected(&project.toolchain))
            }
            "manifest" => {
                report.projects.is_empty()
                    || report
                        .projects
                        .iter()
                        .any(|project| !is_detected(&project.manifest))
            }
            "ci-build" => !is_detected(&report.ci.build),
            "ci-test" => !is_detected(&report.ci.test),
            "ci-lint" => !is_detected(&report.ci.lint),
            "ci-action-pin" => !is_detected(&report.ci.lean_action_pin),
            "axiom-audit" => !is_detected(&report.ci.axiom_audit),
            _ => true,
        })
        .cloned()
        .collect()
}

fn is_detected(status: &EvidenceStatus) -> bool {
    matches!(status, EvidenceStatus::Detected { .. })
}

/// Validate requirement selector names during argument processing.
///
/// # Errors
///
/// Returns an error when a requirement name is unsupported.
pub fn validate_requirements(required: &[String]) -> Result<()> {
    for requirement in required {
        if !matches!(
            requirement.as_str(),
            "project"
                | "toolchain"
                | "manifest"
                | "ci-build"
                | "ci-test"
                | "ci-lint"
                | "ci-action-pin"
                | "axiom-audit"
        ) {
            bail!("unknown Lean audit requirement `{requirement}`; choose project, toolchain, manifest, ci-build, ci-test, ci-lint, ci-action-pin, or axiom-audit");
        }
    }
    Ok(())
}
