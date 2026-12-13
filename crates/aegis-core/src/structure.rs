//! Relationship-aware checks over repository configuration files.
//!
//! File patterns cannot safely establish a workflow trust boundary that
//! depends on its trigger, checkout ref, and later steps. This module parses
//! supported workflow YAML and reports only when all three signals agree.

use serde_yaml::Value;

/// A repository-level structural observation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StructuralObservation {
    /// Stable rule name.
    pub pattern_name: &'static str,
    /// Workflow path relative to the scan root where possible.
    pub path: String,
    /// Stable evidence description used for baseline identity.
    pub evidence: &'static str,
    /// Remediation-oriented explanation.
    pub description: &'static str,
}

/// Return whether a path is a GitHub Actions workflow that this pass can
/// analyze. Other YAML files remain in the ordinary per-file scan.
#[must_use]
pub fn is_workflow_path(path: &str) -> bool {
    let normalized = path.replace('\\', "/");
    let workflows = normalized
        .rfind("/.github/workflows/")
        .map(|index| index + 1)
        .or_else(|| normalized.starts_with(".github/workflows/").then_some(0));
    let Some(workflows) = workflows else {
        return false;
    };
    let name = &normalized[workflows + ".github/workflows/".len()..];
    let supported_extension = std::path::Path::new(name)
        .extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| {
            extension.eq_ignore_ascii_case("yml") || extension.eq_ignore_ascii_case("yaml")
        });
    !name.is_empty() && !name.contains('/') && supported_extension
}

/// Analyze one workflow document for untrusted pull-request code execution.
///
/// The detector requires a `pull_request_target` trigger, an explicit
/// checkout of the pull request's head ref, and a later code-execution step
/// in the same job. It intentionally does not infer risk from the event name
/// alone.
#[must_use]
pub fn analyze_workflow(path: &str, source: &str) -> Vec<StructuralObservation> {
    let Ok(workflow) = serde_yaml::from_str::<Value>(source) else {
        return Vec::new();
    };
    let Some(root) = workflow.as_mapping() else {
        return Vec::new();
    };
    if !has_pull_request_target(root.get(Value::String("on".to_string()))) {
        return Vec::new();
    }
    let Some(jobs) = root
        .get(Value::String("jobs".to_string()))
        .and_then(Value::as_mapping)
    else {
        return Vec::new();
    };

    for job in jobs.values().filter_map(Value::as_mapping) {
        let Some(steps) = job
            .get(Value::String("steps".to_string()))
            .and_then(Value::as_sequence)
        else {
            continue;
        };
        let mut checked_out_untrusted_head = false;
        for step in steps {
            let Some(step) = step.as_mapping() else {
                continue;
            };
            let uses = step
                .get(Value::String("uses".to_string()))
                .and_then(Value::as_str)
                .unwrap_or_default();
            if uses.starts_with("actions/checkout@") {
                let checkout_inputs = step
                    .get(Value::String("with".to_string()))
                    .and_then(Value::as_mapping);
                let ref_value = checkout_inputs
                    .and_then(|with| with.get(Value::String("ref".to_string())))
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let checkout_path_is_workspace = checkout_inputs
                    .and_then(|with| with.get(Value::String("path".to_string())))
                    .and_then(Value::as_str)
                    .is_none_or(|path| path == "." || path == "./");
                if checkout_path_is_workspace {
                    checked_out_untrusted_head = is_pull_request_head_ref(ref_value);
                }
                continue;
            }
            if !checked_out_untrusted_head {
                continue;
            }
            let run = step
                .get(Value::String("run".to_string()))
                .and_then(Value::as_str)
                .is_some_and(contains_code_execution_command);
            let local_action = uses.starts_with("./");
            if run || local_action {
                return vec![StructuralObservation {
                    pattern_name: "github-actions-pull-request-target-untrusted-code",
                    path: path.to_string(),
                    evidence: "pull_request_target+head_checkout+execution",
                    description: "This pull_request_target job checks out an untrusted pull request head and then executes code from the checkout. Run untrusted validation on pull_request without privileged secrets, or move the trusted privileged step so it never executes pull request code.",
                }];
            }
        }
    }
    Vec::new()
}

fn has_pull_request_target(on: Option<&Value>) -> bool {
    match on {
        Some(Value::Mapping(events)) => {
            events.contains_key(Value::String("pull_request_target".to_string()))
        }
        Some(Value::Sequence(events)) => events
            .iter()
            .any(|event| event.as_str() == Some("pull_request_target")),
        Some(Value::String(event)) => event == "pull_request_target",
        _ => false,
    }
}

fn is_pull_request_head_ref(reference: &str) -> bool {
    let normalized = reference.to_ascii_lowercase().replace(' ', "");
    normalized.contains("github.event.pull_request.head.sha")
        || normalized.contains("github.event.pull_request.head.ref")
        || normalized.contains("github.head_ref")
}

fn contains_code_execution_command(command: &str) -> bool {
    command.lines().any(|line| {
        let command = line.trim_start().trim_start_matches(['-', ' ']);
        [
            "npm ", "npm\n", "npx ", "pnpm ", "yarn ", "bun ", "cargo ", "rustc ", "go ",
            "python ", "python3 ", "pip ", "pytest", "make ", "bash ", "sh ", "docker ", "podman ",
            "gradle ", "mvn ", "./",
        ]
        .iter()
        .any(|prefix| command.starts_with(prefix))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const UNSAFE: &str = r"
name: test
on:
  pull_request_target:
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: npm install && npm test
";

    #[test]
    fn recognizes_only_workflow_paths() {
        assert!(is_workflow_path("repo/.github/workflows/ci.yml"));
        assert!(is_workflow_path("repo/.github/workflows/CI.YAML"));
        assert!(is_workflow_path("C:\\repo\\.github\\workflows\\ci.yaml"));
        assert!(!is_workflow_path("repo/.github/workflows/nested/ci.yml"));
        assert!(!is_workflow_path("repo/config/ci.yml"));
    }

    #[test]
    fn detects_untrusted_checkout_followed_by_execution() {
        let findings = analyze_workflow(".github/workflows/ci.yml", UNSAFE);
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].pattern_name,
            "github-actions-pull-request-target-untrusted-code"
        );
        for reference in [
            "${{ github.event.pull_request.head.sha }}",
            "${{ github.event.pull_request.head.ref }}",
            "${{ github.head_ref }}",
        ] {
            let workflow = UNSAFE.replace("${{ github.event.pull_request.head.sha }}", reference);
            assert_eq!(analyze_workflow("ci.yml", &workflow).len(), 1);
        }
        for event in ["on: [pull_request_target]", "on: pull_request_target"] {
            let workflow = UNSAFE.replace("on:\n  pull_request_target:", event);
            assert_eq!(analyze_workflow("ci.yml", &workflow).len(), 1);
        }
        let local_action =
            UNSAFE.replace("run: npm install && npm test", "uses: ./untrusted-action");
        assert_eq!(analyze_workflow("ci.yml", &local_action).len(), 1);
    }

    #[test]
    fn ignores_event_alone_and_safe_checkout_refs() {
        let event_only = "name: CI\non:\n  pull_request_target:\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: npm test\n";
        assert_eq!(analyze_workflow("ci.yml", event_only), Vec::new());
        let base_ref = UNSAFE.replace(
            "github.event.pull_request.head.sha",
            "github.event.pull_request.base.sha",
        );
        assert_eq!(analyze_workflow("ci.yml", &base_ref), Vec::new());
        let separate_checkout = UNSAFE.replace(
            "ref: ${{ github.event.pull_request.head.sha }}",
            "ref: ${{ github.event.pull_request.head.sha }}\n          path: untrusted",
        );
        assert_eq!(analyze_workflow("ci.yml", &separate_checkout), Vec::new());
        let second_job_executes = "name: CI\non: pull_request_target\njobs:\n  checkout:\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n  execute:\n    steps:\n      - run: npm test\n";
        assert_eq!(analyze_workflow("ci.yml", second_job_executes), Vec::new());
        let additional_checkout_keeps_the_default_workspace_untrusted = UNSAFE.replace(
            "      - run: npm install && npm test",
            "      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.base.sha }}\n          path: trusted-copy\n      - run: npm install && npm test",
        );
        assert_eq!(
            analyze_workflow(
                "ci.yml",
                &additional_checkout_keeps_the_default_workspace_untrusted
            )
            .len(),
            1
        );
        for reference in [
            "${{ github.event.pull_request.head.ref }}",
            "${{ github.head_ref }}",
        ] {
            assert!(is_pull_request_head_ref(reference));
        }
        assert_eq!(
            analyze_workflow("ci.yml", "on: pull_request_target\n"),
            Vec::new()
        );
        assert_eq!(
            analyze_workflow(
                "ci.yml",
                "on: pull_request_target\njobs:\n  build:\n    runs-on: ubuntu-latest\n"
            ),
            Vec::new()
        );
    }

    #[test]
    fn ignores_non_executable_steps_after_untrusted_checkout() {
        let workflow = UNSAFE.replace("npm install && npm test", "echo inspected");
        assert_eq!(analyze_workflow("ci.yml", &workflow), Vec::new());
    }

    #[test]
    fn ignores_invalid_yaml() {
        assert_eq!(analyze_workflow("ci.yml", "on: [broken"), Vec::new());
        assert_eq!(analyze_workflow("ci.yml", "[]"), Vec::new());
        assert_eq!(analyze_workflow("ci.yml", "plain scalar"), Vec::new());
        assert_eq!(analyze_workflow("ci.yml", "jobs: {}\n"), Vec::new());
    }
}
