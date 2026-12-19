//! Read-only inventory of Lean projects and their declared CI checks.
//!
//! This module never evaluates Lake configuration or executes project code.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};
use walkdir::WalkDir;

/// Schema version for [`LeanProjectReport`].
pub const LEAN_PROJECT_REPORT_SCHEMA_VERSION: u32 = 1;
const MAX_CONFIG_BYTES: u64 = 1_048_576;

/// Result of a read-only Lean project inventory.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeanProjectReport {
    /// Stable JSON contract version.
    pub schema_version: u32,
    /// Root supplied by the caller, represented as a display path.
    pub scan_root: String,
    /// Whether directory traversal and root ignore configuration were complete.
    pub complete: bool,
    /// Discovered Lean project roots.
    pub projects: Vec<LeanProjectEvidence>,
    /// GitHub Actions evidence found under the supplied root.
    pub ci: CiEvidence,
    /// Non-fatal issues that prevented complete evidence collection.
    pub notices: Vec<String>,
}

/// Evidence for one Lean project root.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeanProjectEvidence {
    /// Path relative to the supplied scan root.
    pub root: String,
    /// Toolchain declaration, if present.
    pub toolchain: EvidenceStatus,
    /// Lake project configuration kind, if present.
    pub lake_config: EvidenceStatus,
    /// Manifest evidence, without dependency URLs or credentials.
    pub manifest: EvidenceStatus,
    /// Count of Lean source files below this root, excluding Lakefiles and nested projects.
    pub lean_source_files: u64,
}

/// Status for a single piece of project evidence.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceStatus {
    /// Evidence was observed and passed its lightweight structural check.
    Detected {
        /// Short explanation of the observed configuration.
        detail: String,
    },
    /// Evidence exists but appears mutable, malformed, or incomplete.
    Review {
        /// Short explanation of why the observed value needs review.
        detail: String,
    },
    /// The expected evidence was not found.
    NotDetected,
    /// The file could not be safely inspected.
    Unknown {
        /// Reason the file or configuration could not be inspected.
        detail: String,
    },
}

/// Observable checks declared by supported GitHub Actions workflows.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CiEvidence {
    /// Workflow files examined, relative to the scan root.
    pub workflows: Vec<String>,
    /// Known CI configuration files that this version does not parse.
    pub unsupported_providers: Vec<String>,
    /// Evidence for the individual check families.
    pub lean_setup: EvidenceStatus,
    /// Whether the Lean GitHub Action is pinned to a full commit SHA.
    pub lean_action_pin: EvidenceStatus,
    /// `lake build` evidence.
    pub build: EvidenceStatus,
    /// `lake test` evidence.
    pub test: EvidenceStatus,
    /// `lake lint` evidence.
    pub lint: EvidenceStatus,
    /// Aegis formal-verification source scan evidence.
    pub aegis_source_scan: EvidenceStatus,
    /// Project-owned axiom audit evidence.
    pub axiom_audit: EvidenceStatus,
}

/// Errors that prevent the project audit from starting.
#[derive(Debug, thiserror::Error)]
pub enum LeanProjectAuditError {
    /// The supplied root does not exist or is not a directory.
    #[error("Lean audit root is not a directory: {0}")]
    InvalidRoot(PathBuf),
    /// The root could not be read.
    #[error("could not inspect Lean audit root: {0}")]
    Io(#[from] std::io::Error),
}

/// Inventory Lean roots and supported GitHub Actions evidence beneath `root`.
///
/// Only configuration files are opened, files larger than 1 MiB are not read,
/// symlinks are not followed, and known build/cache directories are skipped.
/// A `lakefile.lean` is treated as data and is never evaluated.
///
/// # Errors
///
/// Returns an error when the root cannot be canonicalized or is not a directory.
pub fn audit(root: &Path) -> Result<LeanProjectReport, LeanProjectAuditError> {
    let display_root = root.display().to_string();
    let root = root.canonicalize()?;
    if !root.is_dir() {
        return Err(LeanProjectAuditError::InvalidRoot(root));
    }
    let mut projects = Vec::<LeanProjectEvidence>::new();
    let mut workflow_paths = Vec::<PathBuf>::new();
    let mut lean_source_paths = Vec::<PathBuf>::new();
    let mut workflow_symlink = false;
    let mut symlink_seen = false;
    let mut unsupported_providers = Vec::<String>::new();
    let mut notices = Vec::new();
    let mut complete = true;
    let ignores = crate::ignore::IgnoreManager::new();
    let ignore_files = [".gitignore", ".aegisignore", ".atheonignore"].map(|name| root.join(name));
    if ignore_files.iter().any(|path| is_symlink(path)) {
        notices.push("skipped symlinked root ignore configuration".into());
        complete = false;
    } else if let Err(error) = ignores.set_root(&root) {
        notices.push(format!("could not load root ignore file: {error}"));
        complete = false;
    }
    let walker = WalkDir::new(&root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|entry| {
            if entry.depth() == 0 || !entry.file_type().is_dir() {
                return true;
            }
            !matches!(
                entry.file_name().to_str(),
                Some(".git" | "target" | ".lake" | "node_modules")
            ) && !ignores.should_ignore(entry.path())
        });
    for item in walker {
        let entry = match item {
            Ok(entry) => entry,
            Err(error) => {
                notices.push(format!("incomplete filesystem traversal: {error}"));
                complete = false;
                continue;
            }
        };
        if entry.file_type().is_symlink() {
            complete = false;
            if !symlink_seen {
                notices.push("skipped symlink entries; project inventory may be incomplete".into());
                symlink_seen = true;
            }
            let name = entry.file_name().to_string_lossy();
            if entry
                .path()
                .components()
                .any(|part| part.as_os_str() == ".github")
                && entry
                    .path()
                    .components()
                    .any(|part| part.as_os_str() == "workflows")
                && (name.ends_with(".yml") || name.ends_with(".yaml"))
            {
                workflow_symlink = true;
                complete = false;
                notices.push("skipped symlinked GitHub Actions workflow".into());
            }
            continue;
        }
        if entry.depth() > 0 && ignores.should_ignore(entry.path()) {
            continue;
        }
        if entry.file_type().is_file() {
            let name = entry.file_name().to_string_lossy();
            if name.ends_with(".lean") && name != "lakefile.lean" {
                lean_source_paths.push(entry.path().to_path_buf());
            }
            if entry
                .path()
                .components()
                .any(|component| component.as_os_str() == ".github")
                && entry
                    .path()
                    .components()
                    .any(|component| component.as_os_str() == "workflows")
                && (name.ends_with(".yml") || name.ends_with(".yaml"))
            {
                workflow_paths.push(entry.path().to_path_buf());
            }
            if matches!(
                name.as_ref(),
                ".gitlab-ci.yml" | "azure-pipelines.yml" | "Jenkinsfile"
            ) {
                unsupported_providers.push(
                    entry
                        .path()
                        .strip_prefix(&root)
                        .unwrap_or(entry.path())
                        .display()
                        .to_string(),
                );
            }
            continue;
        }
        if !entry.file_type().is_dir() {
            continue;
        }
        let dir = entry.path();
        let toolchain_path = dir.join("lean-toolchain");
        let toml_path = dir.join("lakefile.toml");
        let lean_path = dir.join("lakefile.lean");
        let has_toolchain = is_regular_file(&toolchain_path) || is_symlink(&toolchain_path);
        if is_symlink(&toolchain_path) {
            complete = false;
            notices.push(format!(
                "skipped symlinked toolchain file in {}",
                dir.display()
            ));
        }
        let lake_config = if is_regular_file(&toml_path) || is_symlink(&toml_path) {
            let symlinked = is_symlink(&toml_path);
            Some((toml_path, "lakefile.toml", symlinked))
        } else if is_regular_file(&lean_path) || is_symlink(&lean_path) {
            let symlinked = is_symlink(&lean_path);
            Some((lean_path, "lakefile.lean (not evaluated)", symlinked))
        } else {
            None
        };
        if !has_toolchain && lake_config.is_none() {
            continue;
        }
        let relative = dir.strip_prefix(&root).unwrap_or(dir);
        let toolchain = if has_toolchain {
            inspect_toolchain(&toolchain_path)
        } else {
            EvidenceStatus::NotDetected
        };
        let default_manifest_path = PathBuf::from("lake-manifest.json");
        let mut manifest_relative_path = default_manifest_path.clone();
        let mut manifest_unknown = None;
        if let Some((config_path, config_kind, config_symlink)) = lake_config.as_ref() {
            if *config_symlink {
                manifest_unknown = Some("symlinked Lake configuration was skipped".to_string());
            } else if *config_kind == "lakefile.toml" {
                match read_small(config_path) {
                    Ok(config) => match configured_manifest_path(&config) {
                        Ok(Some(path)) => manifest_relative_path = path,
                        Ok(None) => {}
                        Err(detail) => manifest_unknown = Some(detail),
                    },
                    Err(error) => {
                        manifest_unknown = Some(format!(
                            "could not safely inspect TOML Lake configuration: {error}"
                        ));
                    }
                }
            } else if *config_kind == "lakefile.lean (not evaluated)" {
                manifest_unknown = Some(
                    "Lean Lake configuration was not evaluated; a custom manifest path may be configured"
                        .into(),
                );
            }
        }
        let manifest_path = dir.join(&manifest_relative_path);
        let manifest = if let Some(detail) = manifest_unknown {
            EvidenceStatus::Unknown { detail }
        } else if contains_symlink_component(dir, &manifest_relative_path) {
            complete = false;
            notices.push(format!(
                "skipped symlinked Lake manifest path in {}",
                dir.display()
            ));
            EvidenceStatus::Unknown {
                detail: "manifest path contains a symlink and was not read".into(),
            }
        } else if is_regular_file(&manifest_path) {
            inspect_manifest(&manifest_path)
        } else {
            EvidenceStatus::NotDetected
        };
        projects.push(LeanProjectEvidence {
            root: if relative.as_os_str().is_empty() {
                ".".into()
            } else {
                relative.display().to_string()
            },
            toolchain,
            lake_config: lake_config.map_or(EvidenceStatus::NotDetected, |(_, kind, symlink)| {
                if symlink {
                    complete = false;
                    EvidenceStatus::Unknown {
                        detail: "symlinked Lake configuration was skipped".into(),
                    }
                } else {
                    EvidenceStatus::Detected {
                        detail: kind.into(),
                    }
                }
            }),
            manifest,
            lean_source_files: 0,
        });
    }
    projects.sort_by(|a, b| a.root.cmp(&b.root));
    for source in &lean_source_paths {
        if let Some(project) = projects
            .iter_mut()
            .filter(|project| source.starts_with(root.join(&project.root)))
            .max_by_key(|project| {
                if project.root == "." {
                    0
                } else {
                    Path::new(&project.root).components().count()
                }
            })
        {
            project.lean_source_files = project.lean_source_files.saturating_add(1);
        }
    }
    workflow_paths.sort();
    workflow_paths.dedup();
    let ci = inspect_workflows(
        &root,
        &workflow_paths,
        unsupported_providers,
        complete && !workflow_symlink,
        &mut notices,
    );
    Ok(LeanProjectReport {
        schema_version: LEAN_PROJECT_REPORT_SCHEMA_VERSION,
        scan_root: display_root,
        complete,
        projects,
        ci,
        notices,
    })
}

fn read_small(path: &Path) -> Result<String, String> {
    let metadata = std::fs::symlink_metadata(path).map_err(|error| error.to_string())?;
    if !metadata.file_type().is_file() {
        return Err("configuration path is not a regular file".into());
    }
    if metadata.len() > MAX_CONFIG_BYTES {
        return Err(format!(
            "file exceeds {MAX_CONFIG_BYTES} byte inspection limit"
        ));
    }
    std::fs::read_to_string(path).map_err(|error| error.to_string())
}

fn configured_manifest_path(config: &str) -> Result<Option<PathBuf>, String> {
    let document = config
        .parse::<toml_edit::DocumentMut>()
        .map_err(|_| "TOML Lake configuration is not valid TOML".to_string())?;
    let Some(value) = document.get("manifestFile") else {
        return Ok(None);
    };
    let Some(value) = value.as_str() else {
        return Err("TOML manifestFile must be a string".into());
    };
    let path = Path::new(value);
    if value.is_empty()
        || path.is_absolute()
        || path
            .components()
            .any(|component| !matches!(component, Component::Normal(_) | Component::CurDir))
    {
        return Err("TOML manifestFile must be a non-empty path inside the project".into());
    }
    Ok(Some(path.to_path_buf()))
}

fn contains_symlink_component(root: &Path, relative_path: &Path) -> bool {
    let mut current = root.to_path_buf();
    for component in relative_path.components() {
        match component {
            Component::Normal(part) => current.push(part),
            Component::CurDir => continue,
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return true,
        }
        if is_symlink(&current) {
            return true;
        }
    }
    false
}

fn is_regular_file(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_file())
}

fn is_symlink(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_symlink())
}

fn inspect_toolchain(path: &Path) -> EvidenceStatus {
    match read_small(path) {
        Ok(value) => {
            let value = value.trim();
            if value.is_empty() || value.lines().count() != 1 {
                EvidenceStatus::Review {
                    detail: "empty or multi-line toolchain declaration".into(),
                }
            } else if value.contains(':')
                && value.split(':').next().is_some_and(|prefix| {
                    prefix
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '/' | '.'))
                })
            {
                let selector = value.rsplit(':').next().unwrap_or_default();
                if is_immutable_toolchain_selector(selector) {
                    EvidenceStatus::Detected {
                        detail: "explicit version or commit toolchain pin is present".into(),
                    }
                } else {
                    EvidenceStatus::Review {
                        detail:
                            "toolchain selector is not a recognized immutable version or commit"
                                .into(),
                    }
                }
            } else {
                EvidenceStatus::Review {
                    detail: "toolchain declaration is not an explicit owner/version pin".into(),
                }
            }
        }
        Err(error) => EvidenceStatus::Unknown { detail: error },
    }
}

fn is_immutable_toolchain_selector(selector: &str) -> bool {
    let is_commit = selector.len() == 40 && selector.bytes().all(|byte| byte.is_ascii_hexdigit());
    let version = selector.strip_prefix('v').unwrap_or(selector);
    let mut numeric_parts = version.split('.');
    let is_release = (0..3).all(|_| {
        numeric_parts
            .next()
            .is_some_and(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
    }) && numeric_parts.next().is_none_or(|suffix| {
        (suffix.starts_with('-') || suffix.starts_with('+'))
            && suffix.len() > 1
            && suffix
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'+' | b'.'))
    });
    is_commit || is_release
}

fn inspect_manifest(path: &Path) -> EvidenceStatus {
    match read_small(path) {
        Ok(value) => match serde_json::from_str::<serde_json::Value>(&value) {
            Ok(serde_json::Value::Object(object)) => {
                if let Some(packages) = object.get("packages").and_then(serde_json::Value::as_array)
                {
                    EvidenceStatus::Detected {
                        detail: format!(
                            "valid JSON manifest with {} package entries",
                            packages.len()
                        ),
                    }
                } else {
                    EvidenceStatus::Review {
                        detail: "manifest object has no package array".into(),
                    }
                }
            }
            Ok(_) => EvidenceStatus::Review {
                detail: "manifest JSON is not an object".into(),
            },
            Err(_) => EvidenceStatus::Review {
                detail: "manifest is not valid JSON".into(),
            },
        },
        Err(error) => EvidenceStatus::Unknown { detail: error },
    }
}

fn inspect_workflows(
    root: &Path,
    paths: &[PathBuf],
    mut unsupported_providers: Vec<String>,
    traversal_complete: bool,
    notices: &mut Vec<String>,
) -> CiEvidence {
    let mut relative_paths = Vec::new();
    let mut evidence = WorkflowEvidence::default();
    let unsupported_present = !unsupported_providers.is_empty();
    let mut unknown = !traversal_complete || unsupported_present;
    for path in paths {
        relative_paths.push(
            path.strip_prefix(root)
                .unwrap_or(path)
                .display()
                .to_string(),
        );
        match read_small(path) {
            Ok(contents) => match serde_yaml::from_str::<serde_yaml::Value>(&contents) {
                Ok(value) => {
                    collect_workflow_evidence(&value, &mut evidence);
                }
                Err(error) => {
                    unknown = true;
                    notices.push(format!(
                        "could not parse workflow {}: {error}",
                        relative_paths.last().map_or("<unknown>", String::as_str)
                    ));
                }
            },
            Err(error) => {
                unknown = true;
                notices.push(format!(
                    "could not read workflow {}: {error}",
                    relative_paths.last().map_or("<unknown>", String::as_str)
                ));
            }
        }
    }
    unsupported_providers.sort();
    unsupported_providers.dedup();
    let has_indirect_run = evidence.run_commands.iter().any(|run| {
        let run = run.to_ascii_lowercase();
        run.contains("${{")
            || run.contains(".sh")
            || run.starts_with("<reusable workflow>")
            || run.lines().any(|line| {
                let command = line.trim();
                command.starts_with("make ")
                    || command == "make"
                    || command.starts_with("just ")
                    || command.starts_with("task ")
                    || command.starts_with("./")
            })
    });
    let status = |found: bool| {
        if found {
            EvidenceStatus::Detected {
                detail: "matching workflow configuration observed; execution status is not known"
                    .into(),
            }
        } else if unknown || has_indirect_run {
            EvidenceStatus::Unknown {
                detail: if unsupported_present {
                    "CI provider configuration was found, but its syntax is not supported".into()
                } else if unknown {
                    "one or more workflow files could not be inspected".into()
                } else {
                    "a script or task runner may hide the configured check".into()
                },
            }
        } else {
            EvidenceStatus::NotDetected
        }
    };
    let lean_action = !evidence.lean_action_refs.is_empty();
    let lean_action_pin = if evidence.lean_action_refs.iter().all(|reference| {
        reference
            .rsplit_once('@')
            .is_some_and(|(_, sha)| sha.len() == 40 && sha.chars().all(|ch| ch.is_ascii_hexdigit()))
    }) && lean_action
    {
        EvidenceStatus::Detected {
            detail: "Lean Action references use full commit SHAs".into(),
        }
    } else if lean_action {
        EvidenceStatus::Review {
            detail: "pin every Lean Action reference to a full commit SHA".into(),
        }
    } else {
        EvidenceStatus::NotDetected
    };
    CiEvidence {
        workflows: relative_paths,
        unsupported_providers,
        lean_setup: status(
            lean_action
                || evidence
                    .action_refs
                    .iter()
                    .any(|reference| reference.starts_with("leanprover/elan-init-action@"))
                || evidence
                    .run_commands
                    .iter()
                    .any(|command| invokes_command(command, "elan", None)),
        ),
        lean_action_pin,
        build: status(
            evidence.action_checks.contains(&LeanActionCheck::Build)
                || evidence
                    .run_commands
                    .iter()
                    .any(|command| invokes_command(command, "lake", Some("build"))),
        ),
        test: status(
            evidence.action_checks.contains(&LeanActionCheck::Test)
                || evidence
                    .run_commands
                    .iter()
                    .any(|command| invokes_command(command, "lake", Some("test"))),
        ),
        lint: status(
            evidence.action_checks.contains(&LeanActionCheck::Lint)
                || evidence
                    .run_commands
                    .iter()
                    .any(|command| invokes_command(command, "lake", Some("lint"))),
        ),
        aegis_source_scan: status(
            evidence
                .run_commands
                .iter()
                .any(|command| invokes_aegis_formal_scan(command)),
        ),
        axiom_audit: status(
            evidence
                .action_checks
                .contains(&LeanActionCheck::AxiomAudit)
                || evidence.run_commands.iter().any(|command| {
                    invokes_command(command, "axiom-audit", None)
                        || invokes_command(command, "leanchecker", None)
                }),
        ),
    }
}

#[derive(Default)]
struct WorkflowEvidence {
    run_commands: Vec<String>,
    action_refs: Vec<String>,
    lean_action_refs: Vec<String>,
    action_checks: HashSet<LeanActionCheck>,
}

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
enum LeanActionCheck {
    Build,
    Test,
    Lint,
    AxiomAudit,
}

fn collect_workflow_evidence(value: &serde_yaml::Value, evidence: &mut WorkflowEvidence) {
    let serde_yaml::Value::Mapping(workflow) = value else {
        return;
    };
    let Some(serde_yaml::Value::Mapping(jobs)) = mapping_value(workflow, "jobs") else {
        return;
    };
    for job in jobs.values() {
        let serde_yaml::Value::Mapping(job) = job else {
            continue;
        };
        if mapping_value(job, "uses")
            .and_then(serde_yaml::Value::as_str)
            .is_some_and(|reference| reference.contains("/.github/workflows/"))
        {
            evidence.run_commands.push("<reusable workflow>".into());
        }
        let Some(serde_yaml::Value::Sequence(steps)) = mapping_value(job, "steps") else {
            continue;
        };
        for step in steps {
            collect_workflow_step(step, evidence);
        }
    }
}

fn collect_workflow_step(value: &serde_yaml::Value, evidence: &mut WorkflowEvidence) {
    let serde_yaml::Value::Mapping(step) = value else {
        return;
    };
    if let Some(reference) = mapping_value(step, "uses").and_then(serde_yaml::Value::as_str) {
        evidence.action_refs.push(reference.to_owned());
        if reference.starts_with("leanprover/lean-action@") {
            evidence.lean_action_refs.push(reference.to_owned());
            if let Some(inputs) =
                mapping_value(step, "with").and_then(serde_yaml::Value::as_mapping)
            {
                for (input, check) in [
                    ("build", LeanActionCheck::Build),
                    ("test", LeanActionCheck::Test),
                    ("lint", LeanActionCheck::Lint),
                    ("axiom-audit", LeanActionCheck::AxiomAudit),
                ] {
                    if mapping_value_is_true(inputs, input) {
                        evidence.action_checks.insert(check);
                    }
                }
            }
        }
    }
    if let Some(command) = mapping_value(step, "run").and_then(serde_yaml::Value::as_str) {
        evidence.run_commands.push(command.to_owned());
    }
}

fn mapping_value<'a>(
    mapping: &'a serde_yaml::Mapping,
    name: &str,
) -> Option<&'a serde_yaml::Value> {
    mapping
        .iter()
        .find(|(key, _)| key.as_str() == Some(name))
        .map(|(_, value)| value)
}

fn mapping_value_is_true(mapping: &serde_yaml::Mapping, name: &str) -> bool {
    mapping_value(mapping, name).is_some_and(|value| {
        value.as_bool() == Some(true)
            || value
                .as_str()
                .is_some_and(|value| value.eq_ignore_ascii_case("true"))
    })
}

fn command_segments(command: &str) -> impl Iterator<Item = &str> {
    command
        .lines()
        .flat_map(|line| line.split("&&"))
        .flat_map(|part| part.split([';', '|']))
        .map(|part| part.split('#').next().unwrap_or_default().trim())
        .filter(|part| !part.is_empty())
}

fn command_words(segment: &str) -> Vec<&str> {
    let mut words = segment.split_whitespace().collect::<Vec<_>>();
    while words.first().is_some_and(|word| {
        *word == "env" || word.ends_with('=') || word.contains('=') && !word.starts_with('/')
    }) {
        words.remove(0);
    }
    words
}

fn invokes_command(command: &str, executable: &str, subcommand: Option<&str>) -> bool {
    command_segments(command).any(|segment| {
        let words = command_words(segment);
        let Some(first) = words.first() else {
            return false;
        };
        let binary = Path::new(first).file_name().and_then(|name| name.to_str());
        if binary != Some(executable) {
            return false;
        }
        subcommand.is_none_or(|expected| words.get(1).is_some_and(|word| *word == expected))
    })
}

fn invokes_aegis_formal_scan(command: &str) -> bool {
    command_segments(command).any(|segment| {
        let words = command_words(segment);
        if words
            .first()
            .and_then(|binary| Path::new(binary).file_name())
            .and_then(|name| name.to_str())
            != Some("aegis")
        {
            return false;
        }
        let Some(scan) = words.iter().position(|word| *word == "scan") else {
            return false;
        };
        words
            .iter()
            .enumerate()
            .skip(scan + 1)
            .any(|(index, word)| {
                if let Some(value) = word.strip_prefix("--categories=") {
                    return value.split(',').any(|category| {
                        category.trim_matches(['\'', '"']) == "formal-verification"
                    });
                }
                *word == "--categories"
                    && words.get(index + 1).is_some_and(|value| {
                        value.split(',').any(|category| {
                            category.trim_matches(['\'', '"']) == "formal-verification"
                        })
                    })
            })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn inventories_nested_projects_and_github_workflow_evidence_without_running_lean() {
        let temp = tempfile::tempdir().expect("temp directory");
        fs::write(
            temp.path().join("lean-toolchain"),
            "leanprover/lean4:v4.18.0\n",
        )
        .expect("toolchain");
        fs::write(temp.path().join("lakefile.toml"), "name = \"sample\"\n").expect("lakefile");
        fs::write(
            temp.path().join("lake-manifest.json"),
            r#"{"version":"1.1.0","packages":[{"type":"git","name":"mathlib","url":"https://github.com/leanprover-community/mathlib4.git","rev":"0000000000000000000000000000000000000000"},{"type":"path","name":"LocalProof","dir":"../LocalProof","manifestFile":"lake-manifest.json","configFile":"lakefile.lean"}]}"#,
        )
        .expect("manifest");
        fs::write(temp.path().join("Main.lean"), "#check Nat\n").expect("source");
        fs::create_dir_all(temp.path().join("Mathlib/Algebra")).expect("source root");
        fs::write(
            temp.path().join("Mathlib/Algebra/Basic.lean"),
            "#check Nat.add_comm\n",
        )
        .expect("non-default source root");
        fs::create_dir_all(temp.path().join("packages/LocalProof"))
            .expect("nested project directory");
        fs::write(
            temp.path().join("packages/LocalProof/lakefile.lean"),
            "import Lake\n",
        )
        .expect("nested project config");
        fs::write(
            temp.path().join("packages/LocalProof/Nested.lean"),
            "#check Bool\n",
        )
        .expect("nested Lean source");
        fs::create_dir_all(temp.path().join(".github/workflows")).expect("workflow dir");
        fs::write(
            temp.path().join(".github/workflows/lean.yml"),
            "jobs:\n  check:\n    steps:\n      - uses: leanprover/lean-action@ba3fdfe5c4476c925da13bf11a005ddb47e47aee\n        with:\n          build: true\n          test: true\n          lint: true\n          axiom-audit: true\n      - run: aegis scan . --categories formal-verification\n",
        )
        .expect("workflow");
        fs::write(
            temp.path().join(".github/workflows/local-checks.yaml"),
            "jobs:\n  local:\n    steps:\n      - uses: leanprover/lean-action@v4\n      - run: lake build --no-cache && lake test\n",
        )
        .expect("second workflow");

        let report = audit(temp.path()).expect("audit");
        assert_eq!(report.projects.len(), 2);
        assert_eq!(report.projects[0].root, ".");
        assert_eq!(report.projects[0].lean_source_files, 2);
        assert_eq!(
            report.projects[1].root,
            Path::new("packages")
                .join("LocalProof")
                .display()
                .to_string()
        );
        assert_eq!(report.projects[1].lean_source_files, 1);
        assert!(matches!(
            report.projects[0].toolchain,
            EvidenceStatus::Detected { .. }
        ));
        let EvidenceStatus::Detected { detail } = &report.projects[0].manifest else {
            panic!("expected multi-package manifest evidence")
        };
        assert!(detail.contains("2 package entries"));
        assert_eq!(report.ci.workflows.len(), 2);
        assert!(matches!(report.ci.build, EvidenceStatus::Detected { .. }));
        assert!(matches!(report.ci.test, EvidenceStatus::Detected { .. }));
        assert!(matches!(report.ci.lint, EvidenceStatus::Detected { .. }));
        assert!(matches!(
            report.ci.axiom_audit,
            EvidenceStatus::Detected { .. }
        ));
        assert!(matches!(
            report.ci.aegis_source_scan,
            EvidenceStatus::Detected { .. }
        ));
        assert!(matches!(
            report.ci.lean_action_pin,
            EvidenceStatus::Review { .. }
        ));
        fs::write(
            temp.path().join("lean-toolchain"),
            "leanprover/lean4:nightly\n",
        )
        .expect("mutable toolchain");
        let mutable_report = audit(temp.path()).expect("re-audit mutable toolchain");
        assert!(matches!(
            mutable_report.projects[0].toolchain,
            EvidenceStatus::Review { .. }
        ));
        fs::write(
            temp.path().join("lean-toolchain"),
            "leanprover/lean4:my-branch\n",
        )
        .expect("custom branch toolchain");
        let branch_report = audit(temp.path()).expect("re-audit branch toolchain");
        assert!(matches!(
            branch_report.projects[0].toolchain,
            EvidenceStatus::Review { .. }
        ));
    }

    #[test]
    fn ignores_build_trees_and_reports_no_project_as_empty_inventory() {
        let temp = tempfile::tempdir().expect("temp directory");
        fs::create_dir_all(temp.path().join("target/fake")).expect("target dir");
        fs::write(
            temp.path().join("target/fake/lean-toolchain"),
            "leanprover/lean4:v4.18.0",
        )
        .expect("fake toolchain");
        fs::write(temp.path().join(".aegisignore"), "vendor/\n").expect("ignore");
        fs::create_dir_all(temp.path().join("vendor/project")).expect("vendor dir");
        fs::write(
            temp.path().join("vendor/project/lakefile.toml"),
            "name = \"ignored\"",
        )
        .expect("ignored lakefile");
        fs::create_dir_all(temp.path().join(".github/workflows")).expect("workflow directory");
        fs::write(
            temp.path().join(".github/workflows/ci.yml"),
            "name: lake build and formal-verification\nenv:\n  run: lake build\njobs:\n  check:\n    env:\n      run: lake build\n    steps:\n      - run: echo lake build\n",
        )
        .expect("indirect workflow");
        let report = audit(temp.path()).expect("audit");
        assert!(report.projects.is_empty());
        assert!(matches!(report.ci.build, EvidenceStatus::NotDetected));
        assert!(matches!(
            report.ci.aegis_source_scan,
            EvidenceStatus::NotDetected
        ));
        fs::write(
            temp.path().join(".gitlab-ci.yml"),
            "verify:\n  script: lake build\n",
        )
        .expect("unsupported CI config");
        let unsupported_report = audit(temp.path()).expect("audit unsupported provider");
        assert_eq!(
            unsupported_report.ci.unsupported_providers,
            [".gitlab-ci.yml"]
        );
        assert!(matches!(
            unsupported_report.ci.build,
            EvidenceStatus::Unknown { .. }
        ));
        fs::write(
            temp.path().join(".github/workflows/ci.yml"),
            "jobs:\n  check:\n    steps:\n      - run: ./ci/check.sh\n",
        )
        .expect("indirect workflow");
        let indirect_report = audit(temp.path()).expect("audit indirect workflow");
        assert!(matches!(
            indirect_report.ci.build,
            EvidenceStatus::Unknown { .. }
        ));
    }

    #[test]
    fn inventories_multiple_roots_and_toml_custom_manifest_locations() {
        let temp = tempfile::tempdir().expect("temporary workspace");
        fs::write(
            temp.path().join("lakefile.toml"),
            "name = \"root\"\nmanifestFile = \"config/dependencies.json\"\n",
        )
        .expect("root lakefile");
        fs::create_dir_all(temp.path().join("config")).expect("manifest directory");
        fs::write(
            temp.path().join("config/dependencies.json"),
            r#"{"version":"1.1.0","packages":[{"name":"mathlib"}]}"#,
        )
        .expect("custom manifest");
        fs::write(temp.path().join("Main.lean"), "#check Nat\n").expect("root source");

        let dynamic = temp.path().join("packages/DynamicLake");
        fs::create_dir_all(&dynamic).expect("dynamic project");
        fs::write(dynamic.join("lakefile.lean"), "import Lake\n").expect("Lean lakefile");
        fs::write(dynamic.join("Proof.lean"), "#check Nat\n").expect("dynamic source");

        let nested = temp.path().join("verification/KernelChecks");
        fs::create_dir_all(&nested).expect("nested project");
        fs::write(nested.join("lakefile.toml"), "name = \"checks\"\n")
            .expect("nested TOML lakefile");
        fs::write(
            nested.join("lake-manifest.json"),
            r#"{"version":"1.1.0","packages":[]}"#,
        )
        .expect("default manifest");
        fs::write(nested.join("Kernel.lean"), "#check True\n").expect("nested source");

        let report = audit(temp.path()).expect("audit multi-root workspace");

        assert_eq!(report.projects.len(), 3);
        assert_eq!(report.projects[0].root, ".");
        assert_eq!(report.projects[0].lean_source_files, 1);
        let EvidenceStatus::Detected { detail } = &report.projects[0].manifest else {
            panic!("custom TOML manifest should be inspected")
        };
        assert!(detail.contains("1 package entries"));
        assert!(Path::new(&report.projects[1].root)
            .ends_with(Path::new("packages").join("DynamicLake")));
        assert_eq!(report.projects[1].lean_source_files, 1);
        let EvidenceStatus::Unknown { detail } = &report.projects[1].manifest else {
            panic!("unexecuted Lean lakefile must not claim a manifest is absent")
        };
        assert!(detail.contains("custom manifest path may be configured"));
        assert!(Path::new(&report.projects[2].root)
            .ends_with(Path::new("verification").join("KernelChecks")));
        assert_eq!(report.projects[2].lean_source_files, 1);
        assert!(matches!(
            report.projects[2].manifest,
            EvidenceStatus::Detected { .. }
        ));

        let dynamic_default = dynamic.join("lake-manifest.json");
        fs::write(dynamic_default, r#"{"version":"1.1.0","packages":[]}"#)
            .expect("dynamic default manifest");
        let report = audit(temp.path()).expect("audit dynamic config with default manifest");
        assert!(matches!(
            report.projects[1].manifest,
            EvidenceStatus::Unknown { .. }
        ));
    }

    #[test]
    fn rejects_unsafe_or_nonliteral_toml_manifest_paths() {
        for config in [
            "manifestFile = \"../outside.json\"",
            "manifestFile = \"/tmp/outside.json\"",
            "manifestFile = 42",
            "manifestFile = \"\"",
            "manifestFile = \"unterminated",
        ] {
            assert!(configured_manifest_path(config).is_err());
        }
        assert_eq!(
            configured_manifest_path("name = \"ordinary\"\n").expect("valid TOML"),
            None
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlink_heavy_project_trees_are_not_followed_and_are_marked_incomplete() {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir().expect("temporary workspace");
        let external = tempfile::tempdir().expect("external project");
        fs::write(
            external.path().join("lean-toolchain"),
            "leanprover/lean4:v4.18.0\n",
        )
        .expect("external toolchain");
        fs::write(
            external.path().join("lakefile.toml"),
            "name = \"external\"\n",
        )
        .expect("external lakefile");
        fs::write(external.path().join("Hidden.lean"), "#check Nat\n").expect("external source");

        fs::write(
            temp.path().join("lakefile.toml"),
            "name = \"root\"\nmanifestFile = \"linked-manifest/lake-manifest.json\"\n",
        )
        .expect("root lakefile");
        fs::write(temp.path().join("Main.lean"), "#check True\n").expect("root source");
        for index in 0..12 {
            symlink(
                external.path(),
                temp.path().join(format!("linked-project-{index}")),
            )
            .expect("symlinked project");
        }
        symlink(external.path(), temp.path().join("linked-manifest"))
            .expect("symlinked manifest directory");

        let report = audit(temp.path()).expect("audit symlink-heavy workspace");

        assert!(!report.complete);
        assert_eq!(report.projects.len(), 1);
        assert_eq!(report.projects[0].lean_source_files, 1);
        assert!(matches!(
            report.projects[0].manifest,
            EvidenceStatus::Unknown { .. }
        ));
        assert!(report
            .notices
            .iter()
            .any(|notice| notice.contains("skipped symlink entries")));
    }

    #[test]
    fn malformed_manifest_is_review_evidence_without_exposing_its_content() {
        let temp = tempfile::tempdir().expect("temp directory");
        fs::write(temp.path().join("lakefile.toml"), "name = \"sample\"").expect("lakefile");
        fs::write(
            temp.path().join("lake-manifest.json"),
            "contains-secret-url",
        )
        .expect("manifest");
        let report = audit(temp.path()).expect("audit");
        let EvidenceStatus::Review { detail } = &report.projects[0].manifest else {
            panic!("expected review status")
        };
        assert!(!detail.contains("contains-secret-url"));
        fs::write(
            temp.path().join("lake-manifest.json"),
            r#"{"version":"1.1.0","unexpected":"not a Lake manifest"}"#,
        )
        .expect("non-manifest JSON object");
        let malformed_shape = audit(temp.path()).expect("audit malformed manifest shape");
        assert!(matches!(
            malformed_shape.projects[0].manifest,
            EvidenceStatus::Review { .. }
        ));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            let external = tempfile::tempdir().expect("external directory");
            fs::write(
                external.path().join("manifest.json"),
                r#"{"version":"1.1.0","packages":[{"url":"secret"}]}"#,
            )
            .expect("external manifest");
            fs::remove_file(temp.path().join("lake-manifest.json")).expect("remove manifest");
            symlink(
                external.path().join("manifest.json"),
                temp.path().join("lake-manifest.json"),
            )
            .expect("symlink manifest");
            let symlink_report = audit(temp.path()).expect("audit symlink");
            assert!(!symlink_report.complete);
            let EvidenceStatus::Unknown { detail } = &symlink_report.projects[0].manifest else {
                panic!("expected skipped symlink status")
            };
            assert!(!detail.contains("secret"));
        }
    }

    #[test]
    fn audit_rejects_a_file_as_root() {
        let file = tempfile::NamedTempFile::new().expect("temp file");
        let error = audit(file.path()).expect_err("file root must be rejected");
        assert!(matches!(error, LeanProjectAuditError::InvalidRoot(_)));
    }

    #[test]
    fn toolchain_selector_immutability_matrix() {
        assert!(is_immutable_toolchain_selector("v4.18.0"));
        assert!(is_immutable_toolchain_selector("4.18.0"));
        assert!(is_immutable_toolchain_selector("v1.2.3.-rc1"));
        assert!(is_immutable_toolchain_selector("v1.2.3.+build5"));
        assert!(is_immutable_toolchain_selector(
            "0123456789abcdef0123456789abcdef01234567"
        ));
        assert!(!is_immutable_toolchain_selector("v1.2.3.x"));
        assert!(!is_immutable_toolchain_selector("v1.2.3.-"));
        assert!(!is_immutable_toolchain_selector("v1.2.3-rc1"));
        assert!(!is_immutable_toolchain_selector("nightly"));
        assert!(!is_immutable_toolchain_selector("v4.18"));
        assert!(!is_immutable_toolchain_selector(
            "0123456789abcdef0123456789abcdef0123456"
        ));
        assert!(!is_immutable_toolchain_selector(""));
    }

    #[test]
    fn audit_reports_malformed_workflow_and_manifest_shapes() {
        let temp = tempfile::tempdir().expect("temp directory");
        fs::write(
            temp.path().join("lean-toolchain"),
            "leanprover/lean4:v4.18.0\n",
        )
        .expect("toolchain");
        fs::write(temp.path().join("lakefile.toml"), "name = \"sample\"\n").expect("lakefile");
        fs::write(temp.path().join("lake-manifest.json"), "[]").expect("manifest");
        fs::create_dir_all(temp.path().join(".github/workflows")).expect("workflow dir");
        fs::write(
            temp.path().join(".github/workflows/broken.yml"),
            "jobs:\n\tcheck: [unclosed\n",
        )
        .expect("malformed workflow");

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let external = tempfile::tempdir().expect("external directory");
            fs::write(
                external.path().join("real.yml"),
                "jobs:\n  check:\n    steps:\n      - run: lake build\n",
            )
            .expect("external workflow");
            symlink(
                external.path().join("real.yml"),
                temp.path().join(".github/workflows/linked.yml"),
            )
            .expect("symlink workflow");
            fs::write(external.path().join("ignore.txt"), "target\n").expect("ignore target");
            symlink(
                external.path().join("ignore.txt"),
                temp.path().join(".gitignore"),
            )
            .expect("symlink ignore");
        }

        let report = audit(temp.path()).expect("audit");
        let EvidenceStatus::Review { detail } = &report.projects[0].manifest else {
            panic!("expected not-an-object manifest review status");
        };
        assert!(detail.contains("not an object"), "{detail}");
        assert!(
            report
                .notices
                .iter()
                .any(|notice| notice.contains("could not parse workflow")),
            "{:?}",
            report.notices
        );
        assert!(matches!(report.ci.build, EvidenceStatus::Unknown { .. }));

        #[cfg(unix)]
        {
            assert!(!report.complete);
            assert!(
                report
                    .notices
                    .iter()
                    .any(|notice| notice.contains("skipped symlinked root ignore")),
                "{:?}",
                report.notices
            );
            assert!(
                report
                    .notices
                    .iter()
                    .any(|notice| notice.contains("skipped symlinked GitHub Actions workflow")),
                "{:?}",
                report.notices
            );
        }
    }

    #[test]
    fn audit_reports_symlinked_toolchain_as_unknown() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let temp = tempfile::tempdir().expect("temp directory");
            let external = tempfile::tempdir().expect("external directory");
            fs::write(
                external.path().join("lean-toolchain"),
                "leanprover/lean4:v4.18.0\n",
            )
            .expect("external toolchain");
            symlink(
                external.path().join("lean-toolchain"),
                temp.path().join("lean-toolchain"),
            )
            .expect("symlink toolchain");
            fs::write(temp.path().join("lakefile.toml"), "name = \"sample\"\n").expect("lakefile");

            let report = audit(temp.path()).expect("audit");
            assert!(matches!(
                report.projects[0].toolchain,
                EvidenceStatus::Unknown { .. }
            ));
            assert!(!report.complete);
            assert!(
                report
                    .notices
                    .iter()
                    .any(|notice| notice.contains("skipped symlinked toolchain file")),
                "{:?}",
                report.notices
            );
        }
    }

    #[test]
    fn audit_reports_manifest_without_packages_and_oversized_manifest() {
        let no_packages = tempfile::tempdir().expect("temp directory");
        fs::write(
            no_packages.path().join("lean-toolchain"),
            "leanprover/lean4:v4.18.0\n",
        )
        .expect("toolchain");
        fs::write(
            no_packages.path().join("lakefile.toml"),
            "name = \"sample\"\n",
        )
        .expect("lakefile");
        fs::write(no_packages.path().join("lake-manifest.json"), "{}").expect("manifest");
        let report = audit(no_packages.path()).expect("audit");
        let EvidenceStatus::Review { detail } = &report.projects[0].manifest else {
            panic!("expected no-packages manifest review status");
        };
        assert!(detail.contains("no package array"), "{detail}");

        let oversized = tempfile::tempdir().expect("temp directory");
        fs::write(
            oversized.path().join("lean-toolchain"),
            "leanprover/lean4:v4.18.0\n",
        )
        .expect("toolchain");
        fs::write(
            oversized.path().join("lakefile.toml"),
            "name = \"sample\"\n",
        )
        .expect("lakefile");
        fs::write(
            oversized.path().join("lake-manifest.json"),
            vec![b'a'; 1024 * 1024 + 1],
        )
        .expect("oversized manifest");
        let report = audit(oversized.path()).expect("audit");
        let EvidenceStatus::Unknown { detail } = &report.projects[0].manifest else {
            panic!("expected unreadable manifest unknown status");
        };
        assert!(detail.contains("byte inspection limit"), "{detail}");
    }
}
