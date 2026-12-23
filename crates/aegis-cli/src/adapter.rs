//! Control Center pre-pipeline adapter CLI surface.
//!
//! This module exposes the existing fail-closed `ControlCenterAdapter`
//! contract from `aegis-core` through the `aegis adapter scan` subcommand.
//! It is intentionally thin: the adapter already owns the fail-closed
//! policy, redacted evidence, and lifecycle tracking. The CLI layer
//! only renders a JSON response and persists evidence when requested.
//!
//! ## Command contract
//!
//! `aegis adapter scan --work-request-id <ID> --source <SOURCE> \
//!     [--content <CONTENT> | --content-file <PATH>] \
//!     [--evidence-output <PATH>]`
//!
//! * `--work-request-id` and `--source` are required.
//! * Exactly one of `--content` or `--content-file` is required; the
//!   other may be omitted.
//! * `--content-file` is read with an upper bound matching the scanner's
//!   default 10 MiB file limit.
//! * `--evidence-output`, when present, receives a JSON array of
//!   evidence records persisted atomically by the adapter.
//!
//! ## Exit codes
//!
//! | Code | Meaning                                                       |
//! |------|---------------------------------------------------------------|
//! | 0    | `Pass` — work may proceed, no findings                        |
//! | 1    | `Fail` — work may proceed, findings present                   |
//! | 2    | Invalid command-line arguments (Clap usage error)             |
//! | 3    | `Blocked` — adapter failed closed (do **not** proceed)        |
//!
//! The exit-code mapping matches the existing `aegis scan` reference
//! table in `docs/guides/CLI.md` so callers can rely on a single rule.

use aegis_core::control_center_adapter::{
    AdapterError, ControlCenterAdapter, LifecycleRecord, ScanResult, WorkRequest,
};
use serde::Serialize;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

const MAX_WORK_REQUEST_BYTES: u64 = aegis_core::DEFAULT_MAX_FILE_SIZE;

/// Options consumed by `run_adapter_scan` (mirrors the clap definition).
#[derive(Debug, Clone)]
pub struct AdapterScanOptions {
    /// Stable identifier for the control-center work request.
    pub work_request_id: String,
    /// Source identifier, such as a repository path or pull request number.
    pub source: String,
    /// Inline content, mutually exclusive with `content_file`.
    pub content: Option<String>,
    /// File containing the work-request content.
    pub content_file: Option<PathBuf>,
    /// Optional destination for the adapter's evidence persistence path.
    pub evidence_output: Option<PathBuf>,
}

/// Bundle of fields consumed by `AdapterScanResponse::from_result`.
#[derive(Debug, Clone)]
struct CompletedResult {
    scan_result: ScanResult,
    evidence_ref: String,
    finding_count: usize,
    highest_severity: Option<String>,
    lifecycle_state: String,
    transition_count: usize,
    evidence_path: Option<String>,
}

/// Outcome of one adapter scan invocation.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AdapterScanResponse {
    /// Identifier echoed from the work request.
    pub work_request_id: String,
    /// Adapter verdict: pass, fail with findings, or blocked.
    pub scan_result: ScanResult,
    /// Whether the caller may proceed with the work request.
    pub allows_work: bool,
    /// SHA-256 reference for the scanned content.
    pub evidence_ref: String,
    /// Number of findings in the scan.
    pub finding_count: usize,
    /// Highest severity among findings, when any were reported.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub highest_severity: Option<String>,
    /// Final adapter lifecycle state.
    pub lifecycle_state: String,
    /// Number of lifecycle transitions recorded for this request.
    pub transition_count: usize,
    /// Evidence output path, when persistence was requested and succeeded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence_path: Option<String>,
    /// Failure detail when the request was blocked.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl AdapterScanResponse {
    fn from_result(work_request_id: &str, result: CompletedResult) -> Self {
        let CompletedResult {
            scan_result,
            evidence_ref,
            finding_count,
            highest_severity,
            lifecycle_state,
            transition_count,
            evidence_path,
        } = result;
        Self {
            work_request_id: work_request_id.to_string(),
            allows_work: scan_result.allows_work(),
            scan_result,
            evidence_ref,
            finding_count,
            highest_severity,
            lifecycle_state,
            transition_count,
            evidence_path,
            error: None,
        }
    }

    fn blocked(
        work_request_id: &str,
        evidence_ref: String,
        lifecycle_state: String,
        transition_count: usize,
        error: String,
    ) -> Self {
        Self {
            work_request_id: work_request_id.to_string(),
            scan_result: ScanResult::Blocked,
            allows_work: false,
            evidence_ref,
            finding_count: 0,
            highest_severity: None,
            lifecycle_state,
            transition_count,
            evidence_path: None,
            error: Some(error),
        }
    }
}

/// Exit code returned to the shell by the adapter subcommand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdapterExitCode {
    /// No findings; the request may proceed.
    Pass = 0,
    /// Findings were reported; the existing adapter policy permits proceeding.
    Fail = 1,
    /// The request could not be scanned or persisted safely; do not proceed.
    Blocked = 3,
}

impl AdapterExitCode {
    /// Return the process exit code represented by this outcome.
    #[must_use]
    pub fn as_i32(self) -> i32 {
        self as i32
    }
}

/// Outcome combining the rendered response and the exit code.
#[derive(Debug, Clone)]
pub struct AdapterScanOutcome {
    /// JSON response to render on stdout.
    pub response: AdapterScanResponse,
    /// Exit status for the process.
    pub exit_code: AdapterExitCode,
}

/// Read the work-request content according to the supplied options.
///
/// Returns `Err(message)` when neither flag is provided, when both are
/// supplied, or when reading the file fails. The message is suitable for
/// surfacing in `AdapterScanResponse::error` and on stderr.
///
/// # Errors
///
/// Returns an error when the options do not select exactly one content
/// source, when the file cannot be read, or when its contents exceed the
/// scanner's byte limit or are not valid UTF-8.
pub fn resolve_content(opts: &AdapterScanOptions) -> Result<String, String> {
    match (opts.content.as_ref(), opts.content_file.as_ref()) {
        (Some(_), Some(_)) => {
            Err("exactly one of --content or --content-file may be supplied".to_string())
        }
        (None, None) => Err("one of --content or --content-file is required".to_string()),
        (Some(content), None) => Ok(content.clone()),
        (None, Some(path)) => read_content_file(path, MAX_WORK_REQUEST_BYTES),
    }
}

fn read_content_file(path: &Path, max_bytes: u64) -> Result<String, String> {
    let mut file = fs::File::open(path)
        .map_err(|error| format!("failed to read content from {}: {error}", path.display()))?;
    let metadata = file
        .metadata()
        .map_err(|error| format!("failed to inspect content file {}: {error}", path.display()))?;
    if metadata.len() > max_bytes {
        return Err(format!(
            "content file {} is {} bytes, exceeding the {max_bytes}-byte scan limit",
            path.display(),
            metadata.len()
        ));
    }

    let mut bytes = Vec::new();
    file.by_ref()
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|error| format!("failed to read content from {}: {error}", path.display()))?;
    if bytes.len() as u64 > max_bytes {
        return Err(format!(
            "content file {} grew beyond the {max_bytes}-byte scan limit while reading",
            path.display()
        ));
    }

    String::from_utf8(bytes).map_err(|error| {
        format!(
            "content file {} is not valid UTF-8: {error}",
            path.display()
        )
    })
}

/// Run one adapter scan synchronously. Pure data flow — no I/O beyond
/// the optional file reads and evidence persistence — so the function
/// is straightforward to test.
#[must_use]
pub fn run_adapter_scan(opts: &AdapterScanOptions) -> AdapterScanOutcome {
    let work_request_id = opts.work_request_id.clone();
    let content = match resolve_content(opts) {
        Ok(content) => content,
        Err(message) => {
            return AdapterScanOutcome {
                response: AdapterScanResponse::blocked(
                    &work_request_id,
                    String::new(),
                    "rejected".to_string(),
                    0,
                    message,
                ),
                exit_code: AdapterExitCode::Blocked,
            };
        }
    };

    if work_request_id.is_empty() {
        return AdapterScanOutcome {
            response: AdapterScanResponse::blocked(
                &work_request_id,
                String::new(),
                "rejected".to_string(),
                0,
                "work request ID is empty".to_string(),
            ),
            exit_code: AdapterExitCode::Blocked,
        };
    }

    let mut adapter = ControlCenterAdapter::new();
    let request = WorkRequest {
        work_request_id: work_request_id.clone(),
        content,
        source: opts.source.clone(),
    };

    match adapter.scan_work_sync(request) {
        Ok(scan_result) => {
            let lifecycle_state = adapter.get_lifecycle(&work_request_id).map_or_else(
                || "unknown".to_string(),
                |record| format!("{:?}", record.current_state).to_lowercase(),
            );
            let transition_count = adapter
                .get_lifecycle(&work_request_id)
                .map_or(0, LifecycleRecord::transition_count);
            let evidence_ref = adapter
                .get_evidence_for_work(&work_request_id)
                .map_or_else(String::new, |record| record.evidence_ref.clone());
            let finding_count = adapter
                .get_evidence_for_work(&work_request_id)
                .map_or(0, |record| record.finding_count);
            let highest_severity = adapter
                .get_evidence_for_work(&work_request_id)
                .and_then(|record| record.highest_severity.clone());

            let evidence_path = match opts.evidence_output.as_ref() {
                Some(path) => match persist_evidence(&adapter, path) {
                    Ok(()) => Some(path.display().to_string()),
                    Err(error) => {
                        return AdapterScanOutcome {
                            response: AdapterScanResponse::blocked(
                                &work_request_id,
                                evidence_ref,
                                lifecycle_state,
                                transition_count,
                                format!("evidence persistence failed: {error}"),
                            ),
                            exit_code: AdapterExitCode::Blocked,
                        };
                    }
                },
                None => None,
            };

            let exit_code = match scan_result {
                ScanResult::Pass => AdapterExitCode::Pass,
                ScanResult::Fail => AdapterExitCode::Fail,
                ScanResult::Blocked => AdapterExitCode::Blocked,
            };

            AdapterScanOutcome {
                response: AdapterScanResponse::from_result(
                    &work_request_id,
                    CompletedResult {
                        scan_result,
                        evidence_ref,
                        finding_count,
                        highest_severity,
                        lifecycle_state,
                        transition_count,
                        evidence_path,
                    },
                ),
                exit_code,
            }
        }
        Err(error) => {
            let lifecycle_state = adapter.get_lifecycle(&work_request_id).map_or_else(
                || "unknown".to_string(),
                |record| format!("{:?}", record.current_state).to_lowercase(),
            );
            let transition_count = adapter
                .get_lifecycle(&work_request_id)
                .map_or(0, LifecycleRecord::transition_count);
            let evidence_ref = adapter
                .get_evidence_for_work(&work_request_id)
                .map_or_else(String::new, |record| record.evidence_ref.clone());
            AdapterScanOutcome {
                response: AdapterScanResponse::blocked(
                    &work_request_id,
                    evidence_ref,
                    lifecycle_state,
                    transition_count,
                    error.to_string(),
                ),
                exit_code: AdapterExitCode::Blocked,
            }
        }
    }
}

fn persist_evidence(adapter: &ControlCenterAdapter, path: &Path) -> Result<(), String> {
    adapter
        .persist_evidence(path)
        .map_err(|error| format!("{error}"))
}

/// Map an adapter error to the human-readable classification used in CLI
/// error messages. Kept here so the run function and tests can share it.
#[must_use]
pub fn classify_error(error: &AdapterError) -> &'static str {
    match error {
        AdapterError::ScannerError(_) => "scanner_error",
        AdapterError::ScannerUnavailable(_) => "scanner_unavailable",
        AdapterError::MalformedInput(_) => "malformed_input",
        AdapterError::WorkRequestConflict(_) => "work_request_conflict",
        AdapterError::Internal(_) => "internal_error",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn baseline_opts() -> AdapterScanOptions {
        AdapterScanOptions {
            work_request_id: "wr-cli-001".to_string(),
            source: "src/lib.rs".to_string(),
            content: Some("fn main() { println!(\"hi\"); }".to_string()),
            content_file: None,
            evidence_output: None,
        }
    }

    #[test]
    fn run_adapter_scan_clean_content_emits_pass() {
        let outcome = run_adapter_scan(&baseline_opts());
        assert_eq!(outcome.exit_code, AdapterExitCode::Pass);
        assert_eq!(outcome.response.scan_result, ScanResult::Pass);
        assert!(outcome.response.allows_work);
        assert!(outcome.response.error.is_none());
        assert_eq!(outcome.response.work_request_id, "wr-cli-001");
        assert_eq!(outcome.response.finding_count, 0);
        assert_eq!(outcome.response.evidence_ref.len(), 64);
        assert!(outcome.response.evidence_path.is_none());
    }

    #[test]
    fn run_adapter_scan_records_lifecycle_progress() {
        let outcome = run_adapter_scan(&baseline_opts());
        // Pending -> Accepted -> Running -> Completed = 4 transitions
        assert_eq!(outcome.response.lifecycle_state, "completed");
        assert_eq!(outcome.response.transition_count, 4);
    }

    #[test]
    fn run_adapter_scan_rejects_empty_content() {
        let mut opts = baseline_opts();
        opts.content = Some(String::new());
        let outcome = run_adapter_scan(&opts);
        assert_eq!(outcome.exit_code, AdapterExitCode::Blocked);
        assert_eq!(outcome.response.scan_result, ScanResult::Blocked);
        assert!(!outcome.response.allows_work);
        assert!(outcome.response.error.is_some());
    }

    #[test]
    fn read_content_file_enforces_byte_limit() {
        let directory = tempfile::tempdir().expect("create temp dir");
        let path = directory.path().join("input.txt");
        fs::write(&path, b"12345").expect("write oversized input");

        let error = read_content_file(&path, 4).expect_err("input over limit should fail");
        assert!(error.contains("exceeding the 4-byte scan limit"));
    }

    #[test]
    fn run_adapter_scan_rejects_empty_work_request_id() {
        let mut opts = baseline_opts();
        opts.work_request_id = String::new();
        let outcome = run_adapter_scan(&opts);
        assert_eq!(outcome.exit_code, AdapterExitCode::Blocked);
        assert!(outcome
            .response
            .error
            .as_deref()
            .unwrap_or("")
            .contains("empty"));
    }

    #[test]
    fn run_adapter_scan_requires_content_or_file() {
        let mut opts = baseline_opts();
        opts.content = None;
        opts.content_file = None;
        let outcome = run_adapter_scan(&opts);
        assert_eq!(outcome.exit_code, AdapterExitCode::Blocked);
        assert!(outcome
            .response
            .error
            .as_deref()
            .unwrap_or("")
            .contains("--content"));
    }

    #[test]
    fn run_adapter_scan_rejects_both_content_and_file() {
        let mut opts = baseline_opts();
        opts.content_file = Some(PathBuf::from("/tmp/anything"));
        let outcome = run_adapter_scan(&opts);
        assert_eq!(outcome.exit_code, AdapterExitCode::Blocked);
        assert!(outcome
            .response
            .error
            .as_deref()
            .unwrap_or("")
            .contains("exactly one"));
    }

    #[test]
    fn run_adapter_scan_reads_content_file() {
        let mut opts = baseline_opts();
        opts.content = None;
        let path = std::env::temp_dir().join(format!(
            "aegis_adapter_cli_{}_content.rs",
            std::process::id()
        ));
        fs::write(&path, "fn helper() { println!(\"from file\"); }\n").unwrap();
        opts.content_file = Some(path.clone());
        let outcome = run_adapter_scan(&opts);
        assert_eq!(outcome.exit_code, AdapterExitCode::Pass);
        assert_eq!(outcome.response.finding_count, 0);
        fs::remove_file(path).ok();
    }

    #[test]
    fn run_adapter_scan_reports_missing_content_file() {
        let mut opts = baseline_opts();
        opts.content = None;
        opts.content_file = Some(PathBuf::from("/definitely/does/not/exist/aegis.rs"));
        let outcome = run_adapter_scan(&opts);
        assert_eq!(outcome.exit_code, AdapterExitCode::Blocked);
        assert!(outcome
            .response
            .error
            .as_deref()
            .unwrap_or("")
            .contains("failed to read"));
    }

    #[test]
    fn run_adapter_scan_persists_evidence_when_requested() {
        let mut opts = baseline_opts();
        let evidence_path = std::env::temp_dir().join(format!(
            "aegis_adapter_cli_{}_evidence.json",
            std::process::id()
        ));
        opts.evidence_output = Some(evidence_path.clone());
        let outcome = run_adapter_scan(&opts);
        assert_eq!(outcome.exit_code, AdapterExitCode::Pass);
        assert_eq!(
            outcome.response.evidence_path.as_deref(),
            Some(evidence_path.to_string_lossy().as_ref())
        );
        let raw = fs::read_to_string(&evidence_path).unwrap();
        assert!(raw.contains("wr-cli-001"));
        assert!(raw.contains("\"pass\""));
        fs::remove_file(evidence_path).ok();
    }

    #[test]
    fn resolve_content_rejects_missing_both_flags() {
        let opts = AdapterScanOptions {
            work_request_id: "wr".to_string(),
            source: "src".to_string(),
            content: None,
            content_file: None,
            evidence_output: None,
        };
        let err = resolve_content(&opts).unwrap_err();
        assert!(err.contains("required"));
    }

    #[test]
    fn resolve_content_rejects_both_flags_supplied() {
        let opts = AdapterScanOptions {
            work_request_id: "wr".to_string(),
            source: "src".to_string(),
            content: Some("x".to_string()),
            content_file: Some(PathBuf::from("/tmp/aegis_anything")),
            evidence_output: None,
        };
        let err = resolve_content(&opts).unwrap_err();
        assert!(err.contains("exactly one"));
    }

    #[test]
    fn resolve_content_returns_inline_when_only_content() {
        let opts = AdapterScanOptions {
            work_request_id: "wr".to_string(),
            source: "src".to_string(),
            content: Some("inline".to_string()),
            content_file: None,
            evidence_output: None,
        };
        assert_eq!(resolve_content(&opts).unwrap(), "inline");
    }

    #[test]
    fn resolve_content_file_errors_name_the_failure() {
        let temp = tempfile::tempdir().expect("tempdir");
        let opts_for = |path: PathBuf| AdapterScanOptions {
            work_request_id: "wr".to_string(),
            source: "src".to_string(),
            content: None,
            content_file: Some(path),
            evidence_output: None,
        };

        // Missing file: the open failure is reported, not hidden.
        let missing = temp.path().join("does-not-exist.txt");
        let err = resolve_content(&opts_for(missing)).unwrap_err();
        assert!(err.contains("failed to read content from"), "{err}");

        // Oversized file: refused by the metadata length check.
        let oversized = temp.path().join("oversized.txt");
        fs::write(&oversized, vec![b'a'; 10 * 1024 * 1024 + 1]).expect("write oversized");
        let err = resolve_content(&opts_for(oversized)).unwrap_err();
        assert!(err.contains("exceeding the"), "{err}");

        // Non-UTF-8 bytes: refused after reading.
        let binary = temp.path().join("binary.bin");
        fs::write(&binary, [0xff, 0xfe, 0x00]).expect("write binary");
        let err = resolve_content(&opts_for(binary)).unwrap_err();
        assert!(err.contains("not valid UTF-8"), "{err}");
    }

    #[test]
    fn run_adapter_scan_evidence_persistence_failure_blocks() {
        // An evidence path beneath a regular file cannot be created on
        // any platform (ENOTDIR), unlike a merely-missing directory,
        // which a privileged runner could still create.
        let temp = tempfile::tempdir().expect("tempdir");
        let blocker = temp.path().join("not-a-directory");
        fs::write(&blocker, b"x").expect("write blocker file");
        let mut opts = baseline_opts();
        opts.evidence_output = Some(blocker.join("evidence.json"));
        let outcome = run_adapter_scan(&opts);
        assert_eq!(outcome.exit_code, AdapterExitCode::Blocked);
        let error = outcome.response.error.expect("blocked carries an error");
        assert!(error.contains("evidence persistence failed"), "{error}");
    }

    #[test]
    fn adapter_exit_codes_match_their_documented_values() {
        assert_eq!(AdapterExitCode::Pass.as_i32(), 0);
        assert_eq!(AdapterExitCode::Fail.as_i32(), 1);
        assert_eq!(AdapterExitCode::Blocked.as_i32(), 3);
    }

    #[test]
    fn classify_error_returns_stable_labels() {
        let cases = [
            (AdapterError::ScannerError("x".into()), "scanner_error"),
            (
                AdapterError::ScannerUnavailable("x".into()),
                "scanner_unavailable",
            ),
            (AdapterError::MalformedInput("x".into()), "malformed_input"),
            (
                AdapterError::WorkRequestConflict("x".into()),
                "work_request_conflict",
            ),
            (AdapterError::Internal("x".into()), "internal_error"),
        ];
        for (error, expected) in cases {
            assert_eq!(classify_error(&error), expected);
        }
    }

    #[test]
    fn response_serializes_without_receipt_payload() {
        let outcome = run_adapter_scan(&baseline_opts());
        let json = serde_json::to_string(&outcome.response).unwrap();
        assert!(json.contains("\"scan_result\":\"pass\""));
        assert!(json.contains("\"allows_work\":true"));
        assert!(json.contains("\"evidence_ref\""));
        assert!(!json.contains("evidence_path"));
        assert!(!json.contains("error"));
        assert!(!json.contains("highest_severity"));
    }
}
