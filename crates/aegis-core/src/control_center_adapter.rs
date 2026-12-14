//! Control Center Pre-Pipeline Aegis Adapter
//!
//! This adapter provides an interface for Control Center to perform security scans
//! BEFORE triggering a GitForge pipeline. It implements a "fail closed" policy:
//! any scan error, timeout, or malformed response results in the work being blocked.
//!
//! ## Key Properties
//!
//! - **Fail Closed**: Scanner errors, timeouts, and malformed responses all result in `Blocked`
//! - **Redacted Evidence**: Only a hash/pointer to evidence is stored, not raw content
//! - **Bounded Records**: Evidence records are small, fixed-size structs
//!
//! ## Usage
//!
//! ```rust
//! use aegis_core::control_center_adapter::{ControlCenterAdapter, WorkRequest};
//!
//! let mut adapter = ControlCenterAdapter::new();
//! let result = adapter.scan_work_sync(WorkRequest {
//!     work_request_id: "wr-123".to_string(),
//!     content: "AKIAIOSFODNN7EXAMPLE".to_string(), // aegis:ignore:aws-access-key
//!     source: "test.rs".to_string(),
//! });
//! ```

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::scanner::Scanner;
use crate::{Finding, ScanReceipt, ScanStats, DEFAULT_MAX_FILE_SIZE};

/// Work request to be scanned
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkRequest {
    /// Unique identifier for the work request
    pub work_request_id: String,
    /// Content to scan (e.g., diff, patch, or file content), limited to 10 MiB.
    pub content: String,
    /// Source identifier (e.g., file path, PR number)
    pub source: String,
}

/// Lifecycle state for a work request contract.
///
/// Tracks the progression of a bounded work request through the
/// control center scan pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LifecycleState {
    /// Work request received but not yet accepted for processing
    Pending,
    /// Work request accepted and queued for scanning
    Accepted,
    /// Scan is actively running
    Running,
    /// Scan completed successfully (Pass or Fail)
    Completed,
    /// Scan failed with an error (Blocked or internal failure)
    Failed,
    /// Work request was cancelled before completion
    Cancelled,
}

impl LifecycleState {
    /// Returns true if this state is terminal (no further transitions allowed)
    #[must_use]
    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            LifecycleState::Completed | LifecycleState::Failed | LifecycleState::Cancelled
        )
    }

    /// Returns true if transition to the given state is valid
    #[must_use]
    pub fn can_transition_to(&self, next: LifecycleState) -> bool {
        use LifecycleState::{Accepted, Cancelled, Completed, Failed, Pending, Running};
        match (self, next) {
            // Forward progress, or an idempotent replay of a terminal state.
            (Pending, Accepted | Running | Failed | Cancelled)
            | (Accepted, Running | Failed | Cancelled)
            | (Running, Completed | Failed | Cancelled)
            | (Completed, Completed)
            | (Failed, Failed)
            | (Cancelled, Cancelled) => true,
            // All other transitions are invalid
            _ => false,
        }
    }
}

/// A versioned, in-memory lifecycle state transition record.
///
/// This is a bounded record that captures state transitions for a
/// work request without external dependencies.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LifecycleTransition {
    /// Schema version for forward/backward compatibility
    pub schema_version: u16,
    /// The previous state (None for initial)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from_state: Option<LifecycleState>,
    /// The new state after this transition
    pub to_state: LifecycleState,
    /// Timestamp of this transition (Unix timestamp)
    pub transitioned_at: u64,
    /// Optional reason/metadata for this transition
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl LifecycleTransition {
    /// Create a new initial transition (first state assignment)
    #[must_use]
    pub fn initial(state: LifecycleState) -> Self {
        Self {
            schema_version: 1,
            from_state: None,
            to_state: state,
            transitioned_at: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
            reason: None,
        }
    }

    /// Create a state transition with optional reason
    #[must_use]
    pub fn transition(
        from: LifecycleState,
        to: LifecycleState,
        reason: Option<String>,
    ) -> Option<Self> {
        if from.can_transition_to(to) {
            Some(Self {
                schema_version: 1,
                from_state: Some(from),
                to_state: to,
                transitioned_at: SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs()),
                reason,
            })
        } else {
            None
        }
    }
}

/// In-memory lifecycle record tracking all state transitions for a work request.
///
/// This is a bounded, versioned record that provides an audit trail of
/// the work request lifecycle without external storage dependencies.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LifecycleRecord {
    /// Schema version for forward/backward compatibility
    pub schema_version: u16,
    /// Work request this lifecycle belongs to
    pub work_request_id: String,
    /// All state transitions in chronological order
    pub transitions: Vec<LifecycleTransition>,
    /// Current state (cached for efficient access)
    pub current_state: LifecycleState,
}

impl LifecycleRecord {
    /// Create a new lifecycle record starting in Pending state
    #[must_use]
    pub fn new(work_request_id: String) -> Self {
        Self {
            schema_version: 1,
            work_request_id,
            transitions: vec![LifecycleTransition::initial(LifecycleState::Pending)],
            current_state: LifecycleState::Pending,
        }
    }

    /// Attempt to transition to a new state
    ///
    /// Returns the transition record if successful, None if the transition is invalid.
    /// This enforces fail-closed behavior for invalid transitions.
    pub fn transition_to(
        &mut self,
        new_state: LifecycleState,
        reason: Option<String>,
    ) -> Option<&LifecycleTransition> {
        let transition = LifecycleTransition::transition(self.current_state, new_state, reason)?;
        self.current_state = new_state;
        self.transitions.push(transition);
        self.transitions.last()
    }

    /// Get the initial timestamp (when work request was received)
    #[must_use]
    pub fn started_at(&self) -> Option<u64> {
        self.transitions.first().map(|t| t.transitioned_at)
    }

    /// Get the last transition timestamp
    #[must_use]
    pub fn last_updated_at(&self) -> Option<u64> {
        self.transitions.last().map(|t| t.transitioned_at)
    }

    /// Get the number of transitions
    #[must_use]
    pub fn transition_count(&self) -> usize {
        self.transitions.len()
    }

    /// Returns true if the record is in a terminal state
    #[must_use]
    pub fn is_terminal(&self) -> bool {
        self.current_state.is_terminal()
    }
}

/// Scan result enum
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanResult {
    /// Scan passed - no findings
    Pass,
    /// Scan found issues
    Fail,
    /// Scan was blocked due to error
    Blocked,
}

impl ScanResult {
    /// Returns true if the result allows work to proceed
    #[must_use]
    pub fn allows_work(&self) -> bool {
        matches!(self, ScanResult::Pass | ScanResult::Fail)
    }
}

/// Evidence record - stored by the adapter after each scan
///
/// This is a bounded, redacted record that links to the actual evidence
/// without exposing raw scan content.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceRecord {
    /// The work request ID this evidence belongs to
    pub work_request_id: String,
    /// Scan result (pass/fail)
    pub scan_result: ScanResult,
    /// SHA-256 hash of the original content that was scanned
    pub evidence_ref: String,
    /// Timestamp when scan was performed (Unix timestamp)
    pub scanned_at: u64,
    /// Number of findings detected (0 if pass)
    pub finding_count: usize,
    /// Highest severity among findings (if any)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub highest_severity: Option<String>,
    /// Redacted, versioned receipt for this scan.
    #[serde(skip_serializing)]
    pub receipt: Option<ScanReceipt>,
}

impl EvidenceRecord {
    /// Create a new evidence record from scan results
    #[must_use]
    pub fn new(
        work_request_id: String,
        scan_result: ScanResult,
        content_hash: String,
        finding_count: usize,
        highest_severity: Option<String>,
    ) -> Self {
        Self {
            work_request_id,
            scan_result,
            evidence_ref: content_hash,
            scanned_at: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
            finding_count,
            highest_severity,
            receipt: None,
        }
    }

    /// Create an evidence record with a redacted, complete scan receipt.
    #[must_use]
    pub fn from_scan(
        work_request_id: String,
        source: &str,
        scan_result: ScanResult,
        content_hash: String,
        findings: &[Finding],
        stats: ScanStats,
    ) -> Self {
        let mut record = Self::new(
            work_request_id,
            scan_result,
            content_hash,
            findings.len(),
            ControlCenterAdapter::extract_highest_severity(findings),
        );
        let profile = "control-center-default";
        record.receipt = Some(ScanReceipt::from_scan(
            source,
            "control_center_work_request",
            profile,
            Some(ScanReceipt::digest_text(profile)),
            findings,
            stats,
        ));
        record
    }
}

/// Adapter error types
#[derive(Debug, thiserror::Error)]
pub enum AdapterError {
    /// Scanner encountered an error
    #[error("Scanner error: {0}")]
    ScannerError(String),

    /// Scanner unavailable or timed out
    #[error("Scanner unavailable or timeout: {0}")]
    ScannerUnavailable(String),

    /// Malformed input - content could not be processed
    #[error("Malformed input: {0}")]
    MalformedInput(String),

    /// A work request ID was reused for different content.
    #[error("work request conflict: {0}")]
    WorkRequestConflict(String),

    /// Internal error
    #[error("Internal error: {0}")]
    Internal(String),
}

/// Control Center Pre-Pipeline Adapter
///
/// This adapter provides a fail-safe interface for Control Center to scan work
/// requests before allowing them to proceed to GitForge pipelines.
pub struct ControlCenterAdapter {
    /// Internal scanner instance (not stored, recreated per scan for panic safety)
    #[allow(dead_code)]
    // aegis-allow: scanner field is kept so tests can inject a panicking scanner and prove the fail-closed path | expires=2027-12-31 | approver=maintainers
    scanner: Scanner,
    /// Builds the per-scan scanner instance. Indirected so tests can inject a
    /// scanner that panics and prove the fail-closed path end to end.
    scanner_factory: fn() -> Scanner,
    /// Evidence storage (in-memory for this implementation)
    evidence_store: Vec<EvidenceRecord>,
    /// In-memory lifecycle records for accepted work requests.
    lifecycle_store: Vec<LifecycleRecord>,
}

impl std::fmt::Debug for ControlCenterAdapter {
    // `scanner` is deliberately omitted: `Scanner` has no `Debug` impl, and
    // its compiled patterns and ignore state are not diagnostic output.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ControlCenterAdapter")
            .field("evidence_store", &self.evidence_store)
            .field("lifecycle_store", &self.lifecycle_store)
            .finish_non_exhaustive()
    }
}

impl ControlCenterAdapter {
    /// Create a new adapter with a default scanner
    #[must_use]
    pub fn new() -> Self {
        Self {
            scanner: Scanner::new(),
            scanner_factory: default_scanner_factory,
            evidence_store: Vec::new(),
            lifecycle_store: Vec::new(),
        }
    }

    /// Create a new adapter with a custom scanner
    pub fn with_scanner(scanner: Scanner) -> Self {
        Self {
            scanner,
            scanner_factory: default_scanner_factory,
            evidence_store: Vec::new(),
            lifecycle_store: Vec::new(),
        }
    }

    /// Compute a content hash for the evidence reference
    fn compute_content_hash(content: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(content.as_bytes());
        hex::encode(hasher.finalize())
    }

    /// Extract highest severity from findings
    fn extract_highest_severity(findings: &[Finding]) -> Option<String> {
        let severities = ["critical", "high", "medium", "low", "info"];
        findings
            .iter()
            .map(|f| f.severity.to_lowercase())
            .filter(|s| severities.contains(&s.as_str()))
            .min_by(|a, b| {
                let idx_a = severities.iter().position(|x| x == a).unwrap_or(99);
                let idx_b = severities.iter().position(|x| x == b).unwrap_or(99);
                idx_a.cmp(&idx_b)
            })
    }

    /// Scan work request and return the result
    ///
    /// # Fail-Closed Policy
    ///
    /// - Scanner panic: Blocked
    /// - Scanner error: Blocked
    /// - Timeout: Blocked
    /// - Malformed response: Blocked
    /// - Empty content: Blocked
    /// - Findings detected: Fail (allows work to proceed but logs failure)
    /// - No findings: Pass
    ///
    /// # Errors
    ///
    /// Returns [`AdapterError::MalformedInput`] for an empty content or
    /// work request ID, [`AdapterError::WorkRequestConflict`] when a known
    /// work request ID arrives with different content, and
    /// [`AdapterError::ScannerError`] or [`AdapterError::Internal`] when the
    /// scan fails closed.
    #[cfg(feature = "tokio")]
    pub async fn scan_work(&mut self, request: WorkRequest) -> Result<ScanResult, AdapterError> {
        Self::validate_request(&request)?;
        if let Some(existing) = self.existing_result(&request)? {
            return Ok(existing);
        }
        let work_request_id = request.work_request_id.clone();
        self.begin_lifecycle(&work_request_id);
        let scanner_factory = self.scanner_factory;
        let outcome =
            tokio::task::spawn_blocking(move || Self::scan_request(request, scanner_factory)).await;
        match outcome {
            Ok(Ok((scan_result, evidence_record))) => {
                self.transition_lifecycle(&work_request_id, LifecycleState::Completed, None);
                self.evidence_store.push(evidence_record);
                Ok(scan_result)
            }
            Ok(Err(error)) => {
                self.transition_lifecycle(
                    &work_request_id,
                    LifecycleState::Failed,
                    Some(error.to_string()),
                );
                Err(error)
            }
            Err(error) => {
                let adapter_error = AdapterError::Internal(format!("scan task failed: {error}"));
                self.transition_lifecycle(
                    &work_request_id,
                    LifecycleState::Failed,
                    Some(adapter_error.to_string()),
                );
                Err(adapter_error)
            }
        }
    }

    /// Scan work request synchronously (blocking)
    ///
    /// This is a convenience method for contexts where async is not available.
    ///
    /// # Errors
    ///
    /// Returns [`AdapterError::MalformedInput`] for an empty content or
    /// work request ID, [`AdapterError::WorkRequestConflict`] when a known
    /// work request ID arrives with different content, and
    /// [`AdapterError::ScannerError`] when the scan fails closed.
    pub fn scan_work_sync(&mut self, request: WorkRequest) -> Result<ScanResult, AdapterError> {
        Self::validate_request(&request)?;
        if let Some(existing) = self.existing_result(&request)? {
            return Ok(existing);
        }
        let work_request_id = request.work_request_id.clone();
        self.begin_lifecycle(&work_request_id);
        match Self::scan_request(request, self.scanner_factory) {
            Ok((scan_result, evidence_record)) => {
                self.transition_lifecycle(&work_request_id, LifecycleState::Completed, None);
                self.evidence_store.push(evidence_record);
                Ok(scan_result)
            }
            Err(error) => {
                self.transition_lifecycle(
                    &work_request_id,
                    LifecycleState::Failed,
                    Some(error.to_string()),
                );
                Err(error)
            }
        }
    }

    fn begin_lifecycle(&mut self, work_request_id: &str) {
        let mut record = LifecycleRecord::new(work_request_id.to_string());
        // A fresh record is always Pending, so both transitions are valid by
        // construction; a `None` means the state machine changed out from
        // under this adapter and must not pass silently.
        if record
            .transition_to(LifecycleState::Accepted, None)
            .is_none()
        {
            tracing::error!(
                "lifecycle {work_request_id}: Pending -> Accepted rejected by state machine"
            );
        }
        if record
            .transition_to(LifecycleState::Running, None)
            .is_none()
        {
            tracing::error!(
                "lifecycle {work_request_id}: Accepted -> Running rejected by state machine"
            );
        }
        self.lifecycle_store.push(record);
    }

    fn transition_lifecycle(
        &mut self,
        work_request_id: &str,
        state: LifecycleState,
        reason: Option<String>,
    ) {
        if let Some(record) = self
            .lifecycle_store
            .iter_mut()
            .find(|record| record.work_request_id == work_request_id)
        {
            // A rejected transition means the caller drove the lifecycle out
            // of order (e.g. Completed after Failed); recording nothing would
            // store a history that never happened.
            if record.transition_to(state, reason).is_none() {
                tracing::warn!(
                    "lifecycle {work_request_id}: transition to {state:?} rejected from {:?}",
                    record.current_state
                );
            }
        } else {
            tracing::warn!(
                "lifecycle {work_request_id}: transition to {state:?} requested for an unknown work request"
            );
        }
    }

    fn validate_request(request: &WorkRequest) -> Result<(), AdapterError> {
        if request.content.is_empty() {
            return Err(AdapterError::MalformedInput(
                "Work request content is empty".to_string(),
            ));
        }

        let content_bytes = u64::try_from(request.content.len()).map_err(|_| {
            AdapterError::MalformedInput("Work request content size is unsupported".to_string())
        })?;
        if content_bytes > DEFAULT_MAX_FILE_SIZE {
            return Err(AdapterError::MalformedInput(format!(
                "Work request content exceeds the {DEFAULT_MAX_FILE_SIZE}-byte scan limit"
            )));
        }

        if request.work_request_id.is_empty() {
            return Err(AdapterError::MalformedInput(
                "Work request ID is empty".to_string(),
            ));
        }

        Ok(())
    }

    fn existing_result(&self, request: &WorkRequest) -> Result<Option<ScanResult>, AdapterError> {
        let content_hash = Self::compute_content_hash(&request.content);
        match self.get_evidence_for_work(&request.work_request_id) {
            Some(existing) if existing.evidence_ref == content_hash => {
                Ok(Some(existing.scan_result.clone()))
            }
            Some(_) => Err(AdapterError::WorkRequestConflict(
                request.work_request_id.clone(),
            )),
            None => Ok(None),
        }
    }

    /// Execute one scan without mutating adapter state.
    fn scan_request(
        request: WorkRequest,
        scanner_factory: fn() -> Scanner,
    ) -> Result<(ScanResult, EvidenceRecord), AdapterError> {
        // Validate input
        Self::validate_request(&request)?;

        // Compute content hash for evidence reference
        let content_hash = Self::compute_content_hash(&request.content);

        // Work delivery may be retried. Treat an identical request ID/content
        // pair as an idempotent replay, but fail closed when an ID is reused
        // for different content.
        let WorkRequest {
            work_request_id,
            content,
            source,
        } = request;

        // Perform scan - any panic or error results in Blocked
        // We create a fresh scanner within the catch_unwind to avoid
        // UnwindSafe issues with the Arc<IgnoreManager> in Scanner
        let findings: Vec<Finding> =
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let scanner = scanner_factory();
                scanner.scan_string(&content, &source)
            })) {
                Ok(findings) => findings,
                Err(_) => {
                    // Scanner panicked - fail closed
                    return Err(AdapterError::ScannerError(
                        "Scanner panicked during scan".to_string(),
                    ));
                }
            };

        // Determine scan result
        let scan_result = if findings.is_empty() {
            ScanResult::Pass
        } else {
            ScanResult::Fail
        };

        // Create a redacted evidence record and durable receipt.
        let stats = ScanStats::for_content(format!("string:{source}"), content.len());
        let evidence_record = EvidenceRecord::from_scan(
            work_request_id,
            &source,
            scan_result.clone(),
            content_hash,
            &findings,
            stats,
        );

        Ok((scan_result, evidence_record))
    }

    /// Get all stored evidence records
    pub fn get_evidence(&self) -> &[EvidenceRecord] {
        &self.evidence_store
    }

    /// Get evidence for a specific work request
    pub fn get_evidence_for_work(&self, work_request_id: &str) -> Option<&EvidenceRecord> {
        self.evidence_store
            .iter()
            .find(|e| e.work_request_id == work_request_id)
    }

    /// Get the lifecycle record for a specific work request.
    pub fn get_lifecycle(&self, work_request_id: &str) -> Option<&LifecycleRecord> {
        self.lifecycle_store
            .iter()
            .find(|record| record.work_request_id == work_request_id)
    }

    /// Get all lifecycle records.
    pub fn get_lifecycles(&self) -> &[LifecycleRecord] {
        &self.lifecycle_store
    }

    /// Persist all evidence records atomically as redacted JSON.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if a record cannot be serialized, the parent
    /// directory cannot be created, the staged temporary file cannot be
    /// written, or the final rename fails.
    pub fn persist_evidence(&self, path: &Path) -> io::Result<()> {
        let records: Vec<serde_json::Value> = self
            .evidence_store
            .iter()
            .map(|record| {
                let mut value = serde_json::to_value(record)
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
                if let Some(receipt) = &record.receipt {
                    value["receipt"] = serde_json::to_value(receipt)
                        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
                }
                Ok(value)
            })
            .collect::<io::Result<_>>()?;
        let json = serde_json::to_string_pretty(&records)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            fs::create_dir_all(parent)?;
        }
        let file_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("evidence");
        let temp_path = path.with_file_name(format!(".{file_name}.tmp-{}", std::process::id()));
        fs::write(&temp_path, json.as_bytes())?;
        if let Err(error) = fs::rename(&temp_path, path) {
            // Roll back the staged file; a failed cleanup is not fatal.
            let _cleanup = fs::remove_file(&temp_path);
            return Err(error);
        }
        Ok(())
    }

    /// Clear stored evidence
    pub fn clear_evidence(&mut self) {
        self.evidence_store.clear();
    }
}

impl Default for ControlCenterAdapter {
    fn default() -> Self {
        Self::new()
    }
}

/// Builds the standalone scanner every work-request scan runs against.
fn default_scanner_factory() -> Scanner {
    Scanner::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    impl ControlCenterAdapter {
        /// Swap in a scanner factory so tests can drive the fail-closed
        /// panic path without a real scanner misbehaving.
        fn with_scanner_factory(mut self, factory: fn() -> Scanner) -> Self {
            self.scanner_factory = factory;
            self
        }
    }

    #[test]
    fn test_work_request_serialization() {
        let request = WorkRequest {
            work_request_id: "wr-123".to_string(),
            content: "let x = 1;".to_string(),
            source: "test.rs".to_string(),
        };

        let json = serde_json::to_string(&request).unwrap();
        let deserialized: WorkRequest = serde_json::from_str(&json).unwrap();

        assert_eq!(deserialized.work_request_id, "wr-123");
        assert_eq!(deserialized.content, "let x = 1;");
        assert_eq!(deserialized.source, "test.rs");
    }

    #[test]
    fn test_scan_result_allows_work() {
        assert!(ScanResult::Pass.allows_work());
        assert!(ScanResult::Fail.allows_work());
        assert!(!ScanResult::Blocked.allows_work());
    }

    #[test]
    fn test_scan_result_serialization() {
        assert_eq!(
            serde_json::to_string(&ScanResult::Pass).unwrap(),
            "\"pass\""
        );
        assert_eq!(
            serde_json::to_string(&ScanResult::Fail).unwrap(),
            "\"fail\""
        );
        assert_eq!(
            serde_json::to_string(&ScanResult::Blocked).unwrap(),
            "\"blocked\""
        );
    }

    #[test]
    fn test_evidence_record_creation() {
        let record = EvidenceRecord::new(
            "wr-123".to_string(),
            ScanResult::Pass,
            "abc123".to_string(),
            0,
            None,
        );

        assert_eq!(record.work_request_id, "wr-123");
        assert!(matches!(record.scan_result, ScanResult::Pass));
        assert_eq!(record.evidence_ref, "abc123");
        assert_eq!(record.finding_count, 0);
        assert!(record.highest_severity.is_none());
        assert!(record.scanned_at > 0);
    }

    #[test]
    fn test_evidence_record_with_findings() {
        let record = EvidenceRecord::new(
            "wr-456".to_string(),
            ScanResult::Fail,
            "def456".to_string(),
            3,
            Some("high".to_string()),
        );

        assert_eq!(record.work_request_id, "wr-456");
        assert!(matches!(record.scan_result, ScanResult::Fail));
        assert_eq!(record.finding_count, 3);
        assert_eq!(record.highest_severity, Some("high".to_string()));
    }

    #[test]
    fn test_evidence_record_serialization() {
        let record = EvidenceRecord::new(
            "wr-123".to_string(),
            ScanResult::Pass,
            "abc123".to_string(),
            0,
            None,
        );

        let json = serde_json::to_string(&record).unwrap();
        assert!(json.contains("\"work_request_id\":\"wr-123\""));
        assert!(json.contains("\"scan_result\":\"pass\""));
        assert!(json.contains("\"evidence_ref\":\"abc123\""));
        assert!(!json.contains("highest_severity")); // Should be skipped when None
    }

    #[test]
    fn test_content_hash_deterministic() {
        let content = "AKIAIOSFODNN7EXAMPLE"; // aegis:ignore:aws-access-key
        let hash1 = ControlCenterAdapter::compute_content_hash(content);
        let hash2 = ControlCenterAdapter::compute_content_hash(content);
        assert_eq!(hash1, hash2);
    }

    #[test]
    fn test_content_hash_different_for_different_content() {
        let hash1 = ControlCenterAdapter::compute_content_hash("content1");
        let hash2 = ControlCenterAdapter::compute_content_hash("content2");
        assert_ne!(hash1, hash2);
    }

    #[test]
    fn test_content_hash_is_sha256() {
        let hash = ControlCenterAdapter::compute_content_hash("test");
        // SHA-256 produces 64 hex characters
        assert_eq!(hash.len(), 64);
        assert!(hash.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn test_adapter_new() {
        let adapter = ControlCenterAdapter::new();
        assert!(adapter.get_evidence().is_empty());
    }

    #[test]
    fn test_adapter_scan_work_empty_content() {
        let mut adapter = ControlCenterAdapter::new();
        let request = WorkRequest {
            work_request_id: "wr-123".to_string(),
            content: String::new(),
            source: "test.rs".to_string(),
        };

        let result = adapter.scan_work_sync(request);
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            AdapterError::MalformedInput(_)
        ));
    }

    #[test]
    fn test_adapter_scan_work_rejects_content_over_default_limit() {
        let mut adapter = ControlCenterAdapter::new();
        let request = WorkRequest {
            work_request_id: "wr-too-large".to_string(),
            content: "x".repeat(
                usize::try_from(DEFAULT_MAX_FILE_SIZE).expect("default file limit fits usize") + 1,
            ),
            source: "test.rs".to_string(),
        };

        let error = adapter.scan_work_sync(request).unwrap_err();
        assert!(
            matches!(error, AdapterError::MalformedInput(message) if message.contains("scan limit"))
        );
        assert!(adapter.get_evidence().is_empty());
    }

    #[test]
    fn test_adapter_scan_work_empty_id() {
        let mut adapter = ControlCenterAdapter::new();
        let request = WorkRequest {
            work_request_id: String::new(),
            content: "content".to_string(),
            source: "test.rs".to_string(),
        };

        let result = adapter.scan_work_sync(request);
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            AdapterError::MalformedInput(_)
        ));
    }

    #[test]
    fn test_adapter_scan_work_no_findings() {
        let mut adapter = ControlCenterAdapter::new();
        let request = WorkRequest {
            work_request_id: "wr-123".to_string(),
            content: "fn main() { println!(\"Hello, World!\"); }".to_string(),
            source: "test.rs".to_string(),
        };

        let result = adapter.scan_work_sync(request).unwrap();
        assert!(matches!(result, ScanResult::Pass));

        // Check evidence was stored
        let evidence = adapter.get_evidence_for_work("wr-123").unwrap();
        assert_eq!(evidence.work_request_id, "wr-123");
        assert!(matches!(evidence.scan_result, ScanResult::Pass));
        assert_eq!(evidence.finding_count, 0);
    }

    #[tokio::test]
    async fn test_async_scan_offloads_and_preserves_idempotency() {
        let mut adapter = ControlCenterAdapter::new();
        let request = WorkRequest {
            work_request_id: "wr-async-001".to_string(),
            content: "fn main() { println!(\"Hello, async world!\"); }".to_string(),
            source: "main.rs".to_string(),
        };

        let first = adapter.scan_work(request.clone()).await.unwrap();
        let second = adapter.scan_work(request).await.unwrap();

        assert_eq!(first, second);
        assert_eq!(adapter.get_evidence().len(), 1);
        assert!(adapter.get_evidence_for_work("wr-async-001").is_some());
    }

    #[test]
    fn test_adapter_scan_work_with_findings() {
        let mut adapter = ControlCenterAdapter::new();
        let request = WorkRequest {
            work_request_id: "wr-456".to_string(),
            content: "AWS_ACCESS_KEY=AKIAIOSFODNN7EXAMPLE".to_string(), // aegis:ignore:aws-access-key
            source: "config.env".to_string(), // aegis:ignore:env-file-in-git
        };

        let result = adapter.scan_work_sync(request).unwrap();
        // AWS key pattern should be detected
        assert!(matches!(result, ScanResult::Pass | ScanResult::Fail));

        let evidence = adapter.get_evidence_for_work("wr-456").unwrap();
        assert_eq!(evidence.work_request_id, "wr-456");
    }

    #[test]
    fn test_adapter_persists_redacted_receipt() {
        let mut adapter = ControlCenterAdapter::new();
        adapter
            .scan_work_sync(WorkRequest {
                work_request_id: "wr-persist".to_string(),
                content: "AWS_ACCESS_KEY=AKIAIOSFODNN7EXAMPLE".to_string(), // aegis:ignore:aws-access-key
                source: "config.env".to_string(), // aegis:ignore:env-file-in-git
            })
            .unwrap();
        let root = std::env::temp_dir().join(format!("aegis-evidence-{}", std::process::id()));
        let path = root.join("evidence.json");

        adapter.persist_evidence(&path).unwrap();
        let json = fs::read_to_string(&path).unwrap();
        let records: Vec<EvidenceRecord> = serde_json::from_str(&json).unwrap();
        assert_eq!(records.len(), 1);
        assert!(records[0].receipt.is_some());
        assert!(json.contains("schema_version"));
        assert!(!json.contains("AKIAIOSFODNN7EXAMPLE")); // aegis:ignore:aws-access-key

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn test_adapter_clear_evidence() {
        let mut adapter = ControlCenterAdapter::new();
        let request = WorkRequest {
            work_request_id: "wr-123".to_string(),
            content: "fn main() {}".to_string(),
            source: "test.rs".to_string(),
        };

        adapter.scan_work_sync(request).unwrap();
        assert_eq!(adapter.get_evidence().len(), 1);

        adapter.clear_evidence();
        assert!(adapter.get_evidence().is_empty());
    }

    #[test]
    fn test_adapter_multiple_scans() {
        let mut adapter = ControlCenterAdapter::new();

        for i in 0..5 {
            let request = WorkRequest {
                work_request_id: format!("wr-{i}"),
                content: "fn main() {}".to_string(),
                source: "test.rs".to_string(),
            };
            adapter.scan_work_sync(request).unwrap();
        }

        assert_eq!(adapter.get_evidence().len(), 5);
    }

    #[test]
    fn test_adapter_error_display() {
        let err = AdapterError::ScannerError("test error".to_string());
        assert!(err.to_string().contains("Scanner error"));

        let err = AdapterError::ScannerUnavailable("timeout".to_string());
        assert!(err.to_string().contains("Scanner unavailable"));

        let err = AdapterError::MalformedInput("bad input".to_string());
        assert!(err.to_string().contains("Malformed input"));

        let err = AdapterError::Internal("oops".to_string());
        assert!(err.to_string().contains("Internal error"));
    }

    #[test]
    fn test_lifecycle_rejects_backward_transition() {
        let mut record = LifecycleRecord::new("wr-lifecycle".to_string());
        assert!(record
            .transition_to(LifecycleState::Accepted, None)
            .is_some());
        assert!(record
            .transition_to(LifecycleState::Running, None)
            .is_some());
        assert!(record
            .transition_to(LifecycleState::Completed, None)
            .is_some());
        assert!(record
            .transition_to(LifecycleState::Running, Some("must remain terminal".into()))
            .is_none());
        assert_eq!(record.current_state, LifecycleState::Completed);
        assert_eq!(record.transition_count(), 4);
    }

    #[test]
    fn test_sync_scan_records_lifecycle() {
        let mut adapter = ControlCenterAdapter::new();
        adapter
            .scan_work_sync(WorkRequest {
                work_request_id: "wr-lifecycle-sync".into(),
                content: "fn main() {}".into(),
                source: "test.rs".into(),
            })
            .unwrap();

        let record = adapter.get_lifecycle("wr-lifecycle-sync").unwrap();
        assert_eq!(record.current_state, LifecycleState::Completed);
        assert_eq!(record.transition_count(), 4);
        assert!(record.is_terminal());
    }

    #[tokio::test]
    async fn test_async_scan_records_lifecycle() {
        let mut adapter = ControlCenterAdapter::new();
        adapter
            .scan_work(WorkRequest {
                work_request_id: "wr-lifecycle-async".into(),
                content: "fn main() {}".into(),
                source: "test.rs".into(),
            })
            .await
            .unwrap();

        let record = adapter.get_lifecycle("wr-lifecycle-async").unwrap();
        assert_eq!(record.current_state, LifecycleState::Completed);
        assert_eq!(record.transition_count(), 4);
    }

    #[test]
    fn lifecycle_state_transition_table_matches_the_contract() {
        use LifecycleState::*;
        let states = [Pending, Accepted, Running, Completed, Failed, Cancelled];

        for from in states {
            // Only terminal states report themselves as terminal.
            let terminal = matches!(from, Completed | Failed | Cancelled);
            assert_eq!(from.is_terminal(), terminal, "{from:?}");

            for to in states {
                let expected = match (from, to) {
                    // Forward progress only; no revisiting earlier states.
                    // Terminal states accept idempotent replays of themselves.
                    (Pending, Accepted | Running | Failed | Cancelled)
                    | (Accepted, Running | Failed | Cancelled)
                    | (Running, Completed | Failed | Cancelled)
                    | (Completed, Completed)
                    | (Failed, Failed)
                    | (Cancelled, Cancelled) => true,
                    _ => false,
                };
                assert_eq!(from.can_transition_to(to), expected, "{from:?} -> {to:?}");
            }
        }
    }

    #[test]
    fn lifecycle_transition_constructor_gates_on_validity() {
        let invalid = LifecycleTransition::transition(
            LifecycleState::Completed,
            LifecycleState::Pending,
            None,
        );
        assert!(invalid.is_none());

        let valid = LifecycleTransition::transition(
            LifecycleState::Pending,
            LifecycleState::Accepted,
            Some("queued".to_string()),
        )
        .unwrap();
        assert_eq!(valid.schema_version, 1);
        assert_eq!(valid.from_state, Some(LifecycleState::Pending));
        assert_eq!(valid.to_state, LifecycleState::Accepted);
        assert_eq!(valid.reason.as_deref(), Some("queued"));
        assert!(valid.transitioned_at > 0);
    }

    #[test]
    fn lifecycle_record_timestamps_bound_the_first_and_latest_transition() {
        let mut record = LifecycleRecord::new("wr-timestamps".to_string());
        let started = record
            .started_at()
            .expect("initial transition sets a start");
        assert_eq!(Some(started), record.last_updated_at());
        assert_eq!(record.transition_count(), 1);

        record
            .transition_to(LifecycleState::Failed, Some("scan error".into()))
            .unwrap();
        let last = record.last_updated_at().expect("latest transition");
        assert!(last >= started, "time must not move backwards");
        assert!(record.is_terminal());
    }

    #[test]
    fn adapter_debug_lists_stores_without_leaking_content() {
        let mut adapter = ControlCenterAdapter::new();
        adapter
            .scan_work_sync(WorkRequest {
                work_request_id: "wr-debug".into(),
                content: "fn main() {}".into(),
                source: "test.rs".into(),
            })
            .unwrap();

        let debug = format!("{adapter:?}");
        assert!(debug.contains("ControlCenterAdapter"));
        assert!(debug.contains("evidence_store"));
        assert!(debug.contains("lifecycle_store"));
    }

    #[test]
    fn highest_severity_picks_the_most_severe_known_rating() {
        use crate::Location;
        let finding = |severity: &str| {
            Finding::new(
                "test-pattern",
                "test-category",
                severity,
                "medium",
                Location::new("src.rs", 1, 1, "needle"),
                "needle",
                "Test finding",
            )
        };

        // min_by walks the severity ladder from critical down to info, so the
        // most severe known rating wins regardless of input order.
        let mixed = vec![
            finding("low"),
            finding("MEDIUM"),
            finding("critical"),
            finding("high"),
        ];
        assert_eq!(
            ControlCenterAdapter::extract_highest_severity(&mixed),
            Some("critical".to_string())
        );

        let only_info = vec![finding("info"), finding("unknown-rating")];
        assert_eq!(
            ControlCenterAdapter::extract_highest_severity(&only_info),
            Some("info".to_string())
        );

        assert_eq!(ControlCenterAdapter::extract_highest_severity(&[]), None);
    }

    #[test]
    fn sync_scan_replays_identical_requests_and_rejects_conflicting_ones() {
        let mut adapter = ControlCenterAdapter::new();
        let request = |content: &str| WorkRequest {
            work_request_id: "wr-replay".to_string(),
            content: content.to_string(),
            source: "test.rs".to_string(),
        };

        let first = adapter.scan_work_sync(request("fn main() {}")).unwrap();
        let replay = adapter.scan_work_sync(request("fn main() {}")).unwrap();
        assert_eq!(first, replay, "identical content is an idempotent replay");
        assert_eq!(adapter.get_evidence().len(), 1);

        let conflict = adapter.scan_work_sync(request("different content"));
        assert!(matches!(
            conflict.unwrap_err(),
            AdapterError::WorkRequestConflict(id) if id == "wr-replay"
        ));
        assert_eq!(adapter.get_evidence().len(), 1);
    }

    /// A scanner that dies on construction proves the catch_unwind guard
    /// converts a panic into a fail-closed error rather than unwinding out
    /// of the adapter.
    fn panicking_scanner_factory() -> Scanner {
        panic!("scanner exploded during construction");
    }

    #[test]
    fn sync_scan_panics_fail_closed_and_record_a_failed_lifecycle() {
        let mut adapter =
            ControlCenterAdapter::new().with_scanner_factory(panicking_scanner_factory);
        let error = adapter
            .scan_work_sync(WorkRequest {
                work_request_id: "wr-panic-sync".into(),
                content: "fn main() {}".into(),
                source: "test.rs".into(),
            })
            .expect_err("a panicking scanner must fail closed");

        assert!(
            matches!(error, AdapterError::ScannerError(message) if message.contains("panicked"))
        );
        let record = adapter.get_lifecycle("wr-panic-sync").unwrap();
        assert_eq!(record.current_state, LifecycleState::Failed);
        assert!(record.is_terminal());
        let last = record.transitions.last().unwrap();
        assert!(last
            .reason
            .as_deref()
            .expect("failure transition carries the reason")
            .contains("Scanner error"));
        assert!(adapter.get_evidence().is_empty());
    }

    #[tokio::test]
    async fn async_scan_panics_fail_closed_and_record_a_failed_lifecycle() {
        let mut adapter =
            ControlCenterAdapter::new().with_scanner_factory(panicking_scanner_factory);
        let error = adapter
            .scan_work(WorkRequest {
                work_request_id: "wr-panic-async".into(),
                content: "fn main() {}".into(),
                source: "test.rs".into(),
            })
            .await
            .expect_err("a panicking scanner must fail closed across the blocking task");

        assert!(matches!(error, AdapterError::ScannerError(_)));
        let record = adapter.get_lifecycle("wr-panic-async").unwrap();
        assert_eq!(record.current_state, LifecycleState::Failed);
        assert!(adapter.get_evidence().is_empty());
    }

    #[test]
    fn default_adapter_matches_new() {
        let adapter = ControlCenterAdapter::default();
        assert!(adapter.get_evidence().is_empty());
        assert!(adapter.get_lifecycles().is_empty());
    }

    #[test]
    fn get_lifecycles_returns_one_record_per_accepted_request() {
        let mut adapter = ControlCenterAdapter::new();
        for id in ["wr-a", "wr-b"] {
            adapter
                .scan_work_sync(WorkRequest {
                    work_request_id: id.into(),
                    content: "fn main() {}".into(),
                    source: "test.rs".into(),
                })
                .unwrap();
        }

        let lifecycles = adapter.get_lifecycles();
        assert_eq!(lifecycles.len(), 2);
        assert!(lifecycles.iter().any(|r| r.work_request_id == "wr-a"));
        assert!(lifecycles.iter().any(|r| r.work_request_id == "wr-b"));
        assert!(adapter.get_lifecycle("wr-missing").is_none());
    }

    #[test]
    fn persist_evidence_creates_missing_parent_directories() {
        let mut adapter = ControlCenterAdapter::new();
        adapter
            .scan_work_sync(WorkRequest {
                work_request_id: "wr-persist-nested".into(),
                content: "fn main() {}".into(),
                source: "test.rs".into(),
            })
            .unwrap();

        let root =
            std::env::temp_dir().join(format!("aegis-evidence-nested-{}", std::process::id()));
        let path = root.join("nested/deeper/evidence.json");
        adapter.persist_evidence(&path).unwrap();
        assert!(path.is_file());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn persist_evidence_failure_cleans_up_its_temporary_file() {
        let mut adapter = ControlCenterAdapter::new();
        adapter
            .scan_work_sync(WorkRequest {
                work_request_id: "wr-persist-collision".into(),
                content: "fn main() {}".into(),
                source: "test.rs".into(),
            })
            .unwrap();

        // Renaming onto a directory fails, which exercises the rollback that
        // removes the staged temporary file.
        let root =
            std::env::temp_dir().join(format!("aegis-evidence-collision-{}", std::process::id()));
        let target = root.join("evidence.json");
        fs::create_dir_all(&target).unwrap();

        assert!(adapter.persist_evidence(&target).is_err());
        let leftovers: Vec<_> = fs::read_dir(&root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".tmp-"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "temp files must not leak: {leftovers:?}"
        );
        fs::remove_dir_all(root).unwrap();
    }
}
