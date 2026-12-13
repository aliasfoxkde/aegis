//! Finding and statistics structures
//!
//! Core data structures for scan results.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;

use crate::pattern::Severity;
use crate::secret_triage::SecretTriage;

/// Location in source code
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Location {
    /// File path
    pub file: String,
    /// Line number (1-indexed)
    pub line: usize,
    /// Column number (1-indexed, counted from the start of the match's own
    /// line — pattern findings fill this with the byte offset within the
    /// line, not within the file)
    pub column: usize,
    /// Line content
    ///
    /// This is retained for in-process matching and diagnostics only. It is
    /// deliberately omitted from serialized/public findings because a line
    /// containing a secret is sensitive source material.
    #[serde(skip)]
    pub content: String,
}

impl Location {
    /// Create a new location
    pub fn new(
        file: impl Into<String>,
        line: usize,
        column: usize,
        content: impl Into<String>,
    ) -> Self {
        Self {
            file: file.into(),
            line,
            column,
            content: content.into(),
        }
    }
}

impl fmt::Display for Location {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}:{}", self.file, self.line, self.column)
    }
}

/// The kind of finding
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingKind {
    /// Pattern match finding
    #[default]
    Pattern,
    /// AST-based finding
    Ast,
    /// Clone detection finding
    Clone,
    /// CFG analysis finding
    Cfg,
    /// Entropy-based finding
    Entropy,
    /// Taint analysis finding
    Taint,
    /// Statistical anomaly over repository-wide file metrics
    Statistical,
    /// Structural relationship between multiple repository configuration fields
    Structural,
}

impl fmt::Display for FindingKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FindingKind::Pattern => write!(f, "pattern"),
            FindingKind::Ast => write!(f, "ast"),
            FindingKind::Clone => write!(f, "clone"),
            FindingKind::Cfg => write!(f, "cfg"),
            FindingKind::Entropy => write!(f, "entropy"),
            FindingKind::Taint => write!(f, "taint"),
            FindingKind::Statistical => write!(f, "statistical"),
            FindingKind::Structural => write!(f, "structural"),
        }
    }
}

/// A finding from a scan
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    /// Unique identifier
    pub id: String,
    /// Pattern name that triggered
    pub pattern: String,
    /// Category
    pub category: String,
    /// Severity level
    pub severity: String,
    /// Confidence level
    pub confidence: String,
    /// Location in source
    pub location: Location,
    /// Matched content retained for in-process matching only.
    ///
    /// Never serialize this field: a finding can contain a credential or
    /// other secret material. Public consumers should use the rule, location,
    /// description, and stable identity instead.
    #[serde(skip)]
    pub matched_content: String,
    /// Description
    pub description: String,
    /// Reference URL
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    /// Remediation guidance from the pattern, when provided
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
    /// Tags
    #[serde(default)]
    pub tags: Vec<String>,
    /// Finding kind
    #[serde(default)]
    pub kind: FindingKind,
    /// Redacted fingerprint for deduplication.
    ///
    /// The matched text contributes through a one-way digest only; the raw
    /// text is never included in this public value.
    pub fingerprint: String,
    /// Stable identity for correlating the same rule/location across scans.
    #[serde(default)]
    pub stable_id: String,
    /// Triage verdict for a secret-shaped finding.
    ///
    /// Present only for findings in the `secrets` category; `None` for
    /// every other finding and for secret findings whose matched text was
    /// not available to judge.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_triage: Option<SecretTriage>,
}

impl Finding {
    /// Create a new finding
    pub fn new(
        pattern: impl Into<String>,
        category: impl Into<String>,
        severity: impl Into<String>,
        confidence: impl Into<String>,
        location: Location,
        matched_content: impl Into<String>,
        description: impl Into<String>,
    ) -> Self {
        let pattern_str = pattern.into();
        let category_str = category.into();
        let matched_content_str = matched_content.into();

        let mut finding = Self {
            id: uuid_v4(),
            pattern: pattern_str,
            category: category_str,
            severity: severity.into(),
            confidence: confidence.into(),
            location,
            matched_content: matched_content_str,
            description: description.into(),
            reference: None,
            remediation: None,
            tags: Vec::new(),
            kind: FindingKind::Pattern,
            fingerprint: String::new(),
            stable_id: String::new(),
            secret_triage: None,
        };
        finding.recompute_identity();
        finding
    }

    /// Recompute the derived `fingerprint` and `stable_id` from the current
    /// pattern, category, and location.
    ///
    /// Both identities are pure functions of those fields, so a caller that
    /// rewrites a location after creation — the diff scanner maps positions
    /// inside its joined addition-only text back to target-file lines — must
    /// refresh them to keep the correlation keys in step with what is
    /// reported.
    pub fn recompute_identity(&mut self) {
        let matched_digest = hex::encode(Sha256::digest(self.matched_content.as_bytes()));
        self.fingerprint = format!(
            "{}:{}:{}:{}",
            self.pattern, self.location.file, self.location.line, matched_digest
        );
        let stable_material = format!(
            "{}|{}|{}|{}|{}",
            self.pattern,
            self.category,
            self.location.file,
            self.location.line,
            self.location.column
        );
        self.stable_id = format!(
            "aegis-{}",
            hex::encode(Sha256::digest(stable_material.as_bytes()))
        );
    }

    /// Set the reference URL
    #[must_use]
    pub fn with_reference(mut self, reference: impl Into<String>) -> Self {
        self.reference = Some(reference.into());
        self
    }

    /// Set the remediation guidance
    #[must_use]
    pub fn with_remediation(mut self, remediation: impl Into<String>) -> Self {
        self.remediation = Some(remediation.into());
        self
    }

    /// Set the tags
    #[must_use]
    pub fn with_tags(mut self, tags: Vec<String>) -> Self {
        self.tags = tags;
        self
    }

    /// Set the finding kind
    #[must_use]
    pub fn with_kind(mut self, kind: FindingKind) -> Self {
        self.kind = kind;
        self
    }

    /// Set the triage verdict for a secret-shaped finding
    #[must_use]
    pub fn with_secret_triage(mut self, triage: SecretTriage) -> Self {
        self.secret_triage = Some(triage);
        self
    }

    /// Report the finding at `low` severity.
    ///
    /// Used by the triage features: a finding that is true of the text but
    /// irrelevant to the risk — a credential-shaped example in a
    /// documentation file, a synthetic value in a test — should not compete
    /// with a real signal. A finding that is already at `low` or `info`
    /// keeps its severity, so the operation never raises a severity.
    pub fn downgrade_to_low(&mut self) {
        let Some(severity) = Severity::parse(&self.severity) else {
            // A severity a future producer stores outside the enum is left
            // alone: downgrading an unknown label could hide a finding
            // whose weight nobody can reason about.
            return;
        };
        if severity.weight() > Severity::Low.weight() {
            self.severity = Severity::Low.to_string();
        }
    }

    /// Record `tag` once, keeping the first occurrence.
    ///
    /// Tags come from several sources — the pattern, a path class, a
    /// synthetic annotation — and the same tag may be contributed twice.
    pub fn add_tag(&mut self, tag: impl Into<String>) {
        let tag = tag.into();
        if !self.tags.contains(&tag) {
            self.tags.push(tag);
        }
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] {} at {}:{}:{}",
            self.severity,
            self.pattern,
            self.location.file,
            self.location.line,
            self.location.column
        )
    }
}

/// Version of the inspection ledger schema emitted by Aegis.
pub const INSPECTION_LEDGER_SCHEMA_VERSION: u16 = 1;

/// Status of one inspected unit or analyzer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InspectionStatus {
    /// The unit was registered but analysis has not run yet.
    Discovered,
    /// Analysis completed and findings were collected from the unit.
    Analyzed,
    /// Analysis was deliberately not attempted, usually a policy limit such
    /// as `file_size_limit`; the reason names it.
    Skipped,
    /// The unit is out of scope, so it never counts against coverage —
    /// ignore rules and other path exclusions land here.
    Excluded,
    /// The unit exists but Aegis has no analyzer for it, for example a
    /// binary file or an unrecognized language.
    Unsupported,
    /// Analysis was attempted and did not complete, such as an unreadable
    /// file, a walk error, or a parser reporting a syntax error.
    Failed,
    /// The unit was analyzed but its findings were withheld by an approved
    /// suppression; it still counts as covered.
    Suppressed,
}

/// Bounded inspection record for one file, source, or analyzer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InspectionUnit {
    /// Identifier of the inspected unit: a file path, a path with a
    /// sub-analyzer suffix such as `src/main.rs#ast`, or a synthetic id for
    /// walk errors.
    pub unit_id: String,
    /// Outcome recorded for the unit.
    pub status: InspectionStatus,
    /// Whether the unit had to be inspected for the scan to be trustworthy.
    /// Only required units gate [`InspectionLedger::allows_safe`].
    pub required: bool,
    /// Human-readable explanation for a non-`Analyzed` status, such as
    /// `"file_size_limit"` or `"binary_file"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Explicit accounting of what a scan did and did not inspect.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InspectionLedger {
    /// Ledger schema version, matching
    /// [`INSPECTION_LEDGER_SCHEMA_VERSION`] for ledgers built by Aegis.
    pub schema_version: u16,
    /// One record per inspected unit, in the order the scanner encountered
    /// them.
    pub units: Vec<InspectionUnit>,
}

impl Default for InspectionLedger {
    fn default() -> Self {
        Self {
            schema_version: INSPECTION_LEDGER_SCHEMA_VERSION,
            units: Vec::new(),
        }
    }
}

impl InspectionLedger {
    /// Append one unit to the ledger, keeping the order units were seen in.
    ///
    /// Any existing record with the same `unit_id` is left untouched, so a
    /// unit analyzed in more than one pass appears once per pass.
    pub fn record(
        &mut self,
        unit_id: impl Into<String>,
        status: InspectionStatus,
        required: bool,
        reason: Option<String>,
    ) {
        self.units.push(InspectionUnit {
            unit_id: unit_id.into(),
            status,
            required,
            reason,
        });
    }

    /// A scan cannot be considered safe without at least one inspected unit.
    #[must_use]
    pub fn allows_safe(&self) -> bool {
        !self.units.is_empty()
            && self.units.iter().all(|unit| {
                !unit.required
                    || matches!(
                        unit.status,
                        InspectionStatus::Analyzed | InspectionStatus::Suppressed
                    )
            })
    }

    /// Append every unit from `other` onto this ledger without deduplicating
    /// or rewriting `schema_version`, so a merged scan reports the union of
    /// both coverage records.
    pub fn merge(&mut self, other: &Self) {
        self.units.extend(other.units.iter().cloned());
    }
}

/// Statistics about a scan
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanStats {
    /// Number of files scanned
    pub files_scanned: usize,
    /// Number of files skipped
    pub files_skipped: usize,
    /// Number of files that could not be inspected
    #[serde(default)]
    pub files_failed: usize,
    /// Total bytes scanned
    pub bytes_scanned: u64,
    /// Number of findings
    pub finding_count: usize,
    /// Findings held back by inline `aegis:ignore` directives
    #[serde(default)]
    pub suppressed_count: u64,
    /// Findings filtered by exact fingerprint matches in a baseline.
    #[serde(default)]
    pub baseline_suppressed_count: u64,
    /// Number of patterns matched
    pub patterns_matched: usize,
    /// Time spent scanning (milliseconds)
    pub scan_time_ms: u64,
    /// Time spent on I/O (milliseconds)
    pub io_time_ms: u64,
    /// Worker threads that took part in the scan: one for single-unit
    /// scans, the scan-pool width (capped by the work available) for
    /// directory walks. Aggregated as a maximum, never a sum.
    pub workers_used: usize,
    /// Files by extension
    pub files_by_extension: std::collections::HashMap<String, usize>,
    /// Findings by severity
    pub findings_by_severity: std::collections::HashMap<String, usize>,
    /// Findings by category
    pub findings_by_category: std::collections::HashMap<String, usize>,
    /// Inspection completeness ledger
    #[serde(default)]
    pub inspection_ledger: InspectionLedger,
    /// Clone pairs detected during the scan, populated only when clone
    /// detection is enabled ([`crate::scanner::ScanOptions::detect_clones`]).
    /// Clones are a separate output channel, not findings: they never affect
    /// the finding list, risk score, exit code, or SARIF output. Absent from
    /// serialized JSON when empty so default scans round-trip unchanged.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub clones: Vec<crate::clone::CloneReport>,
}

impl ScanStats {
    /// Create new empty stats
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Build coverage stats for an in-memory content scan.
    pub fn for_content(unit_id: impl Into<String>, bytes: usize) -> Self {
        let mut stats = Self {
            files_scanned: 1,
            bytes_scanned: bytes as u64,
            workers_used: 1,
            ..Default::default()
        };
        stats
            .inspection_ledger
            .record(unit_id, InspectionStatus::Analyzed, true, None);
        stats
    }

    /// Build coverage stats for an environment scan.
    #[must_use]
    pub fn for_environment() -> Self {
        Self::for_content("environment", 0)
    }

    /// Add a finding to the stats
    pub fn add_finding(&mut self, finding: &Finding) {
        self.finding_count += 1;
        *self
            .findings_by_severity
            .entry(finding.severity.clone())
            .or_insert(0) += 1;
        *self
            .findings_by_category
            .entry(finding.category.clone())
            .or_insert(0) += 1;
    }

    /// Merge another stats into this one
    pub fn merge(&mut self, other: &ScanStats) {
        self.files_scanned += other.files_scanned;
        self.files_skipped += other.files_skipped;
        self.files_failed += other.files_failed;
        self.bytes_scanned += other.bytes_scanned;
        self.finding_count += other.finding_count;
        self.suppressed_count += other.suppressed_count;
        self.baseline_suppressed_count += other.baseline_suppressed_count;
        self.patterns_matched += other.patterns_matched;
        self.scan_time_ms += other.scan_time_ms;
        self.io_time_ms += other.io_time_ms;
        // Workers overlap across partial scans, so the aggregate is the
        // widest pool any part ran on, not a sum.
        self.workers_used = self.workers_used.max(other.workers_used);

        for (ext, count) in &other.files_by_extension {
            *self.files_by_extension.entry(ext.clone()).or_insert(0) += count;
        }

        for (sev, count) in &other.findings_by_severity {
            *self.findings_by_severity.entry(sev.clone()).or_insert(0) += count;
        }

        for (cat, count) in &other.findings_by_category {
            *self.findings_by_category.entry(cat.clone()).or_insert(0) += count;
        }

        self.inspection_ledger.merge(&other.inspection_ledger);
        self.clones.extend(other.clones.iter().cloned());
    }

    /// Merge a consumed scan result without cloning its per-file ledger or
    /// map keys. Directory scans use this path to avoid allocating a second
    /// copy of every inspected path when a batch is folded into totals.
    pub(crate) fn merge_owned(&mut self, mut other: Self) {
        self.files_scanned += other.files_scanned;
        self.files_skipped += other.files_skipped;
        self.files_failed += other.files_failed;
        self.bytes_scanned += other.bytes_scanned;
        self.finding_count += other.finding_count;
        self.suppressed_count += other.suppressed_count;
        self.baseline_suppressed_count += other.baseline_suppressed_count;
        self.patterns_matched += other.patterns_matched;
        self.scan_time_ms += other.scan_time_ms;
        self.io_time_ms += other.io_time_ms;
        self.workers_used = self.workers_used.max(other.workers_used);

        for (extension, count) in std::mem::take(&mut other.files_by_extension) {
            *self.files_by_extension.entry(extension).or_insert(0) += count;
        }
        for (severity, count) in std::mem::take(&mut other.findings_by_severity) {
            *self.findings_by_severity.entry(severity).or_insert(0) += count;
        }
        for (category, count) in std::mem::take(&mut other.findings_by_category) {
            *self.findings_by_category.entry(category).or_insert(0) += count;
        }

        self.inspection_ledger
            .units
            .append(&mut other.inspection_ledger.units);
        self.clones.append(&mut other.clones);
    }

    /// Calculate files per second
    #[must_use]
    pub fn files_per_second(&self) -> f64 {
        if self.scan_time_ms == 0 {
            return 0.0;
        }
        self.files_scanned as f64 / (self.scan_time_ms as f64 / 1000.0)
    }

    /// Calculate MB per second
    #[must_use]
    pub fn mb_per_second(&self) -> f64 {
        if self.scan_time_ms == 0 {
            return 0.0;
        }
        (self.bytes_scanned as f64 / (1024.0 * 1024.0)) / (self.scan_time_ms as f64 / 1000.0)
    }
}

impl fmt::Display for ScanStats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "Scan Statistics:")?;
        writeln!(f, "  Files scanned: {}", self.files_scanned)?;
        writeln!(f, "  Files skipped: {}", self.files_skipped)?;
        writeln!(f, "  Files failed: {}", self.files_failed)?;
        writeln!(
            f,
            "  Bytes scanned: {:.2} MB",
            self.bytes_scanned as f64 / (1024.0 * 1024.0)
        )?;
        writeln!(f, "  Findings: {}", self.finding_count)?;
        writeln!(f, "  Inline-suppressed findings: {}", self.suppressed_count)?;
        writeln!(
            f,
            "  Baseline-suppressed findings: {}",
            self.baseline_suppressed_count
        )?;
        writeln!(f, "  Scan time: {:.2}s", self.scan_time_ms as f64 / 1000.0)?;
        writeln!(
            f,
            "  Throughput: {:.2} files/s, {:.2} MB/s",
            self.files_per_second(),
            self.mb_per_second()
        )?;
        Ok(())
    }
}

/// Generate a simple UUID v4
fn uuid_v4() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!("{timestamp:032x}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_location() {
        let loc = Location::new("test.rs", 10, 5, "let x = 1;");
        assert_eq!(loc.file, "test.rs");
        assert_eq!(loc.line, 10);
        assert_eq!(loc.column, 5);
    }

    #[test]
    fn test_location_display() {
        let loc = Location::new("test.rs", 10, 5, "let x = 1;");
        let display = format!("{loc}");
        assert_eq!(display, "test.rs:10:5");
    }

    #[test]
    fn test_finding_creation() {
        let loc = Location::new("test.rs", 1, 0, "secret = 'abc'"); // aegis:ignore:hardcoded-password,password-field
        let finding = Finding::new(
            "hardcoded-secret",
            "secrets",
            "high",
            "high",
            loc,
            "abc",
            "Hardcoded secret detected",
        );

        assert_eq!(finding.pattern, "hardcoded-secret");
        assert_eq!(finding.severity, "high");
        assert_eq!(finding.category, "secrets");
    }

    #[test]
    fn test_finding_display() {
        let loc = Location::new("test.rs", 10, 5, "secret = 'abc'"); // aegis:ignore:hardcoded-password,password-field
        let finding = Finding::new(
            "hardcoded-secret",
            "secrets",
            "high",
            "high",
            loc,
            "abc",
            "Hardcoded secret detected",
        );

        let display = format!("{finding}");
        assert!(display.contains("high"));
        assert!(display.contains("hardcoded-secret"));
        assert!(display.contains("test.rs:10:5"));
    }

    #[test]
    fn test_finding_with_options() {
        let loc = Location::new("test.rs", 1, 0, "secret = 'abc'"); // aegis:ignore:hardcoded-password,password-field
        let finding = Finding::new(
            "hardcoded-secret",
            "secrets",
            "high",
            "high",
            loc,
            "abc",
            "Hardcoded secret detected",
        )
        .with_reference("https://example.com")
        .with_tags(vec!["security".to_string(), "secret".to_string()])
        .with_kind(FindingKind::Entropy);

        assert_eq!(finding.reference, Some("https://example.com".to_string()));
        assert_eq!(finding.tags, vec!["security", "secret"]);
        assert_eq!(finding.kind, FindingKind::Entropy);
    }

    #[test]
    fn test_finding_kind_display() {
        assert_eq!(format!("{}", FindingKind::Pattern), "pattern");
        assert_eq!(format!("{}", FindingKind::Ast), "ast");
        assert_eq!(format!("{}", FindingKind::Clone), "clone");
        assert_eq!(format!("{}", FindingKind::Cfg), "cfg");
        assert_eq!(format!("{}", FindingKind::Entropy), "entropy");
        assert_eq!(format!("{}", FindingKind::Taint), "taint");
        assert_eq!(format!("{}", FindingKind::Statistical), "statistical");
        assert_eq!(format!("{}", FindingKind::Structural), "structural");
    }

    #[test]
    fn test_finding_kind_default() {
        let kind = FindingKind::default();
        assert_eq!(kind, FindingKind::Pattern);
    }

    #[test]
    fn test_scan_stats() {
        let mut stats = ScanStats::new();
        stats.files_scanned = 100;
        stats.bytes_scanned = 1024 * 1024;
        stats.scan_time_ms = 1000;

        assert!((stats.files_per_second() - 100.0).abs() < 0.01);
        assert!((stats.mb_per_second() - 1.0).abs() < 0.01);
    }

    #[test]
    fn test_stats_merge() {
        let mut stats1 = ScanStats::new();
        stats1.files_scanned = 10;
        stats1.finding_count = 5;

        let mut stats2 = ScanStats::new();
        stats2.files_scanned = 5;
        stats2.finding_count = 3;

        stats1.merge(&stats2);

        assert_eq!(stats1.files_scanned, 15);
        assert_eq!(stats1.finding_count, 8);

        let mut owned_stats = ScanStats::new();
        owned_stats.files_scanned = 2;
        let mut additional_stats = ScanStats::new();
        additional_stats.files_scanned = 3;
        additional_stats
            .files_by_extension
            .insert("txt".to_string(), 3);
        additional_stats.inspection_ledger.record(
            "example.txt",
            InspectionStatus::Analyzed,
            true,
            None,
        );
        owned_stats.merge_owned(additional_stats);

        assert_eq!(owned_stats.files_scanned, 5);
        assert_eq!(owned_stats.files_by_extension.get("txt"), Some(&3));
        assert_eq!(owned_stats.inspection_ledger.units.len(), 1);
    }

    #[test]
    fn test_stats_merge_with_extensions() {
        let mut stats1 = ScanStats::new();
        stats1.files_by_extension.insert("rs".to_string(), 5);
        stats1.findings_by_severity.insert("high".to_string(), 2);
        stats1.findings_by_category.insert("secrets".to_string(), 3);

        let mut stats2 = ScanStats::new();
        stats2.files_by_extension.insert("rs".to_string(), 3);
        stats2.files_by_extension.insert("py".to_string(), 2);
        stats2.findings_by_severity.insert("high".to_string(), 1);
        stats2.findings_by_severity.insert("medium".to_string(), 4);
        stats2.findings_by_category.insert("secrets".to_string(), 2);
        stats2.findings_by_category.insert("pii".to_string(), 1);

        stats1.merge(&stats2);

        assert_eq!(stats1.files_by_extension.get("rs"), Some(&8));
        assert_eq!(stats1.files_by_extension.get("py"), Some(&2));
        assert_eq!(stats1.findings_by_severity.get("high"), Some(&3));
        assert_eq!(stats1.findings_by_severity.get("medium"), Some(&4));
        assert_eq!(stats1.findings_by_category.get("secrets"), Some(&5));
        assert_eq!(stats1.findings_by_category.get("pii"), Some(&1));
    }

    #[test]
    fn test_stats_zero_scan_time() {
        let stats = ScanStats::new();
        assert!(stats.files_per_second().abs() < f64::EPSILON);
        assert!(stats.mb_per_second().abs() < f64::EPSILON);
    }

    #[test]
    fn test_stats_display() {
        let mut stats = ScanStats::new();
        stats.files_scanned = 10;
        stats.files_skipped = 2;
        stats.bytes_scanned = 1024 * 1024;
        stats.finding_count = 5;
        stats.scan_time_ms = 1000;

        let display = format!("{stats}");
        assert!(display.contains("Files scanned: 10"));
        assert!(display.contains("Files skipped: 2"));
        assert!(display.contains("Findings: 5"));
        assert!(display.contains("Throughput:"));
        assert!(display.contains("files/s"));
        assert!(display.contains("MB/s"));
    }

    #[test]
    fn test_finding_fingerprint() {
        let loc = Location::new("test.rs", 1, 0, "secret = 'abc'"); // aegis:ignore:hardcoded-password,password-field
        let finding = Finding::new(
            "hardcoded-secret",
            "secrets",
            "high",
            "high",
            loc,
            "abc",
            "Hardcoded secret detected",
        );

        // Fingerprints retain matching behavior without exposing the content.
        assert_ne!(finding.fingerprint, "");
        assert!(finding.fingerprint.contains("hardcoded-secret"));
        assert!(!finding.fingerprint.contains("abc"));
        assert!(finding.stable_id.starts_with("aegis-"));
    }

    #[test]
    fn test_finding_public_serialization_redacts_source_and_match() {
        let secret = "TOP-SECRET-FIXTURE-VALUE"; // aegis:ignore:hardcoded-password,hardcoded-tf-secrets,password-field,rust-hardcoded-secret
        let finding = Finding::new(
            "hardcoded-secret",
            "secrets",
            "high",
            "high",
            Location::new("config.toml", 4, 2, format!("token = '{secret}'")), // aegis:ignore:rust-hardcoded-secret
            secret,
            "Hardcoded secret detected",
        );

        let json = serde_json::to_string(&finding).unwrap();
        assert!(!json.contains(secret));
        assert!(!json.contains("matched_content"));
        assert!(!json.contains("\"content\""));
        assert!(json.contains(&finding.stable_id));
    }

    #[test]
    fn test_finding_stable_id_correlates_across_scans() {
        let make = || {
            Finding::new(
                "rule",
                "secrets",
                "high",
                "high",
                Location::new("src/lib.rs", 7, 3, "token = value"),
                "value",
                "description",
            )
        };
        let first = make();
        let second = make();

        assert_eq!(first.stable_id, second.stable_id);
        assert_ne!(first.id, second.id);
    }

    #[test]
    fn test_finding_stable_id_changes_with_location() {
        let first = Finding::new(
            "rule",
            "secrets",
            "high",
            "high",
            Location::new("src/lib.rs", 7, 3, "token = value"),
            "value",
            "description",
        );
        let second = Finding::new(
            "rule",
            "secrets",
            "high",
            "high",
            Location::new("src/lib.rs", 8, 3, "token = value"),
            "value",
            "description",
        );

        assert_ne!(first.stable_id, second.stable_id);
    }

    #[test]
    fn test_location_serialize_deserialize() {
        let loc = Location::new("test.rs", 10, 5, "let x = 1;");
        let json = serde_json::to_string(&loc).unwrap();
        let deserialized: Location = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized.file, loc.file);
        assert_eq!(deserialized.line, loc.line);
        assert_eq!(deserialized.column, loc.column);
    }

    #[test]
    fn test_finding_serialize_deserialize() {
        let loc = Location::new("test.rs", 1, 0, "secret = 'abc'"); // aegis:ignore:hardcoded-password,password-field
        let finding = Finding::new(
            "hardcoded-secret",
            "secrets",
            "high",
            "high",
            loc,
            "abc",
            "Hardcoded secret detected",
        );

        let json = serde_json::to_string(&finding).unwrap();
        let deserialized: Finding = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized.pattern, finding.pattern);
        assert_eq!(deserialized.severity, finding.severity);
    }

    #[test]
    fn test_stats_serialize_deserialize() {
        let mut stats = ScanStats::new();
        stats.files_scanned = 100;
        stats.bytes_scanned = 1024 * 1024;
        stats.scan_time_ms = 1000;
        stats.findings_by_severity.insert("high".to_string(), 5);

        let json = serde_json::to_string(&stats).unwrap();
        let deserialized: ScanStats = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized.files_scanned, 100);
        assert_eq!(deserialized.findings_by_severity.get("high"), Some(&5));

        let mut legacy: serde_json::Value = serde_json::from_str(&json).unwrap();
        legacy.as_object_mut().unwrap().remove("inspection_ledger");
        let legacy_stats: ScanStats = serde_json::from_value(legacy).unwrap();
        assert!(legacy_stats.inspection_ledger.units.is_empty());
        assert_eq!(
            legacy_stats.inspection_ledger.schema_version,
            INSPECTION_LEDGER_SCHEMA_VERSION
        );
    }

    #[test]
    fn test_inspection_ledger_requires_analyzed_work() {
        let mut ledger = InspectionLedger::default();
        assert!(!ledger.allows_safe());

        ledger.record("src/main.rs", InspectionStatus::Analyzed, true, None);
        assert!(ledger.allows_safe());
    }

    #[test]
    fn test_inspection_ledger_rejects_required_skips() {
        let mut ledger = InspectionLedger::default();
        ledger.record(
            "large.bin",
            InspectionStatus::Skipped,
            true,
            Some("file_size_limit".to_string()),
        );
        assert!(!ledger.allows_safe());
    }

    #[test]
    fn test_inspection_ledger_allows_optional_exclusions() {
        let mut ledger = InspectionLedger::default();
        ledger.record(
            "vendor/generated.rs",
            InspectionStatus::Excluded,
            false,
            Some("ignore_rule".to_string()),
        );
        ledger.record("src/lib.rs", InspectionStatus::Analyzed, true, None);
        assert!(ledger.allows_safe());
    }
}
