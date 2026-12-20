//! Output formatting

use crate::OutputFormat;
use aegis_core::{BaselineMetadata, Finding, RiskScore, ScanStats};

/// Buffered report writer: renders a scan into the format chosen at
/// construction, accumulating the document in memory so callers can print,
/// redirect, or parse it later through `Display`. Its [`std::fmt::Write`]
/// impl appends to the same buffer.
pub struct Output {
    format: OutputFormat,
    quiet: bool,
    buffer: String,
}

impl std::fmt::Write for Output {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        self.buffer.write_str(s)
    }
}

impl Output {
    /// Create an empty buffer that renders `format`; `quiet` drops the
    /// human header, risk summary, and stats footer so only findings remain.
    #[must_use]
    pub fn new(format: OutputFormat, quiet: bool) -> Self {
        Self {
            format,
            quiet,
            buffer: String::new(),
        }
    }

    /// Render `findings` plus `stats` and `risk` into the output buffer in
    /// the configured format.
    ///
    /// # Errors
    ///
    /// Returns [`std::fmt::Error`] when the JSON or SARIF document cannot be
    /// serialized; writing to the in-memory buffer itself cannot fail.
    pub fn write_findings(
        &mut self,
        findings: &[Finding],
        stats: &ScanStats,
        risk: &RiskScore,
    ) -> Result<(), std::fmt::Error> {
        match self.format {
            OutputFormat::Human => self.write_human(findings, stats, risk),
            OutputFormat::Json => self.write_json(findings, stats, risk),
            OutputFormat::Sarif => self.write_sarif(findings, stats, risk),
            OutputFormat::Junit => self.write_junit(findings, stats),
        }
    }

    fn write_human(
        &mut self,
        findings: &[Finding],
        stats: &ScanStats,
        risk: &RiskScore,
    ) -> Result<(), std::fmt::Error> {
        use std::fmt::Write;

        if !self.quiet {
            writeln!(self, "Aegis Security Scan")?;
            writeln!(self, "==================")?;
            writeln!(self, "{risk}")?;
            writeln!(self)?;
        }

        if findings.is_empty() && stats.clones.is_empty() {
            if !self.quiet {
                writeln!(self, "No findings detected.")?;
            }
            return Ok(());
        }

        if findings.is_empty() {
            if !self.quiet {
                writeln!(self, "No findings detected.")?;
            }
        } else {
            for finding in findings {
                let severity_color = match finding.severity.as_str() {
                    "critical" => "\x1b[31m", // Red
                    "high" => "\x1b[33m",     // Yellow
                    "medium" => "\x1b[35m",   // Magenta
                    "low" => "\x1b[36m",      // Cyan
                    _ => "\x1b[0m",           // Reset
                };
                let reset = "\x1b[0m";

                writeln!(
                    self,
                    "{}[{}]{} {} at {}:{}:{}",
                    severity_color,
                    finding.severity.to_uppercase(),
                    reset,
                    finding.pattern,
                    finding.location.file,
                    finding.location.line,
                    finding.location.column
                )?;
                writeln!(self, "  {}", finding.description)?;
                // The tags say why a finding was reported the way it was:
                // a path class, a synthetic annotation, or both.
                if !finding.tags.is_empty() {
                    writeln!(self, "  tags: {}", finding.tags.join(", "))?;
                }
                // A secret-shaped value carries a triage verdict, so a
                // reader can see whether the hit looks like a live
                // credential or a published example.
                if let Some(triage) = &finding.secret_triage {
                    writeln!(
                        self,
                        "  secret triage: {} ({} confidence)",
                        triage.outcome, triage.confidence
                    )?;
                    for reason in &triage.reasons {
                        writeln!(self, "    - {reason}")?;
                    }
                }
            }
        }

        // Clone pairs are a separate output channel, not findings: they are
        // reported after them and never influence the exit code. Like the
        // finding lines, they survive `--quiet` (which drops only the header
        // and stats blocks).
        if !stats.clones.is_empty() {
            writeln!(self)?;
            writeln!(self, "Code clones ({}):", stats.clones.len())?;
            for clone in &stats.clones {
                let pair = match (clone.locations.first(), clone.locations.get(1)) {
                    (Some(first), Some(second)) => format!(
                        "{}:{}-{} <-> {}:{}-{}",
                        first.file,
                        first.start_line,
                        first.end_line,
                        second.file,
                        second.start_line,
                        second.end_line
                    ),
                    // Unreachable from the detector, which always emits
                    // exactly two locations; rendered defensively rather
                    // than trusted.
                    _ => "incomplete clone pair".to_string(),
                };
                writeln!(
                    self,
                    "[{}] Code clone at {} (similarity {:.2}, {} tokens)",
                    clone.kind, pair, clone.similarity, clone.token_count
                )?;
                writeln!(self, "  {}", clone.description)?;
            }
        }

        if !self.quiet {
            writeln!(self)?;
            writeln!(self, "{stats}")?;
        }

        Ok(())
    }

    fn write_json(
        &mut self,
        findings: &[Finding],
        stats: &ScanStats,
        _risk: &RiskScore,
    ) -> Result<(), std::fmt::Error> {
        use std::fmt::Write;

        #[derive(serde::Serialize)]
        struct JsonOutput<'a> {
            findings: &'a [Finding],
            stats: &'a ScanStats,
            baseline_metadata: BaselineMetadata,
        }

        let output = JsonOutput {
            findings,
            stats,
            baseline_metadata: BaselineMetadata::current(),
        };
        let json = serde_json::to_string_pretty(&output).map_err(|_| std::fmt::Error)?;
        writeln!(self.buffer, "{json}")?;
        Ok(())
    }

    /// JUnit XML: one `<testsuite>` per scanned file, one failed
    /// `<testcase>` per finding. CI platforms (GitHub Actions, GitLab,
    /// Jenkins) ingest this natively and render the scan in their tests
    /// tab, so a regression shows up as a red test with the rule name and
    /// location — no custom dashboard required.
    ///
    /// Secrets never appear: findings are rendered through their rule
    /// name, description, and location only, mirroring the JSON render's
    /// `skip`ped matched-content field.
    fn write_junit(
        &mut self,
        findings: &[Finding],
        stats: &ScanStats,
    ) -> Result<(), std::fmt::Error> {
        use std::collections::BTreeMap;
        use std::fmt::Write as _;

        // Group by file; BTreeMap keeps suites in a stable, diff-friendly order.
        let mut by_file: BTreeMap<&str, Vec<&Finding>> = BTreeMap::new();
        for finding in findings {
            by_file
                .entry(finding.location.file.as_str())
                .or_default()
                .push(finding);
        }

        let files_scanned = stats.files_scanned.max(by_file.len());
        let clean_file_count = files_scanned.saturating_sub(by_file.len());
        // Findings are individual testcases. A passing testcase summarizes
        // clean files because ScanStats does not retain their paths.
        let testcase_count = findings.len() + usize::from(clean_file_count > 0);
        writeln!(self, r#"<?xml version="1.0" encoding="UTF-8"?>"#)?;
        writeln!(
            self,
            r#"<testsuites name="Aegis Security Scan" tests="{}" failures="{}">"#,
            testcase_count,
            findings.len()
        )?;

        for (file, file_findings) in &by_file {
            writeln!(
                self,
                r#"  <testsuite name="{}" tests="{}" failures="{}">"#,
                xml_escape(file),
                file_findings.len(),
                file_findings.len()
            )?;
            for finding in file_findings {
                writeln!(
                    self,
                    r#"    <testcase name="{}" classname="{}">"#,
                    xml_escape(&finding.pattern),
                    xml_escape(&finding.category)
                )?;
                writeln!(
                    self,
                    r#"      <failure message="{} ({}:{})" type="{}">{} at {}:{}</failure>"#,
                    xml_escape(&finding.description),
                    xml_escape(file),
                    finding.location.line,
                    xml_escape(&finding.severity),
                    xml_escape(&finding.pattern),
                    xml_escape(file),
                    finding.location.line,
                )?;
                writeln!(self, "    </testcase>")?;
            }
            writeln!(self, "  </testsuite>")?;
        }
        // Files scanned but clean: a single synthetic suite keeps the
        // totals honest when every file passed.
        if clean_file_count > 0 {
            writeln!(
                self,
                r#"  <testsuite name="clean files" tests="1" failures="0">"#
            )?;
            writeln!(
                self,
                r#"    <testcase name="{clean_file_count} files with no findings" classname="aegis"/>"#
            )?;
            writeln!(self, "  </testsuite>")?;
        }
        writeln!(self, "</testsuites>")?;
        Ok(())
    }

    fn write_sarif(
        &mut self,
        findings: &[Finding],
        stats: &ScanStats,
        _risk: &RiskScore,
    ) -> Result<(), std::fmt::Error> {
        use std::fmt::Write;

        #[derive(serde::Serialize)]
        struct SarifOutput {
            version: String,
            runs: Vec<SarifRun>,
        }

        #[derive(serde::Serialize)]
        struct SarifRun {
            tool: SarifTool,
            results: Vec<SarifResult>,
            properties: SarifRunProperties,
        }

        #[derive(serde::Serialize)]
        struct SarifRunProperties {
            #[serde(rename = "inspectionLedger")]
            inspection_ledger: aegis_core::finding::InspectionLedger,
        }

        #[derive(serde::Serialize)]
        struct SarifTool {
            driver: SarifDriver,
        }

        #[derive(serde::Serialize)]
        struct SarifDriver {
            name: String,
            version: String,
            rules: Vec<SarifRule>,
        }

        #[derive(serde::Serialize)]
        struct SarifRule {
            id: String,
            name: String,
        }

        #[derive(serde::Serialize)]
        struct SarifResult {
            #[serde(rename = "ruleId")]
            rule_id: String,
            level: String,
            message: SarifMessage,
            locations: Vec<SarifLocation>,
            #[serde(skip_serializing_if = "Option::is_none")]
            properties: Option<SarifResultProperties>,
        }

        /// The classification and triage evidence for one result.
        ///
        /// The property bag is omitted entirely when a result carries
        /// neither, so an ordinary scan keeps the SARIF shape it had.
        #[derive(serde::Serialize)]
        struct SarifResultProperties {
            #[serde(skip_serializing_if = "Vec::is_empty")]
            tags: Vec<String>,
            #[serde(rename = "secretTriage", skip_serializing_if = "Option::is_none")]
            secret_triage: Option<SarifTriage>,
        }

        #[derive(serde::Serialize)]
        struct SarifTriage {
            outcome: String,
            confidence: String,
            reasons: Vec<String>,
        }

        #[derive(serde::Serialize)]
        struct SarifMessage {
            text: String,
        }

        #[derive(serde::Serialize)]
        struct SarifLocation {
            #[serde(rename = "physicalLocation")]
            physical_location: SarifPhysicalLocation,
        }

        #[derive(serde::Serialize)]
        struct SarifPhysicalLocation {
            #[serde(rename = "artifactLocation")]
            artifact_location: SarifArtifactLocation,
            region: SarifRegion,
        }

        #[derive(serde::Serialize)]
        struct SarifArtifactLocation {
            uri: String,
        }

        #[derive(serde::Serialize)]
        struct SarifRegion {
            #[serde(rename = "startLine")]
            start_line: usize,
            #[serde(rename = "startColumn")]
            start_column: usize,
        }

        // The property bag is only worth carrying when the result says
        // something the level does not: why it was classified, and how a
        // secret-shaped value was triaged.
        fn sarif_result_properties(finding: &Finding) -> Option<SarifResultProperties> {
            let triage = finding.secret_triage.as_ref().map(|triage| SarifTriage {
                outcome: triage.outcome.as_str().to_string(),
                confidence: triage.confidence.clone(),
                reasons: triage.reasons.clone(),
            });
            if finding.tags.is_empty() && triage.is_none() {
                return None;
            }
            Some(SarifResultProperties {
                tags: finding.tags.clone(),
                secret_triage: triage,
            })
        }

        // Build unique rules
        let mut rules_map: std::collections::HashMap<String, &Finding> =
            std::collections::HashMap::new();
        for f in findings {
            rules_map.entry(f.stable_id.clone()).or_insert(f);
        }

        let rules: Vec<SarifRule> = rules_map
            .values()
            .map(|f| SarifRule {
                id: f.stable_id.clone(),
                name: f.pattern.clone(),
            })
            .collect();

        let results: Vec<SarifResult> = findings
            .iter()
            .map(|f| SarifResult {
                rule_id: f.stable_id.clone(),
                level: severity_to_sarif_level(&f.severity),
                message: SarifMessage {
                    text: f.description.clone(),
                },
                locations: vec![SarifLocation {
                    physical_location: SarifPhysicalLocation {
                        artifact_location: SarifArtifactLocation {
                            uri: f.location.file.clone(),
                        },
                        region: SarifRegion {
                            start_line: f.location.line.max(1),
                            start_column: f.location.column.max(1),
                        },
                    },
                }],
                properties: sarif_result_properties(f),
            })
            .collect();

        let output = SarifOutput {
            version: "2.1.0".to_string(),
            runs: vec![SarifRun {
                tool: SarifTool {
                    driver: SarifDriver {
                        name: "Aegis".to_string(),
                        version: env!("CARGO_PKG_VERSION").to_string(),
                        rules,
                    },
                },
                results,
                properties: SarifRunProperties {
                    inspection_ledger: stats.inspection_ledger.clone(),
                },
            }],
        };

        let json = serde_json::to_string_pretty(&output).map_err(|_| std::fmt::Error)?;
        writeln!(self.buffer, "{json}")?;
        Ok(())
    }
}

impl std::fmt::Display for Output {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.buffer)
    }
}

pub(crate) fn severity_to_sarif_level(severity: &str) -> String {
    match severity {
        "critical" | "high" => "error".to_string(),
        "medium" => "warning".to_string(),
        "low" | "info" => "note".to_string(),
        _ => "none".to_string(),
    }
}

/// Escape XML reserved characters for attribute and text content.
///
/// Findings and paths carry operator-controlled strings (file names, rule
/// descriptions); an unescaped `<` or `&` would produce a document CI
/// parsers reject — or worse, silently mis-parse.
fn xml_escape(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        let valid_xml_char = matches!(ch, '\t' | '\n' | '\r')
            || ('\u{20}'..='\u{d7ff}').contains(&ch)
            || ('\u{e000}'..='\u{fffd}').contains(&ch)
            || ('\u{10000}'..='\u{10ffff}').contains(&ch);
        if !valid_xml_char {
            continue;
        }
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&apos;"),
            _ => escaped.push(ch),
        }
    }
    escaped
}

#[cfg(test)]
pub(crate) fn truncate_string(s: &str, max_len: usize) -> String {
    if s.len() <= max_len {
        s.to_string()
    } else {
        // Truncate at character boundary to handle UTF-8 properly
        for (char_count, (byte_idx, _)) in s.char_indices().enumerate() {
            if char_count >= max_len {
                return format!("{}...", &s[..byte_idx]);
            }
        }
        s.to_string()
    }
}

/// Format patterns for listing (testable)
///
/// Enabled/disabled status comes from the persisted
/// [`PatternState`](crate::PatternState): a
/// pattern the user disabled with `aegis disable` is marked `[ ]` and
/// excluded by `--enabled`, while `--disabled` lists exactly the persisted
/// set (intersected with patterns this build ships).
#[must_use]
pub fn format_patterns(
    enabled: bool,
    disabled: bool,
    category: Option<&str>,
    state: &crate::pattern_state::PatternState,
) -> String {
    use std::fmt::Write as _;

    use aegis_core::Severity;

    let patterns = aegis_patterns::all_patterns();

    // Filter by category if specified
    let patterns: Vec<_> = match category {
        Some(cat) => patterns.into_iter().filter(|p| p.category == cat).collect(),
        None => patterns,
    };

    // Filter by persisted enabled/disabled status
    let patterns: Vec<_> = if enabled && !disabled {
        patterns
            .into_iter()
            .filter(|p| p.enabled && !state.is_disabled(&p.name))
            .collect()
    } else if disabled && !enabled {
        patterns
            .into_iter()
            .filter(|p| state.is_disabled(&p.name))
            .collect()
    } else {
        patterns
    };

    let mut output = String::new();
    // Writing into a `String` cannot fail, so the `Result` is discarded as in
    // the remediation formatter.
    let _ = writeln!(output, "Aegis Patterns");
    let _ = writeln!(output, "==============");
    let _ = writeln!(output, "Total: {} patterns", patterns.len());
    if let Some(cat) = category {
        let _ = writeln!(output, "Category: {cat}");
    }
    output.push('\n');

    for p in &patterns {
        let status = if state.is_disabled(&p.name) {
            "[ ]"
        } else {
            "[+]"
        };
        let severity_str = match Severity::parse(&p.severity) {
            Some(Severity::Critical) => "\x1b[31mCRITICAL\x1b[0m",
            Some(Severity::High) => "\x1b[33mHIGH\x1b[0m",
            Some(Severity::Medium) => "\x1b[35mMEDIUM\x1b[0m",
            Some(Severity::Low) => "\x1b[36mLOW\x1b[0m",
            Some(Severity::Info) => "\x1b[2mINFO\x1b[0m",
            None => &p.severity,
        };
        let _ = writeln!(
            output,
            "{} {:15} {:8} {}",
            status, p.name, severity_str, p.description
        );
    }

    output
}

/// List patterns as text, honoring the enabled/disabled/category filters.
///
/// # Errors
///
/// Never fails today; the result type is kept for consistency with the other
/// CLI command handlers.
pub fn list_patterns(
    enabled: bool,
    disabled: bool,
    category: Option<&str>,
    state: &crate::pattern_state::PatternState,
) -> Result<String, anyhow::Error> {
    Ok(format_patterns(enabled, disabled, category, state))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pattern_state::PatternState;
    use aegis_core::{Finding, Location, RiskScore, ScanStats};

    #[test]
    fn human_quiet_renders_nothing_for_an_empty_scan() {
        let mut output = Output::new(OutputFormat::Human, true);
        output
            .write_findings(&[], &make_test_stats(), &make_test_risk())
            .expect("human quiet renders");
        assert_eq!(output.to_string(), "");
    }

    #[test]
    fn human_renders_tags_and_secret_triage_verdict() {
        let mut finding = make_test_finding();
        finding.tags = vec!["docs".to_string(), "fixture".to_string()];
        finding.secret_triage = Some(aegis_core::secret_triage::SecretTriage {
            outcome: aegis_core::secret_triage::TriageOutcome::LikelyPlaceholder,
            confidence: "high".to_string(),
            reasons: vec!["placeholder marker matched".to_string()],
        });
        let mut output = Output::new(OutputFormat::Human, false);
        output
            .write_findings(&[finding], &make_test_stats(), &make_test_risk())
            .expect("human renders");
        let rendered = output.to_string();
        assert!(rendered.contains("tags: docs, fixture"), "{rendered}");
        assert!(rendered.contains("secret triage:"), "{rendered}");
        assert!(
            rendered.contains("placeholder marker matched"),
            "{rendered}"
        );
    }

    #[test]
    fn human_renders_clone_report_without_findings() {
        let mut stats = make_test_stats();
        stats.clones = vec![aegis_core::clone::CloneReport {
            kind: "type-1".to_string(),
            description: "exact clone".to_string(),
            similarity: 1.0,
            token_count: 42,
            // One location exercises the defensive incomplete-pair arm.
            locations: vec![aegis_core::clone::CloneLocationReport {
                file: "a.rs".to_string(),
                start_line: 1,
                end_line: 9,
            }],
        }];
        let mut output = Output::new(OutputFormat::Human, false);
        output
            .write_findings(&[], &stats, &make_test_risk())
            .expect("human renders clones");
        let rendered = output.to_string();
        assert!(rendered.contains("No findings detected."), "{rendered}");
        assert!(rendered.contains("Code clone"), "{rendered}");
        assert!(rendered.contains("incomplete clone pair"), "{rendered}");
    }

    #[test]
    fn junit_renders_wellformed_xml_with_failed_testcases() {
        let finding = make_test_finding();
        let stats = make_test_stats();
        let mut output = Output::new(OutputFormat::Junit, false);
        output
            .write_findings(&[finding], &stats, &make_test_risk())
            .expect("junit renders");

        let rendered = output.to_string();
        assert!(
            rendered.starts_with(r#"<?xml version="1.0""#),
            "got: {rendered}"
        );
        assert!(rendered.contains(r#"<failure message="Hardcoded secret detected (test.rs:10)""#));
        assert!(rendered.contains(r#"name="hardcoded-secret""#));
        assert!(rendered.contains(r#"<testsuites name="Aegis Security Scan""#));
    }

    #[test]
    fn junit_escapes_xml_reserved_characters() {
        let mut finding = make_test_finding();
        finding.description = String::from("Secret with <tag> & 'quotes'\u{1} here");
        let stats = make_test_stats();
        let mut output = Output::new(OutputFormat::Junit, false);
        output
            .write_findings(&[finding], &stats, &make_test_risk())
            .expect("junit renders");

        let rendered = output.to_string();
        assert!(
            rendered.contains("&lt;tag&gt; &amp; &apos;quotes&apos; here"),
            "got: {rendered}"
        );
        assert!(
            !rendered.contains("<tag>"),
            "raw markup must not survive escaping"
        );
        assert!(
            !rendered.contains('\u{1}'),
            "XML 1.0 control chars are invalid"
        );
    }

    #[test]
    fn junit_of_a_clean_scan_reports_a_passing_suite() {
        let stats = make_test_stats();
        let mut output = Output::new(OutputFormat::Junit, false);
        output
            .write_findings(&[], &stats, &make_test_risk())
            .expect("junit renders");

        let rendered = output.to_string();
        assert!(rendered.contains(r#"failures="0""#), "got: {rendered}");
        assert!(rendered.contains("clean files"));
        assert!(
            !rendered.contains("<failure"),
            "no failure nodes on a clean scan"
        );
    }

    #[test]
    fn junit_never_carries_matched_content_or_line_text() {
        let finding = make_test_finding();
        let stats = make_test_stats();
        let mut output = Output::new(OutputFormat::Junit, false);
        output
            .write_findings(&[finding], &stats, &make_test_risk())
            .expect("junit renders");
        let rendered = output.to_string();
        assert!(
            !rendered.contains("secret = 'abc'"), // aegis:ignore:hardcoded-password -- synthetic fixture
            "line text leaked: {rendered}"
        );
    }

    #[test]
    fn junit_aggregate_counts_match_rendered_testcases() {
        let first = make_test_finding();
        let mut second = make_test_finding();
        second.pattern = "another-rule".into();
        let mut stats = make_test_stats();
        stats.files_scanned = 3;
        let mut output = Output::new(OutputFormat::Junit, false);
        output
            .write_findings(&[first, second], &stats, &make_test_risk())
            .expect("junit renders");

        let rendered = output.to_string();
        assert!(
            rendered.contains(r#"<testsuites name="Aegis Security Scan" tests="3" failures="2">"#)
        );
        assert!(rendered.contains(r#"<testsuite name="clean files" tests="1" failures="0">"#));
        assert_eq!(rendered.matches("<testcase ").count(), 3);
    }

    fn test_state() -> PatternState {
        PatternState::default()
    }

    fn make_test_finding() -> Finding {
        Finding::new(
            "hardcoded-secret",
            "secrets",
            "high",
            "high",
            Location::new("test.rs", 10, 5, "secret = 'abc'"), // aegis:ignore:hardcoded-password,password-field
            "abc",
            "Hardcoded secret detected",
        )
    }

    fn make_test_stats() -> ScanStats {
        let mut stats = ScanStats::new();
        stats.files_scanned = 10;
        stats.bytes_scanned = 1024;
        stats.finding_count = 1;
        stats
    }

    fn make_test_risk() -> RiskScore {
        RiskScore::new(
            &[],
            &std::collections::HashMap::default(),
            &std::collections::HashMap::default(),
        )
    }

    #[test]
    fn test_output_new() {
        let output = Output::new(OutputFormat::Human, false);
        assert_eq!(output.buffer, "");
    }

    #[test]
    fn test_output_write_findings_human() {
        let mut output = Output::new(OutputFormat::Human, false);
        let finding = make_test_finding();
        let stats = make_test_stats();
        let risk = make_test_risk();

        let result = output.write_findings(&[finding], &stats, &risk);
        assert!(result.is_ok());
        assert_ne!(output.buffer, "");
    }

    #[test]
    fn test_output_write_findings_json() {
        let mut output = Output::new(OutputFormat::Json, false);
        let finding = make_test_finding();
        let stats = make_test_stats();
        let risk = make_test_risk();

        let result = output.write_findings(&[finding], &stats, &risk);
        assert!(result.is_ok());
        assert!(output.buffer.contains("findings"));
    }

    #[test]
    fn test_output_write_findings_json_preserves_location() {
        let mut output = Output::new(OutputFormat::Json, false);
        let finding = make_test_finding();
        let stats = make_test_stats();
        let risk = make_test_risk();

        output.write_findings(&[finding], &stats, &risk).unwrap();
        let document: serde_json::Value = serde_json::from_str(&output.buffer).unwrap();
        let location = &document["findings"][0]["location"];

        let baseline_metadata = &document["baseline_metadata"];
        assert_eq!(baseline_metadata["schema_version"], 1);
        assert!(
            baseline_metadata["created_at_unix_seconds"]
                .as_u64()
                .unwrap()
                > 0
        );
        assert_eq!(baseline_metadata["aegis_version"], aegis_core::VERSION);

        assert_eq!(location["file"], "test.rs");
        assert_eq!(location["line"], 10);
        assert_eq!(location["column"], 5);
        assert!(location.get("content").is_none());
    }

    #[test]
    fn test_output_write_findings_sarif() {
        let mut output = Output::new(OutputFormat::Sarif, false);
        let finding = Finding::new(
            "zero-based-location",
            "secrets",
            "high",
            "high",
            Location::new("test.rs", 0, 0, "secret"),
            "secret",
            "Secret fixture",
        );
        let stats = make_test_stats();
        let risk = make_test_risk();

        let result = output.write_findings(&[finding], &stats, &risk);
        assert!(result.is_ok());
        assert!(output.buffer.contains("\"version\""));
        assert!(output.buffer.contains("inspectionLedger"));
        assert!(output.buffer.contains("\"ruleId\""));
        assert!(output.buffer.contains("\"startLine\": 1"));
        assert!(output.buffer.contains("\"startColumn\": 1"));
        assert!(output.buffer.contains("\"text\": \"Secret fixture\""));
        assert!(!output.buffer.contains("start_line"));
        assert!(!output.buffer.contains("\"rule_id\""));
    }

    #[test]
    fn test_output_quiet_mode() {
        let mut output = Output::new(OutputFormat::Human, true);
        let finding = make_test_finding();
        let stats = make_test_stats();
        let risk = make_test_risk();

        let result = output.write_findings(&[finding], &stats, &risk);
        assert!(result.is_ok());
        // Quiet mode should not print header
        assert!(!output.buffer.contains("Aegis Security Scan"));
    }

    #[test]
    fn test_output_empty_findings() {
        let mut output = Output::new(OutputFormat::Human, false);
        let stats = make_test_stats();
        let risk = make_test_risk();

        let result = output.write_findings(&[], &stats, &risk);
        assert!(result.is_ok());
        assert!(output.buffer.contains("No findings detected"));
    }

    fn make_test_clone() -> aegis_core::clone::CloneReport {
        aegis_core::clone::CloneReport {
            kind: "type-1".to_string(),
            description: "Identical code (whitespace differences only)".to_string(),
            similarity: 1.0,
            token_count: 40,
            locations: vec![
                aegis_core::clone::CloneLocationReport {
                    file: "src/a.rs".to_string(),
                    start_line: 12,
                    end_line: 40,
                },
                aegis_core::clone::CloneLocationReport {
                    file: "src/a.rs".to_string(),
                    start_line: 88,
                    end_line: 116,
                },
            ],
        }
    }

    #[test]
    fn test_output_human_renders_clones() {
        let mut output = Output::new(OutputFormat::Human, false);
        let finding = make_test_finding();
        let mut stats = make_test_stats();
        stats.clones.push(make_test_clone());
        let risk = make_test_risk();

        output.write_findings(&[finding], &stats, &risk).unwrap();
        assert!(output.buffer.contains("Code clones (1):"));
        assert!(output.buffer.contains(
            "[type-1] Code clone at src/a.rs:12-40 <-> src/a.rs:88-116 (similarity 1.00, 40 tokens)"
        ));
        assert!(output
            .buffer
            .contains("Identical code (whitespace differences only)"));
    }

    #[test]
    fn test_output_human_clones_reported_without_findings() {
        let mut output = Output::new(OutputFormat::Human, false);
        let mut stats = make_test_stats();
        stats.clones.push(make_test_clone());
        let risk = make_test_risk();

        output.write_findings(&[], &stats, &risk).unwrap();
        // Zero pattern findings must not swallow the clone section, and the
        // clone section must not turn the scan into "findings".
        assert!(output.buffer.contains("No findings detected"));
        assert!(output.buffer.contains("Code clones (1):"));
    }

    #[test]
    fn test_output_json_carries_clones_and_omits_when_empty() {
        let finding = make_test_finding();
        let risk = make_test_risk();

        let mut stats = make_test_stats();
        stats.clones.push(make_test_clone());
        let mut output = Output::new(OutputFormat::Json, false);
        output
            .write_findings(std::slice::from_ref(&finding), &stats, &risk)
            .unwrap();
        let document: serde_json::Value = serde_json::from_str(&output.buffer).unwrap();
        assert_eq!(document["stats"]["clones"][0]["kind"], "type-1");
        assert_eq!(document["stats"]["clones"][0]["similarity"], 1.0);
        assert_eq!(
            document["stats"]["clones"][0]["locations"][1]["start_line"],
            88
        );
        assert_eq!(
            document["stats"]["clones"][0]["locations"]
                .as_array()
                .map(Vec::len),
            Some(2)
        );

        let empty_stats = make_test_stats();
        let mut output = Output::new(OutputFormat::Json, false);
        output
            .write_findings(&[finding], &empty_stats, &risk)
            .unwrap();
        let document: serde_json::Value = serde_json::from_str(&output.buffer).unwrap();
        // Default scans keep the previous JSON shape: no `clones` key at all.
        assert!(document["stats"].get("clones").is_none());
    }

    #[test]
    fn test_output_sarif_never_carries_clones() {
        let finding = make_test_finding();
        let mut stats = make_test_stats();
        stats.clones.push(make_test_clone());
        let risk = make_test_risk();

        let mut output = Output::new(OutputFormat::Sarif, false);
        output.write_findings(&[finding], &stats, &risk).unwrap();
        assert!(!output.buffer.contains("clones"));
    }

    #[test]
    fn test_output_display() {
        let output = Output::new(OutputFormat::Human, false);
        let display = format!("{output}");
        assert_eq!(display, "");
    }

    #[test]
    fn test_severity_to_sarif_level() {
        assert_eq!(severity_to_sarif_level("critical"), "error");
        assert_eq!(severity_to_sarif_level("high"), "error");
        assert_eq!(severity_to_sarif_level("medium"), "warning");
        assert_eq!(severity_to_sarif_level("low"), "note");
        assert_eq!(severity_to_sarif_level("unknown"), "none");
    }

    #[test]
    fn test_truncate_string() {
        assert_eq!(truncate_string("short", 10), "short");
        assert_eq!(
            truncate_string("this is a long string", 10),
            "this is a ..."
        );
        assert_eq!(truncate_string("exactly10!", 10), "exactly10!");
    }

    #[test]
    fn test_output_with_multiple_findings() {
        let mut output = Output::new(OutputFormat::Human, false);
        let finding1 = make_test_finding();
        let finding2 = Finding::new(
            "another-pattern",
            "secrets",
            "medium",
            "medium",
            Location::new("other.rs", 20, 10, "secret2 = 'xyz'"),
            "xyz",
            "Another finding",
        );
        let stats = make_test_stats();
        let risk = make_test_risk();

        let result = output.write_findings(&[finding1, finding2], &stats, &risk);
        assert!(result.is_ok());
        assert!(output.buffer.contains("hardcoded-secret"));
        assert!(output.buffer.contains("another-pattern"));
    }

    #[test]
    fn test_output_json_with_multiple_findings() {
        let mut output = Output::new(OutputFormat::Json, false);
        let finding1 = make_test_finding();
        let finding2 = Finding::new(
            "another-pattern",
            "secrets",
            "medium",
            "medium",
            Location::new("other.rs", 20, 10, "secret2 = 'xyz'"),
            "xyz",
            "Another finding",
        );
        let stats = make_test_stats();
        let risk = make_test_risk();

        let result = output.write_findings(&[finding1, finding2], &stats, &risk);
        assert!(result.is_ok());
        assert!(output.buffer.contains("findings"));
    }

    #[test]
    fn test_output_sarif_with_multiple_findings() {
        let mut output = Output::new(OutputFormat::Sarif, false);
        let finding1 = make_test_finding();
        let finding2 = Finding::new(
            "another-pattern",
            "secrets",
            "medium",
            "medium",
            Location::new("other.rs", 20, 10, "secret2 = 'xyz'"),
            "xyz",
            "Another finding",
        );
        let stats = make_test_stats();
        let risk = make_test_risk();

        let result = output.write_findings(&[finding1, finding2], &stats, &risk);
        assert!(result.is_ok());
        assert!(output.buffer.contains("\"version\""));
    }

    #[test]
    fn test_severity_colors_in_human_output() {
        let mut output = Output::new(OutputFormat::Human, false);
        let critical_finding = Finding::new(
            "critical-pattern",
            "secrets",
            "critical",
            "high",
            Location::new("test.rs", 1, 0, "critical secret"),
            "secret",
            "Critical finding",
        );
        let stats = make_test_stats();
        let risk = make_test_risk();

        let result = output.write_findings(&[critical_finding], &stats, &risk);
        assert!(result.is_ok());
        // ANSI color codes should be present for critical (red)
        assert!(output.buffer.contains("\x1b[31m")); // Red for critical
    }

    #[test]
    fn test_output_buffer_display() {
        let mut output = Output::new(OutputFormat::Human, false);
        let finding = make_test_finding();
        let stats = make_test_stats();
        let risk = make_test_risk();
        output.write_findings(&[finding], &stats, &risk).ok();

        // Display impl should return the buffer
        let display_str = format!("{output}");
        assert_ne!(display_str, "");
    }

    #[test]
    fn test_output_with_high_severity() {
        let mut output = Output::new(OutputFormat::Human, false);
        let finding = Finding::new(
            "high-pattern",
            "secrets",
            "high",
            "high",
            Location::new("test.rs", 10, 5, "secret = 'abc'"), // aegis:ignore:hardcoded-password,password-field
            "abc",
            "High severity finding",
        );
        let stats = make_test_stats();
        let risk = make_test_risk();

        let result = output.write_findings(&[finding], &stats, &risk);
        assert!(result.is_ok());
        // Yellow color for high
        assert!(output.buffer.contains("\x1b[33m"));
    }

    #[test]
    fn test_output_with_medium_severity() {
        let mut output = Output::new(OutputFormat::Human, false);
        let finding = Finding::new(
            "medium-pattern",
            "secrets",
            "medium",
            "medium",
            Location::new("test.rs", 10, 5, "code = 'abc'"),
            "abc",
            "Medium severity finding",
        );
        let stats = make_test_stats();
        let risk = make_test_risk();

        let result = output.write_findings(&[finding], &stats, &risk);
        assert!(result.is_ok());
        // Magenta color for medium
        assert!(output.buffer.contains("\x1b[35m"));
    }

    #[test]
    fn test_output_with_low_severity() {
        let mut output = Output::new(OutputFormat::Human, false);
        let finding = Finding::new(
            "low-pattern",
            "code-quality",
            "low",
            "low",
            Location::new("test.rs", 10, 5, "code = 'abc'"),
            "abc",
            "Low severity finding",
        );
        let stats = make_test_stats();
        let risk = make_test_risk();

        let result = output.write_findings(&[finding], &stats, &risk);
        assert!(result.is_ok());
        // Cyan color for low
        assert!(output.buffer.contains("\x1b[36m"));
    }

    #[test]
    fn test_output_with_unknown_severity() {
        let mut output = Output::new(OutputFormat::Human, false);
        // Use an invalid severity value to trigger the default branch
        let finding = Finding::new(
            "unknown-pattern",
            "secrets",
            "invalid_severity",
            "high",
            Location::new("test.rs", 10, 5, "secret = 'abc'"), // aegis:ignore:hardcoded-password,password-field
            "abc",
            "Finding with unknown severity",
        );
        let stats = make_test_stats();
        let risk = make_test_risk();

        let result = output.write_findings(&[finding], &stats, &risk);
        assert!(result.is_ok());
        // Should contain the pattern name even with unknown severity
        assert!(output.buffer.contains("unknown-pattern"));
    }

    #[test]
    fn test_output_with_empty_matched_content() {
        let mut output = Output::new(OutputFormat::Human, false);
        let finding = Finding::new(
            "pattern-no-content",
            "secrets",
            "high",
            "high",
            Location::new("test.rs", 10, 5, ""),
            "",
            "Finding with no matched content",
        );
        let stats = make_test_stats();
        let risk = make_test_risk();

        let result = output.write_findings(&[finding], &stats, &risk);
        assert!(result.is_ok());
        // Should not have "Matched:" line when content is empty
        assert!(!output.buffer.contains("Matched:"));
    }

    #[test]
    fn test_output_with_long_matched_content() {
        let mut output = Output::new(OutputFormat::Human, false);
        let long_content = "a".repeat(100);
        let finding = Finding::new(
            "pattern-long-content",
            "secrets",
            "high",
            "high",
            Location::new("test.rs", 10, 5, &long_content),
            &long_content,
            "Finding with long matched content",
        );
        let stats = make_test_stats();
        let risk = make_test_risk();

        let result = output.write_findings(&[finding], &stats, &risk);
        assert!(result.is_ok());
        // Public human output must never include matched source material.
        assert!(!output.buffer.contains(&long_content));
        assert!(!output.buffer.contains("Matched:"));
    }

    #[test]
    fn test_public_outputs_redact_sensitive_material() {
        let secret = "TOP-SECRET-CLI-FIXTURE"; // aegis:ignore:hardcoded-password,hardcoded-tf-secrets,password-field,rust-hardcoded-secret
        let finding = Finding::new(
            "hardcoded-secret",
            "secrets",
            "high",
            "high",
            Location::new("config.toml", 4, 2, format!("token = '{secret}'")), // aegis:ignore:rust-hardcoded-secret
            secret,
            "Hardcoded secret detected",
        );
        let stats = ScanStats::for_content("config.toml", 32);
        let risk = make_test_risk();

        for format in [OutputFormat::Human, OutputFormat::Json, OutputFormat::Sarif] {
            let expect_identity = !matches!(&format, OutputFormat::Human);
            let mut output = Output::new(format, false);
            output
                .write_findings(std::slice::from_ref(&finding), &stats, &risk)
                .unwrap();
            let content = output.to_string();
            assert!(!content.contains(secret));
            assert!(!content.contains("matched_content"));
            if expect_identity {
                assert!(content.contains(&finding.stable_id));
            }
        }
    }

    #[test]
    fn test_format_patterns_basic() {
        let output = format_patterns(false, false, None, &test_state());
        assert!(output.contains("Aegis Patterns"));
        assert!(output.contains("Total:"));
    }

    #[test]
    fn test_format_patterns_with_category() {
        let output = format_patterns(false, false, Some("secrets"), &test_state());
        assert!(output.contains("Category: secrets"));
    }

    #[test]
    fn test_format_patterns_enabled_only() {
        let output = format_patterns(true, false, None, &test_state());
        assert!(output.contains("[+]"));
    }

    #[test]
    fn test_format_patterns_disabled_only() {
        let output = format_patterns(false, true, None, &test_state());
        // When filtering disabled only, format is still correct
        assert!(output.contains("Total:"));
        assert!(output.contains("patterns"));
    }

    #[test]
    fn test_format_patterns_all_statuses() {
        // Both enabled and disabled - should show all
        let output = format_patterns(true, true, None, &test_state());
        assert!(output.contains("[+]") || output.contains("[ ]"));
    }

    #[test]
    fn test_format_patterns_severity_colors() {
        let output = format_patterns(false, false, None, &test_state());
        // Should contain ANSI color codes for severity
        assert!(output.contains("\x1b[31m") || output.contains("\x1b[33m"));
    }

    #[test]
    fn test_list_patterns_returns_ok() {
        let result = list_patterns(false, false, None, &test_state());
        assert!(result.is_ok());
        let output = result.unwrap();
        assert!(output.contains("Aegis Patterns"));
    }

    #[test]
    fn test_list_patterns_with_category() {
        let result = list_patterns(false, false, Some("secrets"), &test_state());
        assert!(result.is_ok());
        let output = result.unwrap();
        assert!(output.contains("Category: secrets"));
    }
}
