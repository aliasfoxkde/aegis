//! Path evidence for `env-file-in-git` must come from the scanned unit, not
//! from arbitrary prose that happens to mention a file name.

use aegis_core::{
    Confidence, MatchTarget, PathEvidence, PatternDefinition, ScanOptions, Scanner, Severity,
};
use tempfile::TempDir;

#[allow(clippy::unwrap_used)]
fn bundled_scanner() -> Scanner {
    let definitions = aegis_patterns::all_patterns()
        .into_iter()
        .map(Into::into)
        .collect();
    Scanner::from_definitions(definitions).unwrap()
}

fn env_findings(findings: Vec<aegis_core::Finding>) -> Vec<aegis_core::Finding> {
    findings
        .into_iter()
        .filter(|finding| finding.pattern == "env-file-in-git")
        .collect()
}

fn env_findings_from_index(scanner: &Scanner, source: &str) -> Vec<aegis_core::Finding> {
    env_findings(scanner.scan_string_with_path_evidence(
        "APP_NAME=demo\nLOG_LEVEL=info\n",
        source,
        PathEvidence::GitIndex,
    ))
}

#[test]
fn prose_mentions_do_not_claim_a_file_exists() {
    let scanner = bundled_scanner();
    let prose = "Copy `.env.example` to `.env.local`; deploy loads `.env.production`.";

    let findings = env_findings(scanner.scan_string(prose, "docs/deploy.md"));

    assert!(
        findings.is_empty(),
        "prose is not path evidence: {findings:?}"
    );
}

#[test]
fn scanned_env_path_is_reported_without_secret_shaped_content() {
    let scanner = bundled_scanner();
    let temp = TempDir::new().unwrap();
    let path = temp.path().join(".env.production");
    std::fs::write(&path, "APP_NAME=demo\nLOG_LEVEL=info\n").unwrap();

    let findings = env_findings(scanner.scan_file(&path).unwrap().0);

    assert_eq!(
        findings.len(),
        1,
        "the path itself is evidence: {findings:?}"
    );
    assert_eq!(findings[0].location.file, path.display().to_string());
    assert_eq!(findings[0].location.line, 1);
    assert!(findings[0].description.contains("filesystem path"));
}

#[test]
fn a_string_source_label_does_not_establish_path_evidence() {
    let scanner = bundled_scanner();
    let findings = env_findings(scanner.scan_string("APP_NAME=demo\n", ".env"));
    assert!(
        findings.is_empty(),
        "a display label is not evidence: {findings:?}"
    );
}

#[test]
fn git_index_path_reports_candidate_and_states_evidence() {
    let scanner = bundled_scanner();
    let findings = env_findings_from_index(&scanner, "config/.env.production");
    assert_eq!(findings.len(), 1, "candidate path: {findings:?}");
    assert!(findings[0].description.contains("Git index"));
}

#[test]
fn candidate_matching_is_case_insensitive_and_separator_agnostic() {
    let scanner = bundled_scanner();
    for source in [".ENV", "Config/.Env.Local", "C:\\repo\\.env"] {
        assert_eq!(
            env_findings_from_index(&scanner, source).len(),
            1,
            "candidate path {source}"
        );
    }
}

#[test]
fn conventional_templates_are_excluded_but_unknown_suffixes_are_not() {
    let scanner = bundled_scanner();
    for source in [
        ".env.example",
        ".env.sample",
        ".env.template",
        "config/.env.EXAMPLE",
    ] {
        assert!(
            env_findings_from_index(&scanner, source).is_empty(),
            "known template must be excluded: {source}"
        );
    }
    for source in [".env.local", ".env.production", ".env.backup"] {
        assert_eq!(
            env_findings_from_index(&scanner, source).len(),
            1,
            "unknown suffix stays a candidate: {source}"
        );
    }
}

#[test]
fn similarly_named_files_are_not_candidates() {
    let scanner = bundled_scanner();
    for source in [
        "config.env",
        "env.production",
        "web.env",
        ".envrc",
        "README.md",
    ] {
        assert!(
            env_findings_from_index(&scanner, source).is_empty(),
            "non-candidate path must be silent: {source}"
        );
    }
}

#[test]
fn directory_walk_finds_the_path_and_ignores_documentation_mentions() {
    let scanner = bundled_scanner();
    let temp = TempDir::new().unwrap();
    std::fs::write(temp.path().join(".env"), "APP_NAME=demo\n").unwrap();
    std::fs::create_dir(temp.path().join("docs")).unwrap();
    std::fs::write(
        temp.path().join("docs/deploy.md"),
        "Copy `.env.example` to `.env.local`; deploy loads `.env.production`.",
    )
    .unwrap();

    let (findings, _) = scanner.scan_dir(temp.path()).unwrap();
    let findings = env_findings(findings);
    assert_eq!(
        findings.len(),
        1,
        "only the scanned .env path fires: {findings:?}"
    );
    assert_eq!(
        std::path::Path::new(&findings[0].location.file)
            .file_name()
            .and_then(|name| name.to_str()),
        Some(".env")
    );
}

#[test]
fn diff_target_path_fires_but_prose_mentions_do_not() {
    let scanner = bundled_scanner();
    let diff = concat!(
        "diff --git a/.env.production b/.env.production\n",
        "new file mode 100644\n",
        "--- /dev/null\n",
        "+++ b/.env.production\n",
        "@@ -0,0 +40,1 @@\n",
        "+APP_NAME=demo\n",
        "diff --git a/docs/deploy.md b/docs/deploy.md\n",
        "--- a/docs/deploy.md\n",
        "+++ b/docs/deploy.md\n",
        "@@ -0,0 +1,1 @@\n",
        "+Use `.env.example` and `.env.production`.\n",
    );
    let findings = env_findings(scanner.scan_diff(diff, "diff"));
    assert_eq!(
        findings.len(),
        1,
        "only the target path fires: {findings:?}"
    );
    assert_eq!(findings[0].location.file, ".env.production");
    assert_eq!(findings[0].location.line, 40);
    assert!(findings[0].description.contains("diff target path"));
}

#[test]
fn diff_suppression_maps_to_addition_hunk_coordinates() {
    let scanner = bundled_scanner();
    let diff = concat!(
        "diff --git a/.env b/.env\n",
        "new file mode 100644\n",
        "--- /dev/null\n",
        "+++ b/.env\n",
        "@@ -0,0 +40,1 @@\n",
        "+APP_NAME=demo # aegis:ignore:env-file-in-git -- fixture path\n",
    );
    let findings = env_findings(scanner.scan_diff(diff, "diff"));
    assert!(
        findings.is_empty(),
        "same-line suppression should apply: {findings:?}"
    );
}

#[test]
fn path_findings_obey_suppression_disable_category_and_baseline() {
    let scanner = bundled_scanner();
    let suppressed = scanner.scan_string_with_path_evidence(
        "APP_NAME=demo # aegis:ignore:env-file-in-git -- fixture tree\n",
        ".env",
        PathEvidence::GitIndex,
    );
    assert!(env_findings(suppressed).is_empty());

    let disabled = bundled_scanner();
    assert!(disabled.registry().disable("env-file-in-git"));
    assert!(env_findings_from_index(&disabled, ".env").is_empty());

    let category_filtered = bundled_scanner().with_options(ScanOptions {
        categories: vec!["secrets".to_string()],
        ..ScanOptions::default()
    });
    assert!(env_findings_from_index(&category_filtered, ".env").is_empty());

    let temp = TempDir::new().unwrap();
    let baseline = temp.path().join("baseline.json");
    let initial = env_findings_from_index(&scanner, ".env");
    assert_eq!(initial.len(), 1);
    std::fs::write(
        &baseline,
        serde_json::to_vec(&serde_json::json!({"findings": initial})).unwrap(),
    )
    .unwrap();
    let baselined = bundled_scanner().with_options(ScanOptions {
        baseline: Some(baseline),
        ..ScanOptions::default()
    });
    assert!(env_findings_from_index(&baselined, ".env").is_empty());

    let metadata_pattern = PatternDefinition {
        name: "private-config-path".to_string(),
        category: "devops".to_string(),
        match_pattern: r"(?:^|/)private\.toml$".to_string(),
        match_target: MatchTarget::Path,
        enabled: true,
        severity: Severity::High,
        confidence: Confidence::High,
        description: "Private configuration path detected".to_string(),
        reference: Some("https://example.com/private-config".to_string()),
        remediation: Some("Keep the file outside the repository".to_string()),
        tags: vec!["private-config".to_string()],
        file_extensions: vec!["toml".to_string()],
        ..PatternDefinition::default()
    };
    let metadata_scanner = Scanner::from_definitions(vec![metadata_pattern.clone()]).unwrap();
    let metadata_findings = metadata_scanner.scan_string_with_path_evidence(
        "setting = true\n",
        "config/private.toml",
        PathEvidence::Filesystem,
    );
    assert_eq!(metadata_findings.len(), 1);
    assert_eq!(
        metadata_findings[0].reference.as_deref(),
        Some("https://example.com/private-config")
    );
    assert_eq!(
        metadata_findings[0].remediation.as_deref(),
        Some("Keep the file outside the repository")
    );
    assert!(metadata_findings[0]
        .tags
        .iter()
        .any(|tag| tag == "private-config"));
    assert!(metadata_scanner
        .scan_string_with_path_evidence(
            "setting = true\n",
            "config/private.txt",
            PathEvidence::Filesystem,
        )
        .is_empty());

    let mut disabled_pattern = metadata_pattern;
    disabled_pattern.name = "disabled-private-config-path".to_string();
    disabled_pattern.enabled = false;
    let include_disabled = Scanner::from_definitions(vec![disabled_pattern])
        .unwrap()
        .with_options(ScanOptions {
            include_disabled: true,
            ..ScanOptions::default()
        });
    assert_eq!(
        include_disabled
            .scan_string_with_path_evidence(
                "setting = true\n",
                "config/private.toml",
                PathEvidence::Filesystem,
            )
            .len(),
        1
    );
}
