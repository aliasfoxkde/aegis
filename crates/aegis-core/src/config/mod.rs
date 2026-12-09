//! Configuration management

use serde::{Deserialize, Serialize};
use std::{fs, io};

// =============================================================================
// Original Config types
// =============================================================================

use crate::bundle::Bundle;

/// Configuration profile
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
// Mirrors the on/off CLI flags 1:1.
#[allow(clippy::struct_excessive_bools)]
// aegis-allow: the booleans mirror the on/off CLI flags one-to-one | expires=2027-12-31 | approver=maintainers
pub struct Config {
    /// Profile name
    pub name: String,
    /// Enabled categories
    #[serde(default)]
    pub enabled_categories: Option<Vec<String>>,
    /// Output format
    #[serde(default)]
    pub output_format: OutputFormat,
    /// Severity threshold
    #[serde(default)]
    pub severity_threshold: Option<String>,
    /// Statistical anomaly detectors a profile keeps enabled; `None` runs
    /// every detector, an empty list disables the statistical layer, and a
    /// non-empty list runs exactly the named detectors.
    #[serde(default)]
    pub anomaly_detectors: Option<Vec<String>>,
    /// Path classifications: globs whose findings are reported at low
    /// severity because the paths hold documentation or test fixtures
    /// rather than shipped code.
    #[serde(default)]
    pub path_classes: Vec<PathClassRule>,
    /// Baseline file whose findings are treated as pre-existing and
    /// filtered out — JSON output from a previous scan. A profile or a
    /// wire surface can carry one so a scan through the daemon or the
    /// MCP server reports only what is new, the same way `--baseline`
    /// does on the command line.
    #[serde(default)]
    pub baseline: Option<std::path::PathBuf>,
    /// Descend into symbolic links while walking the scan root. Off by
    /// default: a symlink can leave the tree the operator meant to scan.
    #[serde(default)]
    pub follow_symlinks: bool,
    /// Detect copy-paste code clones while scanning. Pairs land in the
    /// scan statistics; they never affect findings or the exit code.
    #[serde(default)]
    pub detect_clones: bool,
    /// Bundle path
    #[serde(skip)]
    pub bundle: Bundle,
}

/// How a path is treated when a finding is reported from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PathClass {
    /// Documentation prose. Heuristic findings here are reported at low
    /// severity: a prose mention of a credential-shaped string is not a
    /// credential.
    Docs,
    /// Test fixtures and synthetic data. Findings here are reported at low
    /// severity for the same reason.
    Fixture,
}

impl PathClass {
    /// Parse a class name as written on the command line or in a profile.
    ///
    /// Accepts `docs`, `doc`, `documentation`, `fixture`, `test` and
    /// `test-fixture`; the comparison is case-insensitive.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "docs" | "doc" | "documentation" => Some(Self::Docs),
            "fixture" | "fixtures" | "test" | "test-fixture" => Some(Self::Fixture),
            _ => None,
        }
    }

    /// The tag a finding in a path of this class carries.
    #[must_use]
    pub fn tag(self) -> &'static str {
        match self {
            Self::Docs => "docs",
            Self::Fixture => "fixture",
        }
    }

    /// The name a class is written with in a profile or on the command
    /// line, e.g. `docs`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        self.tag()
    }
}

/// One glob-to-class mapping: findings below the glob are reported at low
/// severity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathClassRule {
    /// Glob matched against the scanned file's path, relative to the scan
    /// root. A glob without a `/` matches the file name.
    pub glob: String,
    /// The class the glob assigns.
    pub class: PathClass,
}

impl PathClassRule {
    /// Build a rule, validating the class name.
    ///
    /// # Errors
    ///
    /// Returns a message naming the accepted classes when `class` is not
    /// one of them.
    pub fn new(glob: impl Into<String>, class: &str) -> Result<Self, String> {
        let class = PathClass::parse(class).ok_or_else(|| {
            format!("unknown path class `{class}`; expected one of: docs, fixture")
        })?;
        Ok(Self {
            glob: glob.into(),
            class,
        })
    }

    /// Check that the rule can match anything at all.
    ///
    /// A glob that does not compile classifies nothing, so the rule would
    /// be a silent no-op. Callers that accept rules from a user — a command
    /// line, a profile file — check this and fail loudly rather than
    /// quietly reporting an unclassified scan.
    ///
    /// # Errors
    ///
    /// Returns a message naming the glob when it does not compile.
    pub fn validate(&self) -> Result<(), String> {
        glob::Pattern::new(&self.glob)
            .map(|_| ())
            .map_err(|error| format!("invalid path class glob `{}`: {error}", self.glob))
    }
}

/// Output format
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OutputFormat {
    /// Text report meant to be read in a terminal; the default.
    #[default]
    Human,
    /// Machine-readable JSON for tooling and the `pipeline` preset.
    Json,
    /// SARIF report for code-scanning upload; the `production` preset's choice.
    Sarif,
    /// JUnit XML for CI test-report integration; every finding becomes a
    /// failed testcase so GitHub/GitLab CI render the scan in the tests tab.
    Junit,
}

impl std::fmt::Display for OutputFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OutputFormat::Human => write!(f, "human"),
            OutputFormat::Json => write!(f, "json"),
            OutputFormat::Sarif => write!(f, "sarif"),
            OutputFormat::Junit => write!(f, "junit"),
        }
    }
}

impl Config {
    /// Load config from a file
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::IoError`] if the file cannot be read and
    /// [`ConfigError::ParseError`] if it is not valid JSON.
    pub fn load(path: &std::path::PathBuf) -> Result<Self, ConfigError> {
        let content = fs::read_to_string(path)?;
        let config: Config = serde_json::from_str(&content)?;
        Ok(config)
    }

    /// Save config to a file
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::ParseError`] if the config cannot be
    /// serialized and [`ConfigError::IoError`] if the file cannot be written.
    pub fn save(&self, path: &std::path::PathBuf) -> Result<(), ConfigError> {
        let content = serde_json::to_string_pretty(self)?;
        fs::write(path, content)?;
        Ok(())
    }

    /// Get a preset configuration
    #[must_use]
    pub fn preset(name: &str) -> Option<Self> {
        match name {
            "production" => Some(Self {
                name: "production".to_string(),
                enabled_categories: Some(vec![
                    "secrets".to_string(),
                    "pii".to_string(),
                    "security-hardening".to_string(),
                    "web-security".to_string(),
                    "compliance".to_string(),
                ]),
                output_format: OutputFormat::Sarif,
                severity_threshold: None,
                anomaly_detectors: None,
                path_classes: Vec::new(),
                baseline: None,

                follow_symlinks: false,

                detect_clones: false,

                bundle: Bundle::new(vec![]),
            }),
            "pipeline" => Some(Self {
                name: "pipeline".to_string(),
                enabled_categories: Some(vec![
                    "secrets".to_string(),
                    "pii".to_string(),
                    "security-hardening".to_string(),
                    "web-security".to_string(),
                    "code-quality".to_string(),
                    "devops".to_string(),
                    "ai-detection".to_string(),
                    "ai-slop".to_string(),
                    "supply-chain".to_string(),
                ]),
                output_format: OutputFormat::Json,
                severity_threshold: None,
                anomaly_detectors: None,
                path_classes: Vec::new(),
                baseline: None,

                follow_symlinks: false,

                detect_clones: false,

                bundle: Bundle::new(vec![]),
            }),
            "development" => Some(Self {
                name: "development".to_string(),
                enabled_categories: None,
                output_format: OutputFormat::Human,
                severity_threshold: None,
                anomaly_detectors: None,
                path_classes: Vec::new(),
                baseline: None,

                follow_symlinks: false,

                detect_clones: false,

                bundle: Bundle::new(vec![]),
            }),
            "mcp-integration" => Some(Self {
                name: "mcp-integration".to_string(),
                enabled_categories: None,
                output_format: OutputFormat::Json,
                severity_threshold: None,
                anomaly_detectors: None,
                path_classes: Vec::new(),
                baseline: None,

                follow_symlinks: false,

                detect_clones: false,

                bundle: Bundle::new(vec![]),
            }),
            _ => None,
        }
    }

    /// List available presets
    #[must_use]
    pub fn list_presets() -> Vec<&'static str> {
        vec!["production", "pipeline", "development", "mcp-integration"]
    }

    /// Create a default configuration
    #[must_use]
    pub fn default_config() -> Self {
        Self {
            name: "default".to_string(),
            enabled_categories: None,
            output_format: OutputFormat::Human,
            severity_threshold: None,
            anomaly_detectors: None,
            path_classes: Vec::new(),
            baseline: None,
            follow_symlinks: false,
            detect_clones: false,
            bundle: Bundle::new(vec![]),
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Self::default_config()
    }
}

/// Config error types
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// A config file could not be read or written; wraps [`io::Error`].
    #[error("I/O error: {0}")]
    IoError(#[from] io::Error),
    /// The document on disk was not valid config JSON; wraps
    /// [`serde_json::Error`].
    #[error("Parse error: {0}")]
    ParseError(#[from] serde_json::Error),
    /// No preset answers to the carried name.
    #[error("Unknown preset: {0}")]
    UnknownPreset(String),
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn test_builtin_presets_match_shipped_profile_files() {
        // config/profiles/*.json is the user-facing copy of the built-in
        // presets; the two must not drift. The files omit only `#[serde(skip)]`
        // and defaulted fields, so compare the fields they actually carry.
        for name in Config::list_presets() {
            let path = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../config/profiles")
                .join(format!("{name}.json"));
            let from_file = Config::load(&path)
                .unwrap_or_else(|e| panic!("shipped profile {name}.json must parse: {e}"));
            let preset = Config::preset(name)
                .unwrap_or_else(|| panic!("preset {name} must exist in list_presets"));
            assert_eq!(from_file.name, preset.name, "preset {name}");
            assert_eq!(
                from_file.enabled_categories, preset.enabled_categories,
                "preset {name}"
            );
            assert_eq!(
                from_file.output_format, preset.output_format,
                "preset {name}"
            );
            assert_eq!(
                from_file.severity_threshold, preset.severity_threshold,
                "preset {name}"
            );
            assert_eq!(from_file.path_classes, preset.path_classes, "preset {name}");
        }
    }

    #[test]
    fn test_config_preset_production() {
        let config = Config::preset("production").unwrap();
        assert_eq!(config.name, "production");
        assert_eq!(config.output_format, OutputFormat::Sarif);
    }

    #[test]
    fn test_output_format_display() {
        assert_eq!(OutputFormat::Human.to_string(), "human");
        assert_eq!(OutputFormat::Json.to_string(), "json");
        assert_eq!(OutputFormat::Sarif.to_string(), "sarif");
    }

    #[test]
    fn every_listed_preset_resolves() {
        for name in Config::list_presets() {
            assert!(
                Config::preset(name).is_some(),
                "listed preset {name} must resolve"
            );
        }
        assert!(Config::preset("no-such-preset").is_none());
    }

    #[test]
    fn config_save_and_load_round_trips() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("config.json");
        let config = Config::preset("production").expect("production preset");
        config.save(&path).expect("save config");
        let loaded = Config::load(&path).expect("load config");
        assert_eq!(loaded.name, "production");
        assert_eq!(loaded.output_format, OutputFormat::Sarif);
    }

    #[test]
    fn config_load_missing_file_is_io_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let error = Config::load(&dir.path().join("absent.json")).unwrap_err();
        assert!(matches!(error, ConfigError::IoError(_)));
    }

    #[test]
    fn config_load_malformed_json_is_parse_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("broken.json");
        fs::write(&path, "{not json").expect("write broken json");
        let error = Config::load(&path).unwrap_err();
        assert!(matches!(error, ConfigError::ParseError(_)));
    }

    #[test]
    fn default_config_and_default_impl_agree() {
        // The `Default` impl must stay the canonical constructor: a preset
        // file, `-c` profile, or `Config::default()` caller all rely on it.
        // (`Config` carries a non-PartialEq bundle, so compare fields.)
        let via_impl = Config::default();
        let via_fn = Config::default_config();
        assert_eq!(via_impl.name, via_fn.name);
        assert_eq!(via_impl.enabled_categories, via_fn.enabled_categories);
        assert_eq!(via_impl.output_format, via_fn.output_format);
        assert_eq!(via_impl.severity_threshold, via_fn.severity_threshold);
        assert_eq!(via_impl.anomaly_detectors, via_fn.anomaly_detectors);
        assert_eq!(via_fn.name, "default");
    }

    #[test]
    fn serde_defaults_apply_for_sparse_documents() {
        let config: Config = serde_json::from_str("{}").expect("sparse config");
        assert_eq!(config.output_format, OutputFormat::Human);
        assert_eq!(config.severity_threshold, None);
    }

    #[test]
    fn scan_wire_options_deserialize_and_round_trip() {
        // The walk options and the baseline ride the configuration file,
        // so a sparse document must still default them, and an explicit
        // document must carry them through a save/load round trip.
        let sparse: Config = serde_json::from_str("{}").expect("sparse config");
        assert_eq!(sparse.baseline, None);
        assert!(!sparse.follow_symlinks);
        assert!(!sparse.detect_clones);

        let baseline = std::path::PathBuf::from("baseline.json");
        let explicit = Config {
            baseline: Some(baseline.clone()),
            follow_symlinks: true,
            detect_clones: true,
            ..Config::default()
        };
        let dir = std::env::temp_dir().join(format!("aegis-config-wire-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("create fixture dir");
        let path = dir.join("config.json");
        explicit.save(&path).expect("serialize");
        let parsed = Config::load(&path).expect("deserialize");
        assert_eq!(parsed.baseline.as_ref(), Some(&baseline));
        assert!(parsed.follow_symlinks);
        assert!(parsed.detect_clones);
        fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn output_format_serde_round_trip() {
        for (text, expected) in [
            ("human", OutputFormat::Human),
            ("json", OutputFormat::Json),
            ("sarif", OutputFormat::Sarif),
            ("junit", OutputFormat::Junit),
        ] {
            let parsed: OutputFormat = serde_json::from_value(serde_json::json!(text))
                .unwrap_or_else(|e| panic!("{text}: {e}"));
            assert_eq!(parsed, expected);
            assert_eq!(expected.to_string(), text);
        }
    }
}
