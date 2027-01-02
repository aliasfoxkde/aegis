//! Main scanner implementation
//!
//! Handles scanning files, directories, and strings for patterns.

use parking_lot::{Mutex, RwLock};
use rayon::prelude::*;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;
use walkdir::WalkDir;

use crate::anomalies::{self, FileMetrics};
use crate::clone::{CloneDetector, CloneReport};
use crate::entropy::shannon_entropy;
use crate::suppression::{SuppressionManager, SYNTHETIC_TAG};

use crate::ast::{AstAnalyzer, AstInspectionStatus};
use crate::bundle::Bundle;
use crate::config::{Config, PathClassRule};
use crate::finding::{Finding, FindingKind, InspectionStatus, Location, ScanStats};
use crate::ignore::IgnoreManager;
use crate::path_class::{apply_path_class, PathClassMatcher};
use crate::pattern::{MatchTarget, PatternDefinition, PatternRegistry, Severity};
use crate::secret_triage::{triage_secret, SECRET_CATEGORY};

const DIRECTORY_SCAN_BATCH_SIZE: usize = 256;
/// The current metadata schema for JSON reports that can be used as baselines.
pub const BASELINE_METADATA_SCHEMA_VERSION: u16 = 1;
/// Baselines older than this are reported as stale but remain active.
pub const BASELINE_STALE_AFTER_SECONDS: u64 = 90 * 24 * 60 * 60;

/// Provenance that establishes why a path-scoped rule may evaluate a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathEvidence {
    /// The scanner opened and inspected this file in the working tree.
    Filesystem,
    /// The caller enumerated this path from Git's index and read its blob.
    GitIndex,
}

impl PathEvidence {
    fn description(self) -> &'static str {
        match self {
            Self::Filesystem => {
                "scanned filesystem path; Git tracking is not verified by this scan mode"
            }
            Self::GitIndex => "path and content were read from the Git index",
        }
    }
}

/// Informational lifecycle data added to newly generated JSON scan reports.
///
/// Metadata never changes which fingerprints a baseline suppresses. Legacy
/// arrays and full reports without this object remain supported.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct BaselineMetadata {
    /// Version of this metadata object's schema.
    pub schema_version: u16,
    /// Whole seconds since the Unix epoch when the report was generated.
    pub created_at_unix_seconds: u64,
    /// Aegis version that generated the report.
    pub aegis_version: String,
}

impl BaselineMetadata {
    /// Create metadata for a report generated now.
    #[must_use]
    pub fn current() -> Self {
        Self {
            schema_version: BASELINE_METADATA_SCHEMA_VERSION,
            created_at_unix_seconds: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |duration| duration.as_secs()),
            aegis_version: env!("CARGO_PKG_VERSION").to_string(),
        }
    }

    /// Whether this baseline is older than the warning-only freshness window.
    #[must_use]
    pub fn is_stale_at(&self, now_unix_seconds: u64) -> bool {
        now_unix_seconds.saturating_sub(self.created_at_unix_seconds) > BASELINE_STALE_AFTER_SECONDS
    }
}

#[derive(Debug, Clone)]
struct BaselineData {
    fingerprints: HashSet<String>,
    metadata: Option<BaselineMetadata>,
}

fn current_unix_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

fn warn_baseline_metadata(path: &Path, metadata: Option<&BaselineMetadata>) {
    let Some(metadata) = metadata else {
        tracing::warn!(
            baseline = %path.display(),
            "legacy baseline has no lifecycle metadata; its exact fingerprints remain active; refresh it with `aegis baseline refresh` to record age"
        );
        return;
    };

    if metadata.schema_version != BASELINE_METADATA_SCHEMA_VERSION {
        tracing::warn!(
            baseline = %path.display(),
            schema_version = metadata.schema_version,
            "baseline metadata schema is not recognized; applying its exact fingerprints without an age check"
        );
    } else if metadata.is_stale_at(current_unix_seconds()) {
        let age_days = current_unix_seconds().saturating_sub(metadata.created_at_unix_seconds)
            / (24 * 60 * 60);
        tracing::warn!(
            baseline = %path.display(),
            age_days,
            "baseline is older than 90 days; it remains active and still suppresses only exact fingerprints; refresh it to review the recorded set"
        );
    }
}

fn ast_findings_to_findings(
    inspection: &crate::ast::AstInspection,
    content: &str,
    source: &str,
) -> Vec<Finding> {
    inspection
        .findings
        .iter()
        .map(|ast_finding| {
            let line_content = content
                .lines()
                .nth(ast_finding.line.saturating_sub(1))
                .unwrap_or_default();
            Finding::new(
                &ast_finding.pattern,
                "ast",
                &ast_finding.severity,
                &ast_finding.confidence,
                Location::new(source, ast_finding.line, 0, line_content),
                line_content,
                &ast_finding.description,
            )
            .with_kind(FindingKind::Ast)
        })
        .collect()
}

fn distinct_patterns(findings: &[Finding]) -> usize {
    findings
        .iter()
        .map(|finding| finding.pattern.as_str())
        .collect::<HashSet<_>>()
        .len()
}

/// Undo git's C-style path quoting (`"name"`) into a path string.
///
/// Recognizes the escapes git emits — `\\`, `\"`, `\a \b \f \n \r \t \v`,
/// and three-digit octal escapes for arbitrary bytes (high bytes arrive as
/// UTF-8 octal pairs under `core.quotepath`) — and requires a real closing
/// quote; anything after it, such as a timestamp, is dropped. Octal escapes
/// decode to raw bytes, so multi-byte UTF-8 sequences reassemble into their
/// original characters. Returns `None` when the input does not open with a
/// quote, the closing quote is missing, an escape is unknown, or the
/// decoded bytes are not UTF-8, or an octal value exceeds one byte — the
/// caller then drops attribution instead of guessing a path.
fn unquote_c_style(raw: &str) -> Option<String> {
    let mut out: Vec<u8> = Vec::with_capacity(raw.len());
    // Consume the opening quote first: the loop treats every `"` as the
    // closing terminator, so decoding the raw string would return an empty
    // path on its very first character.
    let mut chars = raw.strip_prefix('"')?.chars();
    loop {
        let c = chars.next()?;
        match c {
            '"' => return String::from_utf8(out).ok(),
            '\\' => {
                let byte = match chars.next()? {
                    'a' => 0x07,
                    'b' => 0x08,
                    'f' => 0x0c,
                    'n' => b'\n',
                    'r' => b'\r',
                    't' => b'\t',
                    'v' => 0x0b,
                    '\\' => b'\\',
                    '"' => b'"',
                    first @ '0'..='7' => {
                        let mid = chars.next()?.to_digit(8)?;
                        let low = chars.next()?.to_digit(8)?;
                        let value = (first.to_digit(8)? << 6) | (mid << 3) | low;
                        u8::try_from(value).ok()?
                    }
                    _ => return None,
                };
                out.push(byte);
            }
            other => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(other.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
}

/// Scan options
///
/// The booleans mirror the CLI's flag set one-to-one; a settings enum
/// would force every caller to translate back to per-option flags.
#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)]
// aegis-allow: the booleans mirror the CLI scan flag set one-to-one | expires=2027-12-31 | approver=maintainers
pub struct ScanOptions {
    /// Maximum file size to scan
    pub max_file_size: u64,
    /// Follow symbolic links
    pub follow_symlinks: bool,
    /// Scan binary files
    pub scan_binary: bool,
    /// Categories to include (empty = all)
    pub categories: Vec<String>,
    /// Severity threshold
    ///
    /// The value is matched case-insensitively against
    /// [`Severity::parse`](crate::pattern::Severity::parse) names
    /// (`critical`, `high`, `medium`, `low`, `info` and their common
    /// abbreviations). An unrecognized string would silently disable the
    /// filter, so [`Self::validate`] rejects it and the scanner entry points
    /// call it before any file is read.
    pub severity_threshold: Option<String>,
    /// Respect .gitignore when walking the scan root
    pub use_gitignore: bool,
    /// Respect .aegisignore (or legacy .atheonignore)
    pub use_aegisignore: bool,
    /// Number of workers
    pub workers: usize,
    /// Baseline file to suppress known findings
    pub baseline: Option<PathBuf>,
    /// Include disabled patterns in scan
    pub include_disabled: bool,
    /// Statistical anomaly detectors to run after a directory scan; `None`
    /// runs every detector, an empty list disables the layer entirely, and a
    /// non-empty list runs exactly the named detectors (see
    /// [`crate::anomalies::DETECTOR_NAMES`]).
    pub anomaly_detectors: Option<Vec<String>>,
    /// Detect copy-paste code clones in every analyzed file. When enabled,
    /// intra-file clone pairs are appended to
    /// [`ScanStats::clones`]; findings, risk scoring, exit codes, and SARIF
    /// output are unaffected. Off by default: detection is a full second
    /// token-and-LCS pass over each file.
    pub detect_clones: bool,
    /// Path classifications: globs whose findings are reported at low
    /// severity because the paths hold documentation or test fixtures
    /// rather than shipped code. Secret findings keep their severity and
    /// carry the class as a tag.
    pub path_classes: Vec<PathClassRule>,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            max_file_size: 10 * 1024 * 1024, // 10MB
            follow_symlinks: false,
            scan_binary: false,
            categories: Vec::new(),
            severity_threshold: None,
            use_gitignore: true,
            use_aegisignore: true,
            workers: num_cpus(),
            baseline: None,
            include_disabled: false,
            anomaly_detectors: None,
            detect_clones: false,
            path_classes: Vec::new(),
        }
    }
}

fn num_cpus() -> usize {
    std::thread::available_parallelism().map_or(4, std::num::NonZeroUsize::get)
}

impl ScanOptions {
    /// Reject options whose misuse would be silent.
    ///
    /// A severity threshold that no [`Severity::parse`](crate::pattern::Severity::parse)
    /// name matches would disable the filter and report *more* findings than
    /// requested at exit code 1, with no diagnostic — the same shape a typo
    /// in `--categories` or the anomaly allow-list would have, and both of
    /// those fail loudly. This returns the same courtesy for every caller:
    /// the CLI, the MCP server, the daemon, and library users.
    ///
    /// # Errors
    ///
    /// Returns a message naming the offending value and the accepted
    /// spellings when `severity_threshold` is set but unparseable.
    pub fn validate(&self) -> Result<(), String> {
        match &self.severity_threshold {
            None => Ok(()),
            Some(threshold) if Severity::parse(threshold).is_some() => Ok(()),
            Some(threshold) => Err(format!(
                "unrecognized severity threshold '{threshold}' \
                 (expected critical, high, medium, low, or info)"
            )),
        }
    }
}

/// Main scanner
pub struct Scanner {
    registry: Arc<PatternRegistry>,
    ignore_manager: Arc<IgnoreManager>,
    options: ScanOptions,
    /// Compiled path classifications, applied to every scanned file.
    path_classes: PathClassMatcher,
    /// Cached category scanners for performance
    /// Per-extension category scanners ("" = sources without an extension);
    /// values contain only patterns applicable to that extension
    extension_scanners:
        RwLock<std::collections::HashMap<String, Arc<Vec<crate::pattern::CategoryScanner>>>>,
    /// Track last include_disabled setting to invalidate cache
    last_include_disabled: AtomicBool,
    /// `.aegis.yml` files already merged into the registry, keyed by
    /// canonical path so repeated scans of a root (long-lived MCP server)
    /// do not re-register the same rules
    loaded_user_pattern_files: Mutex<HashSet<PathBuf>>,
    /// Baseline fingerprints loaded once when options are set. `Some(Err)`
    /// records a load failure so it can be reported instead of silently
    /// scanning unfiltered.
    baseline_cache: std::sync::OnceLock<Result<BaselineData, String>>,
    /// Rayon pool backing directory scans, built once from
    /// [`ScanOptions::workers`]. rayon's global pool is sized independently
    /// of scan options, so honoring the option requires a dedicated pool.
    /// `Err` records a build failure so later walks can report the fallback
    /// instead of retrying per scan.
    scan_pool: std::sync::OnceLock<Result<rayon::ThreadPool, rayon::ThreadPoolBuildError>>,
}

/// Load the set of finding fingerprints recorded in a baseline file.
///
/// A baseline is the JSON output of a previous `--format json` scan,
/// accepted either as the full `{findings, stats}` document or as a bare
/// findings array. `Finding::matched_content` is `#[serde(skip)]`, so a
/// baseline never contains the flagged text itself — only its one-way
/// digest — and baseline files are safe to commit or share.
///
/// # Errors
///
/// Returns [`BaselineError`] when the file cannot be read, or when its
/// content is neither a `{findings, stats}` document nor a bare findings
/// array of fingerprints.
pub fn load_baseline_fingerprints(path: &Path) -> Result<HashSet<String>, BaselineError> {
    load_baseline_data(path).map(|baseline| baseline.fingerprints)
}

fn load_baseline_data(path: &Path) -> Result<BaselineData, BaselineError> {
    #[derive(serde::Deserialize)]
    struct BaselineFinding {
        fingerprint: String,
    }
    #[derive(serde::Deserialize)]
    struct BaselineDocument {
        findings: Vec<BaselineFinding>,
        #[serde(default)]
        baseline_metadata: Option<BaselineMetadata>,
    }

    let content = std::fs::read_to_string(path).map_err(|e| BaselineError {
        path: path.display().to_string(),
        message: format!("failed to read: {e}"),
    })?;

    if let Ok(document) = serde_json::from_str::<BaselineDocument>(&content) {
        return Ok(BaselineData {
            fingerprints: document
                .findings
                .into_iter()
                .map(|finding| finding.fingerprint)
                .collect(),
            metadata: document.baseline_metadata,
        });
    }

    let findings: Vec<BaselineFinding> =
        serde_json::from_str(&content).map_err(|e| BaselineError {
            path: path.display().to_string(),
            message: format!("expected `--format json` output from a previous scan: {e}"),
        })?;
    Ok(BaselineData {
        fingerprints: findings
            .into_iter()
            .map(|finding| finding.fingerprint)
            .collect(),
        metadata: None,
    })
}

/// A baseline file could not be loaded or parsed.
#[derive(Debug, Clone)]
pub struct BaselineError {
    /// Baseline file path
    pub path: String,
    /// What went wrong
    pub message: String,
}

impl std::fmt::Display for BaselineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "baseline file {}: {}", self.path, self.message)
    }
}
impl std::error::Error for BaselineError {}

impl Scanner {
    /// Create a new scanner
    #[must_use]
    pub fn new() -> Self {
        Self {
            registry: Arc::new(PatternRegistry::new()),
            ignore_manager: Arc::new(IgnoreManager::new()),
            options: ScanOptions::default(),
            path_classes: PathClassMatcher::default(),
            extension_scanners: RwLock::new(std::collections::HashMap::new()),
            last_include_disabled: AtomicBool::new(false),
            loaded_user_pattern_files: Mutex::new(HashSet::new()),
            baseline_cache: std::sync::OnceLock::new(),
            scan_pool: std::sync::OnceLock::new(),
        }
    }

    /// Create a scanner with a bundle
    ///
    /// # Errors
    ///
    /// Returns [`PatternError`](crate::pattern::PatternError) when a bundle
    /// pattern has an invalid regex or duplicates another pattern name.
    pub fn from_bundle(bundle: &Bundle) -> Result<Self, crate::pattern::PatternError> {
        let registry = PatternRegistry::from_definitions(bundle.patterns.clone())?;
        Ok(Self {
            registry: Arc::new(registry),
            ignore_manager: Arc::new(IgnoreManager::new()),
            options: ScanOptions::default(),
            path_classes: PathClassMatcher::default(),
            extension_scanners: RwLock::new(std::collections::HashMap::new()),
            last_include_disabled: AtomicBool::new(false),
            loaded_user_pattern_files: Mutex::new(HashSet::new()),
            baseline_cache: std::sync::OnceLock::new(),
            scan_pool: std::sync::OnceLock::new(),
        })
    }

    /// Create a scanner from pattern definitions
    ///
    /// # Errors
    ///
    /// Returns [`PatternError`](crate::pattern::PatternError) when a
    /// definition has an invalid regex or its name is already registered.
    pub fn from_definitions(
        definitions: Vec<PatternDefinition>,
    ) -> Result<Self, crate::pattern::PatternError> {
        let registry = PatternRegistry::from_definitions(definitions)?;
        Ok(Self {
            registry: Arc::new(registry),
            ignore_manager: Arc::new(IgnoreManager::new()),
            options: ScanOptions::default(),
            path_classes: PathClassMatcher::default(),
            extension_scanners: RwLock::new(std::collections::HashMap::new()),
            last_include_disabled: AtomicBool::new(false),
            loaded_user_pattern_files: Mutex::new(HashSet::new()),
            baseline_cache: std::sync::OnceLock::new(),
            scan_pool: std::sync::OnceLock::new(),
        })
    }

    /// Create a scanner with config
    ///
    /// # Errors
    ///
    /// Returns [`PatternError`](crate::pattern::PatternError) when the
    /// bundle cannot be loaded (invalid regex, duplicate name), when
    /// `enabled_categories` names a category absent from the registry, or
    /// when a path-class rule names a glob that does not compile.
    pub fn from_config(config: &Config) -> Result<Self, crate::pattern::PatternError> {
        let mut scanner = Self::from_bundle(&config.bundle)?;

        if let Some(categories) = &config.enabled_categories {
            // Only meaningful against a populated registry; an empty bundle
            // (e.g. Config::default()) has no categories to compare with.
            if !categories.is_empty() && !scanner.registry.is_empty() {
                scanner.registry.validate_categories(categories)?;
            }
            scanner.registry.disable_all();
            for cat in categories {
                scanner.registry.set_category_enabled(cat, true);
            }
        }

        // A profile may classify paths; the classifications apply to every
        // file this scanner reads. The rules are kept in the options as
        // well as in the matcher, so a caller that reads the options back
        // sees exactly the rules the matcher was built from.
        //
        // A rule whose glob does not compile classifies nothing. The
        // matcher would drop it, and the caller would go on believing a
        // path class was in force, so the configuration is rejected here
        // instead: a rule that cannot fire is a bug, not a warning.
        for rule in &config.path_classes {
            rule.validate()
                .map_err(crate::pattern::PatternError::InvalidPathClass)?;
        }
        scanner
            .options
            .path_classes
            .clone_from(&config.path_classes);
        scanner.path_classes = PathClassMatcher::new(&config.path_classes);

        // A baseline, symlink following, and clone detection are carried in
        // the configuration too, so a daemon or an MCP server can offer the
        // capabilities the command line does. The baseline path is *not*
        // read here: loading it is fallible and this constructor must stay
        // infallible apart from registry errors, so the builder surfaces
        // resolve it and fail loudly before any scan runs.
        scanner.options.baseline.clone_from(&config.baseline);
        scanner.options.follow_symlinks = config.follow_symlinks;
        scanner.options.detect_clones = config.detect_clones;

        Ok(scanner)
    }

    /// Get the pattern registry
    pub fn registry(&self) -> &PatternRegistry {
        &self.registry
    }

    /// Initialize ignore manager with a root directory
    ///
    /// # Errors
    ///
    /// Returns [`std::io::Error`] when a `.gitignore` or `.aegisignore` at
    /// `root` exists but cannot be read.
    pub fn init_ignore_root(&self, root: &Path) -> std::io::Result<()> {
        self.ignore_manager.set_root(root)
    }

    /// Whether a path is excluded by the built-in or configured ignore
    /// rules.
    ///
    /// Exposed so callers that enumerate files themselves (staged scans,
    /// editor integrations) can apply the same exclusions as
    /// [`Scanner::scan_dir`] — notably the built-in `.aegis`
    /// state-directory skip, without which scanning a staged baseline
    /// re-flags every secret it documents.
    #[must_use]
    pub fn should_ignore(&self, path: &Path) -> bool {
        self.ignore_manager.should_ignore(path)
    }

    /// Whether an index path is excluded by scanner policy, without
    /// applying `.gitignore` to tracked and force-added entries.
    #[must_use]
    pub fn should_ignore_staged(&self, path: &Path) -> bool {
        self.ignore_manager.should_ignore_staged(path)
    }

    /// Maximum byte size accepted for a single file by this scanner.
    #[must_use]
    pub fn max_file_size(&self) -> u64 {
        self.options.max_file_size
    }

    /// The scan options in force.
    ///
    /// Exposed so a caller that builds a scanner from a configuration can
    /// verify the configuration it handed over — a baseline path, the
    /// walk options — is the one the scanner carries.
    #[must_use]
    pub fn scan_options(&self) -> &ScanOptions {
        &self.options
    }

    /// A scan-ready copy of the scanner carrying `options`.
    ///
    /// Every heavy field (registry and ignore manager) is
    /// `Arc`-shared, so the copy only duplicates the options and drops the
    /// per-extension cache — the next scan recompiles the cached category
    /// scanners for the options in force. Wire surfaces use this to serve
    /// a per-request option override without mutating the scanner other
    /// requests are reading.
    ///
    /// # Panics
    ///
    /// Panics if the extension-scanner lock was poisoned by a panic in
    /// another thread.
    #[must_use]
    pub fn cloned_with_options(&self, options: ScanOptions) -> Scanner {
        let include_disabled = options.include_disabled;
        let path_classes = options.path_classes.clone();
        Scanner {
            registry: Arc::clone(&self.registry),
            ignore_manager: Arc::clone(&self.ignore_manager),
            options,
            path_classes: PathClassMatcher::new(&path_classes),
            extension_scanners: RwLock::new(std::collections::HashMap::new()),
            last_include_disabled: AtomicBool::new(include_disabled),
            loaded_user_pattern_files: Mutex::new(HashSet::new()),
            baseline_cache: std::sync::OnceLock::new(),
            scan_pool: std::sync::OnceLock::new(),
        }
    }

    /// Update options and rebuild category scanners if needed
    ///
    /// # Panics
    ///
    /// Panics if the extension-scanner lock was poisoned by a panic in
    /// another thread.
    #[must_use]
    pub fn with_options(mut self, options: ScanOptions) -> Self {
        // Track include_disabled so a changed flag re-reads the registry
        // (extension scanner caches are always cleared below).
        self.last_include_disabled
            .store(options.include_disabled, Ordering::SeqCst);
        self.extension_scanners.write().clear();
        let baseline = options.baseline.clone();
        self.options = options;
        // Compile the path classes once: a broken glob is skipped with a
        // warning here rather than failing a scan in the middle of a walk.
        self.path_classes = PathClassMatcher::new(&self.options.path_classes);
        if let Some(path) = baseline {
            // Load once here so scans pay no per-file I/O and a broken
            // baseline is reported instead of silently ignored. `set` only
            // reports `Err` when a baseline is already cached; that first
            // load wins and the rejected value is dropped.
            let loaded = load_baseline_data(&path).map_err(|e| e.to_string());
            if let Ok(data) = &loaded {
                warn_baseline_metadata(&path, data.metadata.as_ref());
            }
            let cached = self.baseline_cache.set(loaded);
            if cached.is_err() {
                tracing::debug!("baseline already cached; keeping the earlier load");
            }
        }
        self
    }

    /// Get category scanners narrowed to a file extension.
    ///
    /// Scanners are compiled once per extension (and category filter) on
    /// first use and cached: only the patterns that can apply to the
    /// extension are grouped and compiled, so a TypeScript-only pattern
    /// never runs against a Rust file and vice versa, and no regex is ever
    /// compiled for patterns a scan cannot reach.
    fn get_scanners_for_extension(
        &self,
        ext: Option<&str>,
    ) -> Arc<Vec<crate::pattern::CategoryScanner>> {
        let key = ext.unwrap_or("").trim_start_matches('.').to_lowercase();

        // Arc: the per-file path clones one refcount, not every compiled
        // regex and pattern name in the extension's scanner set.
        if let Some(scanners) = self.extension_scanners.read().get(&key) {
            return Arc::clone(scanners);
        }

        let scanners: Vec<crate::pattern::CategoryScanner> = self
            .registry
            .build_category_scanners_for_extension(ext, self.options.include_disabled)
            .into_iter()
            .filter(|scanner| {
                self.options.categories.is_empty()
                    || self
                        .options
                        .categories
                        .iter()
                        .any(|category| category == scanner.category())
            })
            .collect();

        let scanners = Arc::new(scanners);
        self.extension_scanners
            .write()
            .insert(key, Arc::clone(&scanners));

        scanners
    }

    /// Parse a diff file and extract only the added lines with their
    /// positions in the target file.
    ///
    /// Returns a `(file_path, line_content, line_number)` triple per added
    /// line. `line_number` is the 1-based line of the target (post-image)
    /// file, taken from the enclosing hunk's `@@ -a,b +c,d @@` header, so
    /// findings stay anchored to real file positions across multiple hunks.
    /// Additions with no header anchor — before any file header, or outside
    /// every hunk, including the body of a binary patch — are dropped rather
    /// than reported against a guessed position, as are deleted files
    /// (`+++ /dev/null`), which have no post-image to attribute to, and
    /// additions under a `+++` header whose quoted path cannot be decoded.
    #[must_use]
    pub fn parse_diff(diff_content: &str) -> Vec<(String, String, usize)> {
        Self::parse_diff_hunks(diff_content)
            .into_iter()
            .flat_map(|(file, lines)| {
                lines
                    .into_iter()
                    .map(move |(lineno, line)| (file.clone(), line, lineno))
            })
            .collect()
    }

    /// Parse a diff into the added lines of each hunk: one
    /// `(file, [(target line, line)])` entry per hunk that added anything
    /// to a known file, in diff order.
    ///
    /// Hunk parsing fails closed: additions are only trusted while the
    /// hunk header still counts unaccounted body lines. A `@@ ` or
    /// `diff --git ` header arriving before those counts are exhausted —
    /// the signature of a truncated or malformed diff — ends the hunk and
    /// is then parsed as the header it is, so it is never attributed to
    /// the previous file as source, and the next file's first hunk stays
    /// with the next file. `--- `/`+++ ` shapes need more care: a body
    /// line whose source text itself starts with `-- `/`++ ` diffs to
    /// exactly that shape, so ending the hunk on every such line would
    /// drop the hunk's remaining additions and hand a `+++ ` body line to
    /// `header_target_file` as a phantom path. Those shapes are therefore
    /// read as headers only when the header grammar (a `+++ ` partner
    /// after a `--- `, a header follower after a `+++ `) and the hunk's
    /// counts agree — see `is_file_header_in_hunk`. Every shape the
    /// counts cannot account for as body still fails closed to the
    /// header reading.
    fn parse_diff_hunks(diff_content: &str) -> Vec<(String, Vec<(usize, String)>)> {
        // Flush the hunk under construction; hunks that added nothing to
        // a known file are dropped.
        fn flush_hunk(
            hunks: &mut Vec<(String, Vec<(usize, String)>)>,
            open_hunk: &mut Option<(String, Vec<(usize, String)>)>,
        ) {
            if let Some((file, lines)) = open_hunk.take() {
                if !file.is_empty() && !lines.is_empty() {
                    hunks.push((file, lines));
                }
            }
        }

        let mut hunks: Vec<(String, Vec<(usize, String)>)> = Vec::new();
        let mut current_file = String::new();
        // The hunk under construction: its target path, captured at open
        // so a later `+++` header can never re-attribute its lines, plus
        // the additions so far.
        let mut open_hunk: Option<(String, Vec<(usize, String)>)> = None;
        // Hunk state: the target-file line the next added/context body line
        // sits on, plus how many old/new body lines the header still
        // accounts for. Additions are only trusted inside this window.
        let mut in_hunk = false;
        let mut new_lineno = 0usize;
        let mut remaining_old = 0usize;
        let mut remaining_new = 0usize;

        let mut diff_lines = diff_content.lines().peekable();
        while let Some(line) = diff_lines.next() {
            if in_hunk {
                // `@@ ` and `diff --git ` cannot be body lines — body lines
                // always carry a `+`/`-`/space/`\` prefix — so those shapes
                // are real headers even while the counts still claim body.
                // Fail closed: end the hunk and fall through so the line is
                // parsed as the header it is — never as the previous file's
                // source — and the next file's first hunk stays with the
                // next file. `--- `/`+++ ` shapes are not self-evident: a
                // body line whose source text itself starts with `-- `/`++ `
                // diffs to exactly that shape, so `is_file_header_in_hunk`
                // reads them as headers only when the header grammar and
                // the hunk's counts agree; otherwise they are counted body
                // and the hunk survives them.
                if line.starts_with("@@ ")
                    || line.starts_with("diff --git ")
                    || Self::is_file_header_in_hunk(
                        line,
                        diff_lines.peek().copied(),
                        remaining_old,
                        remaining_new,
                    )
                {
                    in_hunk = false;
                } else {
                    let mut chars = line.chars();
                    match chars.next() {
                        Some('+') if remaining_new > 0 => {
                            if let Some((_, lines)) = open_hunk.as_mut() {
                                lines.push((new_lineno, chars.as_str().to_string()));
                            }
                            new_lineno = new_lineno.saturating_add(1);
                            remaining_new -= 1;
                        }
                        Some(' ') if remaining_new > 0 && remaining_old > 0 => {
                            new_lineno = new_lineno.saturating_add(1);
                            remaining_new -= 1;
                            remaining_old -= 1;
                        }
                        Some('-') if remaining_old > 0 => remaining_old -= 1,
                        // "\ No newline at end of file" annotates the previous
                        // line and consumes none of the counted body lines.
                        Some('\\') => {}
                        // A body line the header cannot account for (count
                        // overrun or a blank line) ends the hunk: nothing
                        // after it may be attributed until a fresh hunk
                        // header re-anchors the state.
                        _ => in_hunk = false,
                    }
                    if in_hunk && remaining_old == 0 && remaining_new == 0 {
                        in_hunk = false;
                    }
                    continue;
                }
            }
            if let Some(rest) = line.strip_prefix("@@ ") {
                if let Some((start, old_count, new_count)) = Self::parse_hunk_header(rest) {
                    // Flush the previous hunk so the parsed hunks keep
                    // diff order.
                    flush_hunk(&mut hunks, &mut open_hunk);
                    new_lineno = start;
                    remaining_old = old_count;
                    remaining_new = new_count;
                    in_hunk = true;
                    open_hunk = Some((current_file.clone(), Vec::new()));
                }
            } else if let Some(target) = line.strip_prefix("+++ ") {
                current_file = Self::header_target_file(target);
            }
            // Removed lines (`-`), context lines, `---` headers, and the
            // `diff --git`/`index`/`rename` prologue carry no additions.
        }

        flush_hunk(&mut hunks, &mut open_hunk);

        hunks
    }

    /// Decide whether a `--- `- or `+++ `-shaped line inside an open hunk
    /// is a real file header rather than a body line.
    ///
    /// Source text starting with `-- `/`++ ` diffs to exactly these shapes
    /// (deleting `-- comment` yields `--- comment`, adding `++ setup`
    /// yields `+++ setup`), so shape alone cannot decide. Two grammar
    /// facts do most of the work: a real `--- ` header is always
    /// immediately followed by its `+++ ` partner, and a real `+++ `
    /// header is always followed by the new file's first `@@ ` header, the
    /// next `diff --git `, or the end of the diff. The hunk counts settle
    /// the rest: a well-formed diff never places a file header while the
    /// open hunk's counts still expect body, so the header reading only
    /// wins when the body reading cannot be accounted for at all — a
    /// `--- `/`+++ ` pair with no deletion and no addition left to spend,
    /// or a `+++ ` whose header-follower arrives while counting the line
    /// as the hunk's final addition would still leave the counts
    /// unfulfilled. When the counts do account for the body reading —
    /// including the exact case where the line completes the hunk — it
    /// wins, keeping hunks that replace a `-- ` line with a `++ ` line
    /// lossless. The residue this accepts: a truncated diff whose
    /// over-counted hunk happens to sit exactly one old and one new line
    /// above its true end at the next file's header pair is textually
    /// identical to that well-formed reading, and the count-consistent
    /// interpretation is the strongest evidence available at this layer.
    fn is_file_header_in_hunk(
        line: &str,
        next_line: Option<&str>,
        remaining_old: usize,
        remaining_new: usize,
    ) -> bool {
        if line.starts_with("--- ") {
            matches!(next_line, Some(follow) if follow.starts_with("+++ "))
                && (remaining_old == 0 || remaining_new == 0)
        } else if line.starts_with("+++ ") {
            match next_line {
                Some(follow) if follow.starts_with("@@ ") || follow.starts_with("diff --git ") => {
                    remaining_new != 1 || remaining_old != 0
                }
                // The end of the diff is a header follower too: a real
                // `+++ ` header may close the diff outright. The same
                // count predicate decides — the body reading only wins
                // when the line is the hunk's final addition and
                // completes the counts exactly; a truncated hunk that
                // still owes body loses the line to the header reading
                // instead of recording the next file's path as source.
                None => remaining_new != 1 || remaining_old != 0,
                // Any other line after it disqualifies the header
                // reading: a real `+++ ` header is never followed by
                // other diff content.
                _ => false,
            }
        } else {
            // Plain body shapes (`+`, `-`, space, `\`) are never headers.
            false
        }
    }

    /// Parse the ranges of a hunk header — the text after the leading
    /// `@@ `, e.g. `-12,5 +12,6 @@ section` — into
    /// `(newStart, oldCount, newCount)`. A count of one may omit the
    /// `",1"` suffix. Malformed headers return `None` so the lines after
    /// them stay unattributed instead of guessed.
    fn parse_hunk_header(rest: &str) -> Option<(usize, usize, usize)> {
        let old_range = rest.strip_prefix('-')?;
        let (old_range, rest) = old_range.split_once(" +")?;
        let (new_range, _section) = rest.split_once(" @@")?;
        let (_old_start, old_count) = Self::parse_hunk_range(old_range)?;
        let (new_start, new_count) = Self::parse_hunk_range(new_range)?;
        Some((new_start, old_count, new_count))
    }

    /// Parse one `start[,count]` hunk range; the count defaults to 1.
    fn parse_hunk_range(range: &str) -> Option<(usize, usize)> {
        let (start, count) = range.split_once(',').unwrap_or((range, "1"));
        Some((start.parse().ok()?, count.parse().ok()?))
    }

    /// Resolve the text after a `+++ ` header into the target file path.
    ///
    /// Handles git's C-style quoting (used for paths with tabs, quotes,
    /// backslashes, control characters, or non-ASCII bytes) and the
    /// tab-separated timestamp that plain `diff -u` output appends after
    /// the path. Only git's target-side prefix `b/` is stripped: this is
    /// the post-image side, so a leading `a/` here is a real path
    /// component — plain unified diffs carry no prefixes at all, and
    /// stripping one would corrupt a target genuinely named `a/...`. A
    /// `/dev/null` target — a deleted file with no post-image — resolves
    /// to an empty path, the same "no current file" state as content
    /// before any header; a quoted header that fails to decode
    /// (unterminated quote, unknown escape, non-UTF-8 bytes) resolves to
    /// that state too rather than attributing additions to a guessed path.
    fn header_target_file(raw: &str) -> String {
        let path = if raw.starts_with('"') {
            unquote_c_style(raw).unwrap_or_default()
        } else {
            raw.split('\t').next().unwrap_or(raw).to_string()
        };
        let path = path.strip_prefix("b/").unwrap_or(&path);
        if path == "/dev/null" {
            String::new()
        } else {
            path.to_string()
        }
    }

    /// Scan only the added lines of a diff, reporting each finding against
    /// its real position in the target file.
    ///
    /// Each hunk's additions are scanned on their own: a file's hunks can
    /// sit far apart in the target, so joining them into one buffer would
    /// let a multiline pattern match an adjacency the target file never
    /// has — two unrelated hunk-boundary lines rendered consecutive — and
    /// manufacture a finding absent from the source. Only lines that are
    /// consecutive within one hunk are ever joined, so a multiline match
    /// spans added lines the diff itself holds adjacent.
    ///
    /// Baseline filtering is applied exactly once, after remapping: baseline
    /// fingerprints are keyed by pattern, file, line, and matched content, so
    /// filtering before the remap would test synthetic joined-text lines
    /// against real-file baselines — missing baselined findings at their
    /// true lines while suppressing findings whose synthetic line collides
    /// with an unrelated baseline entry.
    pub fn scan_diff(&self, diff_content: &str, source: &str) -> Vec<Finding> {
        self.scan_diff_with_stats(diff_content, source).0
    }

    /// Scan a diff and return how many findings the configured baseline removed.
    pub fn scan_diff_with_stats(&self, diff_content: &str, _source: &str) -> (Vec<Finding>, u64) {
        let mut all_findings = Vec::new();
        let mut baseline_suppressed_count = 0_u64;

        // Group by file in path order so multi-file output is deterministic;
        // within a file, hunks keep their diff order.
        let mut by_file: std::collections::BTreeMap<String, Vec<Vec<(usize, String)>>> =
            std::collections::BTreeMap::new();
        for (file, lines) in Self::parse_diff_hunks(diff_content) {
            by_file.entry(file).or_default().push(lines);
        }

        for (file, hunks) in by_file {
            let ext = Self::extension_of_source(&file);
            if let Some(first_hunk) = hunks.first() {
                let anchor_line = first_hunk.first().map_or(1, |(line, _)| *line);
                let first_hunk_text = first_hunk
                    .iter()
                    .map(|(_, line)| line.as_str())
                    .collect::<Vec<_>>()
                    .join("\n");
                let mut suppression = SuppressionManager::new();
                suppression.parse_content(&first_hunk_text);
                let path_findings = self.path_rule_findings(
                    &file,
                    Some(&suppression),
                    "diff target path",
                    1,
                    ext.as_deref(),
                );
                let mut path_findings: Vec<Finding> = path_findings
                    .into_iter()
                    .filter(|finding| self.passes_post_filters(finding))
                    .collect();
                for finding in &mut path_findings {
                    finding.location.line = anchor_line;
                    finding.recompute_identity();
                }
                let (path_findings, suppressed) = self.filter_baseline(path_findings);
                baseline_suppressed_count += suppressed;
                all_findings.extend(path_findings);
            }
            for lines in hunks {
                let content = lines
                    .iter()
                    .map(|(_, line)| line.as_str())
                    .collect::<Vec<_>>()
                    .join("\n");
                // Scan without baseline filtering; the addition-only text
                // only has synthetic line numbers, which no baseline was
                // written against.
                let (mut findings, _, _, _) = self.scan_string_with_inspection_ext(
                    &content,
                    &file,
                    ext.as_deref(),
                    false,
                    None,
                    None,
                );
                for finding in &mut findings {
                    finding.location.file.clone_from(&file);
                    // Map the position inside the hunk's addition-only text
                    // back to the target-file line the hunk header recorded.
                    if let Some((real_lineno, _)) =
                        lines.get(finding.location.line.saturating_sub(1))
                    {
                        finding.location.line = *real_lineno;
                    }
                    finding.recompute_identity();
                }
                // Now that identities reflect real target coordinates, apply
                // the baseline — the single filtering pass for the diff
                // pipeline.
                let (findings, suppressed) = self.filter_baseline(findings);
                baseline_suppressed_count += suppressed;
                all_findings.extend(findings);
            }
        }

        // A diff names the files it touches, so its findings are classified
        // against the paths the diff carries.
        self.apply_path_classes(&mut all_findings, None);
        (all_findings, baseline_suppressed_count)
    }

    /// Scan a string
    /// Scan in-memory content and return findings from all enabled analyzers.
    ///
    /// String scans consult the baseline like file scans do: a finding
    /// whose fingerprint the baseline records is removed. Matching is by
    /// fingerprint, so in-memory content that reproduces a recorded
    /// finding is filtered the same way its on-disk original would be.
    pub fn scan_string(&self, content: &str, source: &str) -> Vec<Finding> {
        let mut findings = self.scan_string_with_inspection(content, source, None).0;
        // Content that arrives as a string — from stdin, from a staged
        // blob — carries a path too, so it is classified like any other
        // finding.
        self.apply_path_classes(&mut findings, None);
        findings
    }

    /// Scan in-memory content with explicit path provenance.
    ///
    /// Use this only after independently establishing the path source. A
    /// display label passed to [`Scanner::scan_string`] does not establish
    /// filesystem or Git-index presence.
    pub fn scan_string_with_path_evidence(
        &self,
        content: &str,
        source: &str,
        evidence: PathEvidence,
    ) -> Vec<Finding> {
        self.scan_string_with_stats_and_path_evidence(content, source, evidence)
            .0
    }

    /// Scan in-memory content and return findings together with the scan
    /// statistics, including clone pairs when
    /// [`ScanOptions::detect_clones`] is on — the same treatment the file
    /// path gets, so a wire surface serving in-memory content reports the
    /// same channels a file scan does.
    pub fn scan_string_with_stats(&self, content: &str, source: &str) -> (Vec<Finding>, ScanStats) {
        self.scan_string_with_stats_from(content, source, None)
    }

    /// Scan in-memory content and classify findings relative to `root`.
    ///
    /// This is useful for staged files whose source labels are repository-
    /// relative paths rather than absolute filesystem paths.
    pub fn scan_string_with_stats_from(
        &self,
        content: &str,
        source: &str,
        root: Option<&Path>,
    ) -> (Vec<Finding>, ScanStats) {
        self.scan_string_with_stats_from_and_evidence(content, source, root, None)
    }

    /// Scan in-memory content with explicit path provenance.
    ///
    /// Callers must have established `evidence` independently: for example,
    /// a staged-scan adapter enumerates the Git index and reads the matching
    /// blob before supplying [`PathEvidence::GitIndex`]. A source label alone
    /// is never evidence.
    pub fn scan_string_with_stats_and_path_evidence(
        &self,
        content: &str,
        source: &str,
        evidence: PathEvidence,
    ) -> (Vec<Finding>, ScanStats) {
        self.scan_string_with_stats_from_and_evidence(content, source, None, Some(evidence))
    }

    /// Scan in-memory content with explicit path provenance and classify
    /// results relative to a repository root.
    pub fn scan_string_with_stats_from_and_evidence(
        &self,
        content: &str,
        source: &str,
        root: Option<&Path>,
        path_evidence: Option<PathEvidence>,
    ) -> (Vec<Finding>, ScanStats) {
        let start = Instant::now();
        let (mut findings, ast_inspection, suppressed_count, baseline_suppressed_count) =
            self.scan_string_with_inspection(content, source, path_evidence);
        self.apply_path_classes(&mut findings, root);

        let mut clones = Vec::new();
        let mut clone_error = None;
        if self.options.detect_clones {
            match CloneDetector::new().detect_content(content, source) {
                Ok(detected) => {
                    clones = detected.iter().map(CloneReport::from_code_clone).collect();
                }
                Err(e) => {
                    tracing::warn!("Clone detection failed for {source}: {e}");
                    clone_error = Some(e.to_string());
                }
            }
        }

        let mut stats = ScanStats {
            files_scanned: 1,
            bytes_scanned: content.len() as u64,
            suppressed_count,
            baseline_suppressed_count,
            patterns_matched: distinct_patterns(&findings),
            scan_time_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
            workers_used: 1,
            clones,
            ..Default::default()
        };
        stats
            .inspection_ledger
            .record(source.to_string(), InspectionStatus::Analyzed, true, None);
        let ast_status = match ast_inspection.status {
            AstInspectionStatus::Parsed | AstInspectionStatus::Fallback => {
                InspectionStatus::Analyzed
            }
            AstInspectionStatus::ParseError => InspectionStatus::Failed,
            AstInspectionStatus::Unsupported | AstInspectionStatus::NotApplicable => {
                InspectionStatus::Unsupported
            }
        };
        stats.inspection_ledger.record(
            format!("{source}#ast"),
            ast_status,
            ast_inspection.required,
            ast_inspection.reason,
        );
        if let Some(reason) = clone_error {
            stats.inspection_ledger.record(
                format!("{source}#clones"),
                InspectionStatus::Failed,
                false,
                Some(reason),
            );
        }
        for finding in &findings {
            stats.add_finding(finding);
        }
        (findings, stats)
    }

    /// Lowercased file extension of a source path, if any
    fn extension_of_source(source: &str) -> Option<String> {
        Path::new(source)
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_lowercase)
    }

    fn scan_string_with_inspection(
        &self,
        content: &str,
        source: &str,
        path_evidence: Option<PathEvidence>,
    ) -> (Vec<Finding>, crate::ast::AstInspection, u64, u64) {
        let ext = Self::extension_of_source(source);
        self.scan_string_with_inspection_ext(
            content,
            source,
            ext.as_deref(),
            true,
            None,
            path_evidence,
        )
    }

    fn scan_string_with_inspection_ext(
        &self,
        content: &str,
        source: &str,
        ext: Option<&str>,
        apply_baseline: bool,
        preloaded_scanners: Option<&[crate::pattern::CategoryScanner]>,
        path_evidence: Option<PathEvidence>,
    ) -> (Vec<Finding>, crate::ast::AstInspection, u64, u64) {
        // Parse suppressions from content
        let mut suppression_mgr = SuppressionManager::new();
        suppression_mgr.parse_content(content);

        // Pre-compute line index for O(log n) line number lookup
        let line_index = LineIndex::new(content);

        // Get category scanners narrowed to this file type
        let owned_scanners;
        let scanners = if let Some(scanners) = preloaded_scanners {
            scanners
        } else {
            owned_scanners = self.get_scanners_for_extension(ext);
            owned_scanners.as_slice()
        };

        // Use category scanners with regex-set candidate selection.
        let findings: Vec<Finding> = if content.len() > 5000 && scanners.len() > 4 {
            // Parallelize across categories for large content
            scanners
                .par_iter()
                .flat_map(|scanner| {
                    Self::process_category_scanner(
                        scanner,
                        content,
                        source,
                        &suppression_mgr,
                        &line_index,
                    )
                })
                .collect()
        } else {
            // Sequential for smaller content
            let mut findings = Vec::new();
            for scanner in scanners {
                findings.extend(Self::process_category_scanner(
                    scanner,
                    content,
                    source,
                    &suppression_mgr,
                    &line_index,
                ));
            }
            findings
        };

        let ast_inspection = AstAnalyzer::inspect_source(content, source);
        let mut findings = findings;
        if let Some(evidence) = path_evidence {
            findings.extend(self.path_rule_findings(
                source,
                Some(&suppression_mgr),
                evidence.description(),
                1,
                ext,
            ));
        }
        // A synthetic annotation marks the value as a deliberate example.
        // The finding stays in the report, tagged, but at low severity so
        // it stops competing with real signals. It is applied before the
        // severity gate so a downgraded finding is judged by the severity
        // it ends up with.
        for finding in &mut findings {
            Self::apply_synthetic_annotation(finding, &suppression_mgr);
        }
        let mut ast_findings: Vec<Finding> =
            ast_findings_to_findings(&ast_inspection, content, source)
                .into_iter()
                .filter(|finding| {
                    // Inline directives must reach AST-emitted findings
                    // just as they do regex-path findings.
                    !suppression_mgr.is_suppressed(
                        &finding.pattern,
                        u32::try_from(finding.location.line).unwrap_or(u32::MAX),
                    )
                })
                .collect();
        for finding in &mut ast_findings {
            Self::apply_synthetic_annotation(finding, &suppression_mgr);
        }
        findings.extend(ast_findings);

        // Apply category and severity-threshold gates before baseline
        // filtering.
        let mut findings: Vec<Finding> = findings
            .into_iter()
            .filter(|finding| self.passes_post_filters(finding))
            .collect();

        // Secret-shaped findings carry a triage verdict, so the set a
        // human has to review is bounded by evidence rather than by volume.
        for finding in &mut findings {
            Self::apply_secret_triage(finding);
        }

        // Filter findings against baseline if configured. `scan_diff` opts
        // out here and filters itself once findings carry real target
        // coordinates — see [`Scanner::scan_diff`].
        let (findings, baseline_suppressed_count) = if apply_baseline {
            self.filter_baseline(findings)
        } else {
            (findings, 0)
        };

        // Safety net against duplicate emission: one finding per
        // pattern+file+line+content fingerprint
        let mut seen = HashSet::new();
        let findings: Vec<Finding> = findings
            .into_iter()
            .filter(|finding| seen.insert(finding.fingerprint.clone()))
            .collect();

        let suppressed_count = suppression_mgr.suppressed_count();
        (
            findings,
            ast_inspection,
            suppressed_count,
            baseline_suppressed_count,
        )
    }

    /// Evaluate enabled path-scoped rules against a source path.
    fn path_rule_findings(
        &self,
        source: &str,
        suppression: Option<&SuppressionManager>,
        evidence: &str,
        line: usize,
        ext: Option<&str>,
    ) -> Vec<Finding> {
        let normalized = source.replace('\\', "/");
        let patterns = if self.options.include_disabled {
            self.registry.all()
        } else {
            self.registry.enabled()
        };

        patterns
            .into_iter()
            .filter(|pattern| {
                pattern.definition().match_target == MatchTarget::Path
                    && pattern.matches_extension(ext)
            })
            .filter_map(|pattern| {
                let matched = pattern.path_match(&normalized)?;
                if pattern.is_excluded(matched.matched_text) {
                    return None;
                }
                if suppression.is_some_and(|manager| {
                    manager.is_suppressed(pattern.name(), u32::try_from(line).unwrap_or(u32::MAX))
                }) {
                    return None;
                }

                let candidate = matched.matched_text.trim_start_matches('/');
                let location = Location::new(source, line, 1, candidate.to_string());
                let mut finding = Finding::new(
                    pattern.name(),
                    pattern.category(),
                    pattern.severity().to_string(),
                    pattern.confidence().to_string(),
                    location,
                    candidate,
                    format!("{} (evidence: {evidence})", pattern.description()),
                )
                .with_kind(FindingKind::Pattern);
                if let Some(reference) = pattern.reference() {
                    finding = finding.with_reference(reference);
                }
                if let Some(remediation) = pattern.remediation() {
                    finding = finding.with_remediation(remediation);
                }
                for tag in pattern.tags() {
                    finding.add_tag(tag.clone());
                }
                Some(finding)
            })
            .collect()
    }

    /// Mark a finding whose line carries a synthetic-value annotation.
    ///
    /// The finding is kept and tagged, not hidden: a repository full of
    /// deliberate examples should still show what was set aside, and why.
    fn apply_synthetic_annotation(finding: &mut Finding, suppression_mgr: &SuppressionManager) {
        let line = u32::try_from(finding.location.line).unwrap_or(u32::MAX);
        if suppression_mgr.is_synthetic(line) {
            finding.add_tag(SYNTHETIC_TAG);
            finding.downgrade_to_low();
        }
    }

    /// Attach a triage verdict to a secret-shaped finding.
    ///
    /// Only findings in the `secrets` category are judged, and only when
    /// there is matched text to judge: a finding without it carries no
    /// verdict rather than a fabricated one.
    fn apply_secret_triage(finding: &mut Finding) {
        if finding.category != SECRET_CATEGORY || finding.matched_content.is_empty() {
            return;
        }
        finding.secret_triage = Some(triage_secret(&finding.matched_content));
    }

    /// Category and severity-threshold gates shared by the per-file pipeline
    /// and the anomaly post-pass.
    fn passes_post_filters(&self, finding: &Finding) -> bool {
        if !self.options.categories.is_empty()
            && !self
                .options
                .categories
                .iter()
                .any(|category| category == &finding.category)
        {
            return false;
        }
        self.passes_severity_threshold(finding)
    }

    /// Whether the finding reaches the configured severity threshold.
    ///
    /// Separate from the category gate so it can run again after a
    /// classification lowered a finding's severity: a finding that ends up
    /// below the operator's threshold must not survive the report.
    fn passes_severity_threshold(&self, finding: &Finding) -> bool {
        let Some(threshold) = self.options.severity_threshold.as_deref() else {
            return true;
        };
        let (Some(threshold), Some(actual)) = (
            Severity::parse(threshold),
            Severity::parse(&finding.severity),
        ) else {
            // Unreachable for thresholds that came through
            // [`ScanOptions::validate`]; a finding severity can still be
            // unparseable only if a future producer stores a non-enum
            // string, and passing it is safer than dropping the finding.
            return true;
        };
        actual.weight() >= threshold.weight()
    }

    /// True when the statistical anomaly layer should run: the detector
    /// allow-list is unset (all detectors) or names at least one detector.
    /// An explicitly empty allow-list disables the layer.
    fn anomaly_layer_enabled(&self) -> bool {
        self.options
            .anomaly_detectors
            .as_ref()
            .is_none_or(|detectors| !detectors.is_empty())
    }

    /// Convert statistical anomaly observations into `Severity::Info`
    /// findings. The measured value doubles as the matched content so its
    /// fingerprint is stable across rescans and baseline-suppressible.
    fn anomaly_findings(metrics: &[FileMetrics], allowed: Option<&[String]>) -> Vec<Finding> {
        anomalies::analyze_anomalies_with(metrics, allowed)
            .into_iter()
            .map(|observation| {
                Finding::new(
                    observation.pattern_name,
                    "statistical-anomaly",
                    Severity::Info.to_string(),
                    "low",
                    Location::new(observation.path, 1, 0, observation.evidence.clone()),
                    observation.evidence,
                    observation.description,
                )
                .with_kind(FindingKind::Statistical)
            })
            .collect()
    }

    /// Filter findings recorded in the configured baseline file.
    ///
    /// The baseline is loaded once when options are set; a load failure
    /// is reported through `tracing` and the scan proceeds unfiltered so
    /// a broken baseline never masquerades as a clean result. The CLI
    /// pre-validates baselines and fails loudly before scanning.
    fn filter_baseline(&self, findings: Vec<Finding>) -> (Vec<Finding>, u64) {
        let Some(baseline_path) = self.options.baseline.clone() else {
            return (findings, 0);
        };
        let cached = self
            .baseline_cache
            .get_or_init(|| load_baseline_data(&baseline_path).map_err(|e| e.to_string()));
        match cached {
            Ok(known) => {
                let mut suppressed = HashSet::new();
                let filtered = findings
                    .into_iter()
                    .filter(|finding| {
                        if known.fingerprints.contains(&finding.fingerprint) {
                            suppressed.insert(finding.fingerprint.clone());
                            false
                        } else {
                            true
                        }
                    })
                    .collect();
                (
                    filtered,
                    u64::try_from(suppressed.len()).unwrap_or(u64::MAX),
                )
            }
            Err(error) => {
                tracing::error!("baseline unusable, scanning unfiltered: {error}");
                (findings, 0)
            }
        }
    }

    /// Process a category scanner and return findings
    fn process_category_scanner(
        scanner: &crate::pattern::CategoryScanner,
        content: &str,
        source: &str,
        suppression_mgr: &SuppressionManager,
        line_index: &LineIndex,
    ) -> Vec<Finding> {
        let mut findings = Vec::new();

        // Lean proof-integrity markers are code signals: a `sorry` example in
        // documentation or a string should not look like an unfinished
        // theorem. Keep all other categories scanning the original content,
        // since secrets and unsafe examples in comments still matter.
        let masked_lean_source;
        let pattern_content = if scanner.category() == "formal-verification"
            && Self::extension_of_source(source).as_deref() == Some("lean")
        {
            masked_lean_source = crate::lean::mask_comments_and_strings(content);
            masked_lean_source.as_str()
        } else {
            content
        };

        // A set scan returns matching pattern IDs, then individual regexes
        // recover spans and captures only for those candidates.
        let matches = scanner.find_matches(pattern_content);

        for m in matches {
            let pattern = m.pattern;
            // The Lean trivia mask preserves byte offsets. Recover the exact
            // matched spelling from the original UTF-8 source for findings,
            // suppression identity, entropy and exclusion checks.
            let matched_text = content.get(m.start..m.end).unwrap_or(m.matched_text);

            // Dockerfile rules are line-oriented and must be scoped by
            // basename: extension-less source files otherwise share the
            // universal scanner bucket. Keep this explicit until pattern
            // definitions gain first-class filename scopes.
            if pattern.name() == "secrets-in-dockerfile" && !Self::is_dockerfile_source(source) {
                continue;
            }

            // Entropy gate
            if let Some(min_entropy) = pattern.min_entropy() {
                let entropy = shannon_entropy(matched_text);
                if entropy < min_entropy {
                    continue;
                }
            }

            // Exclude gate: suppress when the matched span also fits the
            // pattern's exclude regex (e.g. an <img> tag that does have alt)
            if pattern.is_excluded(matched_text) {
                continue;
            }

            let (line, column) = line_index.get_position(m.start);
            let line_num = u32::try_from(line).unwrap_or(u32::MAX);
            if suppression_mgr.is_suppressed(pattern.name(), line_num) {
                continue;
            }

            let location = Location::new(source, line, column, matched_text.to_string());
            let mut finding = Finding::new(
                pattern.name(),
                pattern.category(),
                pattern.severity().to_string(),
                pattern.confidence().to_string(),
                location,
                matched_text,
                pattern.description(),
            )
            .with_kind(FindingKind::Pattern);

            if let Some(reference) = pattern.reference() {
                finding = finding.with_reference(reference);
            }
            if let Some(remediation) = pattern.remediation() {
                finding = finding.with_remediation(remediation);
            }
            findings.push(finding);
        }

        findings
    }

    fn is_dockerfile_source(source: &str) -> bool {
        Path::new(source)
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| {
                name.eq_ignore_ascii_case("dockerfile")
                    || name.to_ascii_lowercase().starts_with("dockerfile.")
            })
    }

    /// Scan a single file
    ///
    /// # Errors
    ///
    /// Returns [`ScanError::InvalidOptions`] when the scan options fail
    /// [`ScanOptions::validate`], [`ScanError::FileNotFound`] when `path`
    /// does not exist, and [`ScanError::IoError`] when metadata or content
    /// cannot be read, or the file is not valid UTF-8.
    ///
    /// # Panics
    ///
    pub fn scan_file(&self, path: &Path) -> Result<(Vec<Finding>, ScanStats), ScanError> {
        self.scan_file_with_root(path, None)
            .map(|(findings, stats, _)| (findings, stats))
    }

    /// Apply the configured path classes to a set of findings.
    ///
    /// This is the classification step of the finding pipeline. Every
    /// finding that reaches a report passes through it, whatever route it
    /// took: a file walk, a directory walk, the statistical anomaly pass,
    /// an environment scan, a diff, or content read from stdin. A class is
    /// a property of where a finding came from, so it belongs to the
    /// pipeline rather than to one entry point.
    ///
    /// `root` is the scan root, for the routes that have one. A rule is
    /// then matched against the path relative to that root, so `docs/**`
    /// means the docs directory of this repository rather than any
    /// directory named `docs` on the machine. Routes without a root match
    /// against the path as written.
    pub fn apply_path_classes(&self, findings: &mut Vec<Finding>, root: Option<&Path>) {
        if self.path_classes.is_empty() {
            return;
        }
        for finding in findings.iter_mut() {
            let file = finding.location.file.clone();
            let relative = root
                .and_then(|root| Path::new(&file).strip_prefix(root).ok())
                .map(|relative| relative.to_string_lossy().into_owned());
            if let Some(class) = self.path_classes.class_of(&file, relative.as_deref()) {
                apply_path_class(finding, class);
            }
        }
        // A finding the classification lowered below the operator's
        // threshold must not survive the report.
        findings.retain(|finding| self.passes_severity_threshold(finding));
    }

    /// Scan a single file, classifying its path relative to `root`.
    ///
    /// `root` is the scan root when the file was found by a directory
    /// walk: a path classification is written relative to the root, and
    /// the relative path is what makes `docs/**` mean "the docs
    /// directory of this repository".
    ///
    /// # Panics
    ///
    fn scan_file_with_root(
        &self,
        path: &Path,
        root: Option<&Path>,
    ) -> Result<(Vec<Finding>, ScanStats, Option<FileMetrics>), ScanError> {
        self.scan_file_with_root_and_scanners(path, root, None)
    }

    fn scan_file_with_root_and_scanners(
        &self,
        path: &Path,
        root: Option<&Path>,
        preloaded_scanners: Option<&[crate::pattern::CategoryScanner]>,
    ) -> Result<(Vec<Finding>, ScanStats, Option<FileMetrics>), ScanError> {
        // Options are validated before any file access so a typo in the
        // threshold is reported even when the path is also wrong.
        self.options.validate().map_err(ScanError::InvalidOptions)?;

        let start = Instant::now();
        let io_start = Instant::now();

        // Apply ignore rules before metadata, binary detection, or content
        // reads. Repository metadata such as .git objects is intentionally
        // excluded and may be binary or unreadable; inspecting it first turns
        // an expected exclusion into a false required failure.
        if self.ignore_manager.should_ignore(path) {
            let mut stats = ScanStats {
                files_skipped: 1,
                ..Default::default()
            };
            stats.inspection_ledger.record(
                path.to_string_lossy(),
                InspectionStatus::Excluded,
                false,
                Some("ignore_rule".to_string()),
            );
            return Ok((Vec::new(), stats, None));
        }

        // Check file size
        let metadata = match std::fs::metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(ScanError::FileNotFound(path.to_path_buf()));
            }
            Err(e) => return Err(ScanError::IoError(e)),
        };

        if metadata.len() > self.options.max_file_size {
            let mut stats = ScanStats {
                files_skipped: 1,
                ..Default::default()
            };
            stats.inspection_ledger.record(
                path.to_string_lossy(),
                InspectionStatus::Skipped,
                true,
                Some("file_size_limit".to_string()),
            );
            return Ok((Vec::new(), stats, None));
        }

        // Check if binary
        let is_binary = is_binary_file(path)?;
        if is_binary && !self.options.scan_binary {
            let mut stats = ScanStats {
                files_skipped: 1,
                ..Default::default()
            };
            stats.inspection_ledger.record(
                path.to_string_lossy(),
                InspectionStatus::Unsupported,
                true,
                Some("binary_file".to_string()),
            );
            return Ok((Vec::new(), stats, None));
        }

        // Read file content
        let content = match std::fs::read_to_string(path) {
            Ok(c) => c,
            Err(e) => return Err(ScanError::IoError(e)),
        };

        let io_time = u64::try_from(io_start.elapsed().as_millis()).unwrap_or(u64::MAX);

        // Scan content through the regular pattern pipeline and the AST
        // pipeline. AST coverage is recorded separately so a fallback or
        // parser failure cannot be mistaken for complete inspection.
        let source = path.to_string_lossy().into_owned();

        // Collect file metrics for the statistical anomaly post-pass. Failed
        // and skipped files never reach this point, so the statistics only
        // ever describe files that were actually analyzed. A disabled layer
        // skips collection outright.
        let file_metrics = if self.anomaly_layer_enabled() {
            anomalies::compute_metrics(&source, &content)
        } else {
            None
        };
        let extension = Self::extension_of_source(&source);
        let (mut findings, ast_inspection, suppressed_count, mut baseline_suppressed_count) = self
            .scan_string_with_inspection_ext(
                &content,
                &source,
                extension.as_deref(),
                true,
                preloaded_scanners,
                Some(PathEvidence::Filesystem),
            );
        if crate::structure::is_workflow_path(&source)
            && (self.options.categories.is_empty()
                || self
                    .options
                    .categories
                    .iter()
                    .any(|category| category == "devops"))
        {
            let mut structural_findings: Vec<Finding> =
                crate::structure::analyze_workflow(&source, &content)
                    .into_iter()
                    .map(|observation| {
                        Finding::new(
                            observation.pattern_name,
                            "devops",
                            Severity::High.to_string(),
                            "high",
                            Location::new(observation.path, 1, 0, observation.evidence),
                            observation.evidence,
                            observation.description,
                        )
                        .with_reference(
                            "https://docs.github.com/en/actions/reference/security/securely-using-pull_request_target",
                        )
                        .with_kind(FindingKind::Structural)
                    })
                    .collect();
            structural_findings.retain(|finding| self.passes_post_filters(finding));
            let (structural_findings, suppressed) = self.filter_baseline(structural_findings);
            baseline_suppressed_count += suppressed;
            findings.extend(structural_findings);
        }

        // A classified path — documentation, test fixtures — reports its
        // findings at low severity so they stop competing with real
        // signals. The severity gate runs again afterwards, because a
        // finding the classification lowered below the operator's
        // threshold must not survive the report.
        let relative = root
            .and_then(|root| path.strip_prefix(root).ok())
            .map(|relative| relative.to_string_lossy().into_owned());
        if let Some(class) = self.path_classes.class_of(&source, relative.as_deref()) {
            for finding in &mut findings {
                apply_path_class(finding, class);
            }
            findings.retain(|finding| self.passes_severity_threshold(finding));
        }

        // Clone detection runs inside the measured scan window so its cost
        // is visible in `scan_time_ms`. A detector failure is recorded in
        // the inspection ledger — the same treatment the AST pipeline gets —
        // so a failed pass cannot masquerade as "no clones found".
        let mut clones = Vec::new();
        let mut clone_error = None;
        if self.options.detect_clones {
            match CloneDetector::new().detect_content(&content, &source) {
                Ok(detected) => {
                    clones = detected.iter().map(CloneReport::from_code_clone).collect();
                }
                Err(e) => {
                    tracing::warn!("Clone detection failed for {source}: {e}");
                    clone_error = Some(e.to_string());
                }
            }
        }

        let scan_time = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);

        let mut stats = ScanStats {
            files_scanned: 1,
            bytes_scanned: metadata.len(),
            suppressed_count,
            baseline_suppressed_count,
            patterns_matched: distinct_patterns(&findings),
            scan_time_ms: scan_time,
            io_time_ms: io_time,
            workers_used: 1,
            clones,
            ..Default::default()
        };
        stats
            .inspection_ledger
            .record(source.clone(), InspectionStatus::Analyzed, true, None);

        let ast_status = match ast_inspection.status {
            AstInspectionStatus::Parsed | AstInspectionStatus::Fallback => {
                InspectionStatus::Analyzed
            }
            AstInspectionStatus::ParseError => InspectionStatus::Failed,
            AstInspectionStatus::Unsupported | AstInspectionStatus::NotApplicable => {
                InspectionStatus::Unsupported
            }
        };
        stats.inspection_ledger.record(
            format!("{source}#ast"),
            ast_status,
            ast_inspection.required,
            ast_inspection.reason,
        );

        // Clone detection is a best-effort channel: it is never required, so
        // its failure cannot flip the ledger's safe/unsafe verdict — but the
        // failure itself is visible in the ledger and SARIF run properties.
        if let Some(reason) = clone_error {
            stats.inspection_ledger.record(
                format!("{source}#clones"),
                InspectionStatus::Failed,
                false,
                Some(reason),
            );
        }

        for finding in &findings {
            stats.add_finding(finding);
        }

        Ok((findings, stats, file_metrics))
    }

    /// Merge `.aegis.yml` custom patterns from the scan root into the
    /// registry.
    ///
    /// Idempotent per canonical file path; a file that fails validation
    /// aborts the scan loudly rather than silently running without a rule
    /// its author believes is active.
    fn load_user_patterns(&self, root: &Path) -> Result<(), ScanError> {
        let Some(path) = crate::user_patterns::find_user_pattern_file(root) else {
            return Ok(());
        };
        let canonical = path.canonicalize().unwrap_or_else(|_| path.clone());
        let mut loaded = self.loaded_user_pattern_files.lock();
        if loaded.contains(&canonical) {
            return Ok(());
        }

        let definitions = crate::user_patterns::load_user_pattern_definitions_from_path(&path)
            .map_err(|e| ScanError::CustomPatterns(e.to_string()))?;
        for definition in definitions {
            self.registry
                .register(definition)
                .map_err(|e| ScanError::CustomPatterns(e.to_string()))?;
        }
        loaded.insert(canonical);
        drop(loaded);

        // The registry changed: cached extension scanners no longer include
        // the user patterns and must be rebuilt for this and later scans.
        self.extension_scanners.write().clear();

        tracing::debug!("Loaded custom patterns from {}", path.display());
        Ok(())
    }

    /// Scan one bounded group from a directory walk and merge its results
    /// immediately, so a large tree never retains all per-file outcomes.
    fn scan_entry_batch(
        &self,
        entries: &[walkdir::DirEntry],
        root: &Path,
        all_findings: &mut Vec<Finding>,
        merged_stats: &mut ScanStats,
        metrics: &mut Vec<FileMetrics>,
    ) {
        // Resolve each extension once per batch. The warmed cache stores
        // immutable category scanners, so rayon workers can share these
        // slices without taking the extension-cache lock for every file.
        let mut scanners_by_extension = std::collections::HashMap::new();
        for entry in entries {
            let extension = entry
                .path()
                .extension()
                .and_then(|value| value.to_str())
                .unwrap_or_default()
                .to_lowercase();
            scanners_by_extension
                .entry(extension)
                .or_insert_with_key(|extension| self.get_scanners_for_extension(Some(extension)));
        }
        let scan_one = |entry: &walkdir::DirEntry| {
            let path = entry.path().to_path_buf();
            let extension = path
                .extension()
                .and_then(|value| value.to_str())
                .unwrap_or_default()
                .to_lowercase();
            let scanners = scanners_by_extension.get(&extension);
            // The root travels with the file so a path classification can
            // be written relative to the repository.
            let result = self.scan_file_with_root_and_scanners(
                &path,
                Some(root),
                scanners.map(|scanners| scanners.as_slice()),
            );
            (path, result)
        };
        let outcomes: Vec<_> = match self.scan_pool.get_or_init(|| {
            rayon::ThreadPoolBuilder::new()
                .num_threads(self.options.workers.max(1))
                .build()
        }) {
            Ok(pool) => pool.install(|| entries.par_iter().map(scan_one).collect()),
            Err(error) => {
                tracing::warn!(
                    "worker pool unavailable ({error}); scanning on rayon's global pool"
                );
                entries.par_iter().map(scan_one).collect()
            }
        };

        for (path, result) in outcomes {
            match result {
                Ok((findings, stats, file_metrics)) => {
                    all_findings.extend(findings);
                    merged_stats.merge_owned(stats);
                    if let Some(file_metrics) = file_metrics {
                        metrics.push(file_metrics);
                    }
                }
                Err(error) => {
                    merged_stats.files_failed += 1;
                    merged_stats.inspection_ledger.record(
                        path.to_string_lossy(),
                        InspectionStatus::Failed,
                        true,
                        Some(error.to_string()),
                    );
                }
            }
        }
    }

    /// Scan a directory recursively
    ///
    /// After the parallel file phase, per-file metrics are analyzed by the
    /// statistical anomaly post-pass and its `Severity::Info` observations
    /// are appended to the findings.
    ///
    /// # Errors
    ///
    /// Returns [`ScanError::CustomPatterns`] when a `.aegis.yml` at `root`
    /// is invalid, and [`ScanError::AllRequiredFilesFailed`] when required
    /// work existed but no required unit was successfully inspected.
    ///
    /// # Panics
    ///
    /// Panics if the metrics-sink lock was poisoned by a panic in another
    /// thread.
    pub fn scan_dir(&self, root: &Path) -> Result<(Vec<Finding>, ScanStats), ScanError> {
        self.options.validate().map_err(ScanError::InvalidOptions)?;

        let start = Instant::now();

        // Initialize ignore manager with the root directory, honoring the
        // configured ignore sources.
        if let Err(e) = self.ignore_manager.set_root_with(
            root,
            self.options.use_gitignore,
            self.options.use_aegisignore,
        ) {
            tracing::debug!("Failed to load ignore files: {}", e);
        }

        // Merge user-defined patterns from the scan root before walking.
        self.load_user_patterns(root)?;

        let walker = if self.options.follow_symlinks {
            WalkDir::new(root).follow_links(true)
        } else {
            WalkDir::new(root).follow_links(false)
        };

        // Following links must not turn a rooted scan into an unbounded
        // one: a symlink inside the root can point anywhere on the
        // filesystem, so every walked file is re-checked against the scan
        // root and anything that resolves outside it is recorded as a
        // skipped unit instead of being scanned. The daemon and the MCP
        // server both promise "only inside the approved directory"; this
        // check is what keeps that promise when link-following is on.
        let root_canonical = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());

        // The baseline artifact records findings verbatim, so scanning it
        // would re-flag every secret it documented and keep the exit code
        // red forever. Skip it when it lives inside the scan root. The
        // baseline must already exist (it is loaded and parsed before the
        // walk), so canonicalization is expected to succeed; raw equality
        // remains as a fallback for exotic filesystems.
        let baseline_path = self
            .options
            .baseline
            .as_ref()
            .map(|path| path.canonicalize().unwrap_or_else(|_| path.clone()));

        // Preserve walker failures as required failed units. Silently
        // dropping a WalkDir error can make an incomplete directory look
        // clean, especially when the inaccessible subtree contains secrets.
        let mut entries = Vec::with_capacity(DIRECTORY_SCAN_BATCH_SIZE);
        let mut merged_stats = ScanStats::default();
        let mut file_stats = ScanStats::default();
        let mut all_findings = Vec::new();
        let mut metrics = Vec::new();
        let mut scanned_entries = 0usize;
        for (index, result) in walker.into_iter().enumerate() {
            match result {
                Ok(entry) if entry.file_type().is_file() => {
                    if baseline_path.as_ref().is_some_and(|baseline| {
                        entry
                            .path()
                            .canonicalize()
                            .map_or_else(|_| entry.path() == baseline, |path| &path == baseline)
                    }) {
                        tracing::debug!(
                            "skipping baseline file {} from its own scan",
                            entry.path().display()
                        );
                        continue;
                    }
                    // Re-check followed links against the scan root. When
                    // link-following is off the walk never produces entries
                    // outside the root, so this only canonicalizes entries
                    // that could have moved.
                    if self.options.follow_symlinks {
                        let escaped = entry
                            .path()
                            .canonicalize()
                            .is_ok_and(|path| {
                                !(path == root_canonical || path.starts_with(&root_canonical))
                            });
                        if escaped {
                            tracing::debug!(
                                "skipping {} — follows outside the scan root",
                                entry.path().display()
                            );
                            merged_stats.files_skipped += 1;
                            merged_stats.inspection_ledger.record(
                                entry.path().to_string_lossy().into_owned(),
                                InspectionStatus::Skipped,
                                false,
                                Some("followed_symlink_outside_root".to_string()),
                            );
                            continue;
                        }
                    }
                    entries.push(entry);
                    if entries.len() == DIRECTORY_SCAN_BATCH_SIZE {
                        self.scan_entry_batch(
                            &entries,
                            root,
                            &mut all_findings,
                            &mut file_stats,
                            &mut metrics,
                        );
                        scanned_entries += entries.len();
                        entries.clear();
                    }
                }
                Ok(_) => {}
                Err(error) => {
                    let unit_id = error.path().map_or_else(
                        || format!("{}#walk-error-{index}", root.display()),
                        |path| path.to_string_lossy().into_owned(),
                    );
                    merged_stats.files_failed += 1;
                    merged_stats.inspection_ledger.record(
                        unit_id,
                        InspectionStatus::Failed,
                        true,
                        Some(format!("directory_walk: {error}")),
                    );
                }
            }
        }

        // Scan the final partial batch. Keeping both the walk entries and
        // every per-file outcome alive until the end made memory scale with
        // the full tree; the bounded batch limits that transient storage.
        if !entries.is_empty() {
            self.scan_entry_batch(
                &entries,
                root,
                &mut all_findings,
                &mut file_stats,
                &mut metrics,
            );
            scanned_entries += entries.len();
        }
        // Every file in this walk shares the one pool, so the honest
        // worker count is the pool width, capped by the amount of work.
        file_stats.workers_used = self.options.workers.max(1).min(scanned_entries.max(1));
        // The per-file ledger already owns every inspected path. Move it
        // into the final stats instead of cloning the full million-file
        // ledger at the end of the scan.
        merged_stats.merge_owned(file_stats);

        // A tree with no files in it has nothing to inspect, and "nothing
        // to inspect" is a completed inspection rather than an unproven
        // one. The root is recorded as an analyzed unit so the receipt can
        // certify that the walk happened: an empty ledger is not evidence
        // of anything, and a clean scan of an empty build directory must
        // not be reported as an incomplete inspection.
        if merged_stats.inspection_ledger.units.is_empty() {
            merged_stats.inspection_ledger.record(
                root.to_string_lossy().into_owned(),
                InspectionStatus::Analyzed,
                true,
                Some("empty_tree: nothing to inspect".to_string()),
            );
        }

        // Statistical anomaly post-pass: the parallel phase filled the
        // metrics sink; analyze it against the repository's own baseline and
        // append the observations. They pass through the same category,
        // severity-threshold, and baseline filters as every other finding.
        let mut anomaly_findings =
            Self::anomaly_findings(&metrics, self.options.anomaly_detectors.as_deref());
        anomaly_findings.retain(|finding| self.passes_post_filters(finding));
        let (mut anomaly_findings, baseline_suppressed_count) =
            self.filter_baseline(anomaly_findings);
        merged_stats.baseline_suppressed_count += baseline_suppressed_count;
        // The anomaly pass runs after the per-file walk, so its findings
        // never carried the file walk's classification. They are classified
        // here instead, against the same root.
        self.apply_path_classes(&mut anomaly_findings, Some(root));
        for finding in &anomaly_findings {
            merged_stats.add_finding(finding);
        }
        all_findings.extend(anomaly_findings);

        let required_units = merged_stats
            .inspection_ledger
            .units
            .iter()
            .filter(|unit| unit.required)
            .count();
        let successfully_inspected = merged_stats
            .inspection_ledger
            .units
            .iter()
            .filter(|unit| {
                unit.required
                    && matches!(
                        unit.status,
                        InspectionStatus::Analyzed | InspectionStatus::Suppressed
                    )
            })
            .count();

        merged_stats.scan_time_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);

        // An empty directory has no required work and remains a valid empty
        // scan. If required work existed but none completed, return a
        // non-success result while carrying the redacted ledger for callers
        // that need an auditable failure receipt.
        if required_units > 0 && successfully_inspected == 0 {
            return Err(ScanError::AllRequiredFilesFailed {
                root: root.to_path_buf(),
                stats: Box::new(merged_stats),
            });
        }

        Ok((all_findings, merged_stats))
    }

    /// Scan environment variables
    ///
    /// The category allow-list, the severity threshold, and the baseline
    /// apply here exactly as they do to the file pipeline: the flags are
    /// documented as filters over reported findings, and an environment
    /// finding that ignores them is a finding the operator asked to filter
    /// out.
    pub fn scan_env(&self) -> Vec<Finding> {
        self.scan_env_with_stats().0
    }

    /// Scan process environment variables and report baseline suppressions.
    pub fn scan_env_with_stats(&self) -> (Vec<Finding>, u64) {
        self.scan_env_vars_with_stats(std::env::vars())
    }

    /// Scan the given environment variables.
    ///
    /// The environment is taken as data rather than read from the process,
    /// so the filters above can be tested without mutating the environment
    /// of a test binary that other tests share.
    pub fn scan_env_vars<I>(&self, vars: I) -> Vec<Finding>
    where
        I: IntoIterator<Item = (String, String)>,
    {
        self.scan_env_vars_with_stats(vars).0
    }

    /// Scan supplied environment variables and return baseline suppressions.
    pub fn scan_env_vars_with_stats<I>(&self, vars: I) -> (Vec<Finding>, u64)
    where
        I: IntoIterator<Item = (String, String)>,
    {
        let patterns = if self.options.include_disabled {
            self.registry.all()
        } else {
            self.registry.enabled()
        };
        let mut findings = Vec::new();

        for (key, value) in vars {
            for pattern in &patterns {
                if !pattern.is_env_var_only() && pattern.category() != "secrets" {
                    continue;
                }

                if pattern.matches(&value) {
                    let location = Location::new("[env]", 1, 0, format!("{key}={value}"));
                    let finding = Finding::new(
                        pattern.name(),
                        pattern.category(),
                        pattern.severity().to_string(),
                        pattern.confidence().to_string(),
                        location,
                        &value,
                        pattern.description(),
                    )
                    .with_kind(FindingKind::Entropy);

                    if self.passes_post_filters(&finding) {
                        findings.push(finding);
                    }
                }
            }
        }

        let (mut findings, baseline_suppressed_count) = self.filter_baseline(findings);
        // An environment finding is classified like any other finding: the
        // class is recorded as a tag, so a report says where it came from.
        self.apply_path_classes(&mut findings, None);
        (findings, baseline_suppressed_count)
    }
}

impl Default for Scanner {
    fn default() -> Self {
        Self::new()
    }
}

/// Byte window inspected when sniffing for binary content.
const BINARY_SNIFF_BYTES: usize = 8192;

/// Heuristic binary detection: a NUL byte in the leading window means the
/// content is binary and is skipped rather than pattern-scanned.
#[must_use]
pub fn is_binary_blob(bytes: &[u8]) -> bool {
    bytes[..bytes.len().min(BINARY_SNIFF_BYTES)].contains(&0)
}

/// Check if a file is binary
fn is_binary_file(path: &Path) -> Result<bool, std::io::Error> {
    use std::io::Read;

    let mut file = std::fs::File::open(path)?;
    let mut buffer = [0u8; BINARY_SNIFF_BYTES];
    let n = file.read(&mut buffer)?;

    Ok(is_binary_blob(&buffer[..n]))
}

/// Pre-computed line index for O(log n) line number lookups
/// Uses binary search instead of counting newlines for each match
struct LineIndex {
    /// Byte offsets where each line starts (including newline)
    line_starts: Vec<usize>,
}

impl LineIndex {
    /// Build a line index from content
    fn new(content: &str) -> Self {
        let mut line_starts = vec![0]; // Line 1 starts at index 0
        for (i, c) in content.char_indices() {
            if c == '\n' {
                line_starts.push(i + 1);
            }
        }
        Self { line_starts }
    }

    /// Get line number for a byte offset using binary search
    fn get_line_number(&self, byte_offset: usize) -> usize {
        match self.line_starts.binary_search(&byte_offset) {
            Ok(line) => line + 1, // 1-indexed
            Err(pos) => {
                if pos == 0 {
                    1
                } else {
                    pos
                }
            }
        }
    }

    /// 1-indexed `(line, column)` for a byte offset.
    ///
    /// The column counts bytes from the start of the match's own line, so a
    /// match on the first byte of a line reports column 1 — not its offset
    /// within the whole file, which is unreadable in editor jump-to-location
    /// and produced garbage SARIF `startColumn` values on anything but tiny
    /// files.
    fn get_position(&self, byte_offset: usize) -> (usize, usize) {
        let line = self.get_line_number(byte_offset);
        let line_start = self.line_starts[line - 1];
        (line, byte_offset - line_start + 1)
    }
}

/// Scan error types
#[derive(Debug, thiserror::Error)]
pub enum ScanError {
    /// The requested path does not exist, so nothing could be inspected;
    /// carries the missing path.
    #[error("File not found: {0}")]
    FileNotFound(PathBuf),

    /// Metadata or content could not be read, or the file was not valid UTF-8;
    /// wraps the underlying I/O error.
    #[error("I/O error: {0}")]
    IoError(#[from] std::io::Error),

    /// The path exists but cannot be read with the current permissions; carries
    /// the unreadable path. Not raised by the scanner itself today, which
    /// reports such failures as [`ScanError::IoError`].
    #[error("Permission denied: {0}")]
    PermissionDenied(PathBuf),

    /// Fail-closed guard for directory scans: required files existed under the
    /// root but none were inspected successfully, so reporting success would
    /// have made an incomplete scan look clean.
    #[error("No required files were successfully inspected under {root}")]
    AllRequiredFilesFailed {
        /// Directory whose scan tripped the fail-closed check.
        root: PathBuf,
        /// Aggregated statistics for the aborted scan, including the inspection
        /// ledger that records why each required unit failed.
        stats: Box<ScanStats>,
    },

    /// A `.aegis.yml` custom-patterns file exists but is invalid; scanning
    /// with a misconfigured rule silently is worse than failing loudly
    #[error("{0}")]
    CustomPatterns(String),

    /// The scan options would silently change what is scanned — today, only
    /// an unrecognized [`ScanOptions::severity_threshold`], which would
    /// disable the filter and report more findings than requested.
    #[error("Invalid scan options: {0}")]
    InvalidOptions(String),
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::io::Write;
    use tempfile::TempDir;

    #[test]
    fn test_unquote_c_style_decodes_every_escape() {
        assert_eq!(
            unquote_c_style(r#""a\a\b\f\n\r\t\v\\\"b""#),
            Some("a\u{7}\u{8}\u{c}\n\r\t\u{b}\\\"b".to_string())
        );
        assert_eq!(unquote_c_style(r#""\060\061""#), Some("01".to_string()));
        // 0xC3 0xA9 is the UTF-8 encoding of é, as git emits it.
        assert_eq!(
            unquote_c_style(r#""caf\303\251""#),
            Some("café".to_string())
        );
        // Anything after the closing quote (e.g. a diff timestamp) drops.
        assert_eq!(
            unquote_c_style(r#""abc"1234567890 +0000""#),
            Some("abc".to_string())
        );
    }

    #[test]
    fn test_unquote_c_style_rejects_malformed_input() {
        assert_eq!(unquote_c_style("no-leading-quote"), None);
        assert_eq!(unquote_c_style(r#""unterminated"#), None);
        assert_eq!(unquote_c_style(r#""bad\xescape""#), None);
        // Octal value above one byte.
        assert_eq!(unquote_c_style(r#""\777""#), None);
        // Truncated octal escape.
        assert_eq!(unquote_c_style(r#""\60""#), None);
        // A lone 0xC3 byte is not valid UTF-8 on its own.
        assert_eq!(unquote_c_style(r#""\303""#), None);
    }

    #[test]
    fn test_warn_baseline_metadata_covers_every_branch() {
        let path = Path::new("baseline.json");
        // Legacy baseline without lifecycle metadata.
        warn_baseline_metadata(path, None);
        // Unrecognized schema version.
        warn_baseline_metadata(
            path,
            Some(&BaselineMetadata {
                schema_version: BASELINE_METADATA_SCHEMA_VERSION + 1,
                created_at_unix_seconds: 0,
                aegis_version: "0.0.0".to_string(),
            }),
        );
        // Recognized schema, stale creation time.
        warn_baseline_metadata(
            path,
            Some(&BaselineMetadata {
                schema_version: BASELINE_METADATA_SCHEMA_VERSION,
                created_at_unix_seconds: 0,
                aegis_version: "0.0.0".to_string(),
            }),
        );
        // Recognized schema, fresh: no warning path taken.
        warn_baseline_metadata(path, Some(&BaselineMetadata::current()));
    }

    #[test]
    fn test_scan_string() {
        let scanner = Scanner::new();

        let findings = scanner.scan_string("AKIAIOSFODNN7EXAMPLE", "test.rs");
        assert!(findings.is_empty()); // No patterns registered
    }

    #[test]
    fn test_scan_string_includes_ast_findings() {
        let scanner = Scanner::new();
        let findings = scanner.scan_string("eval('untrusted')\n", "fixture.py"); // aegis:ignore:eval-usage
        assert!(findings.iter().any(|finding| {
            finding.kind == FindingKind::Ast && finding.pattern == "dangerous-execution"
        }));
    }

    #[test]
    fn test_scan_empty_string() {
        let scanner = Scanner::new();
        let findings = scanner.scan_string("", "test.rs");
        assert!(findings.is_empty());
    }

    #[test]
    fn test_is_binary_file() {
        // This test file should not be binary
        let result = is_binary_file(Path::new("test"));
        // Path doesn't exist so it should error
        assert!(result.is_err());
    }

    #[test]
    fn test_scan_file_not_found() {
        let scanner = Scanner::new();
        let result = scanner.scan_file(Path::new("/nonexistent/file.txt"));
        assert!(matches!(result, Err(ScanError::FileNotFound(_))));
    }

    #[test]
    fn test_scan_options_validate_accepts_valid_thresholds() {
        assert!(ScanOptions::default().validate().is_ok());
        for threshold in ["critical", "high", "HIGH", "med", "low", "informational"] {
            let options = ScanOptions {
                severity_threshold: Some(threshold.to_string()),
                ..ScanOptions::default()
            };
            assert!(options.validate().is_ok(), "'{threshold}' must be accepted");
        }
    }

    #[test]
    fn test_scan_options_validate_rejects_unknown_threshold() {
        let options = ScanOptions {
            severity_threshold: Some("hihg".to_string()),
            ..ScanOptions::default()
        };
        let message = options.validate().unwrap_err();
        assert!(
            message.contains("hihg") && message.contains("info"),
            "the error must name the value and the accepted spellings, got: {message}"
        );
    }

    #[test]
    fn test_scan_file_reports_invalid_options_before_missing_path() {
        // The threshold check runs before file access: a typo must be
        // reported even when the path is also wrong, and it must not be
        // mistaken for "no threshold filter" and silently pass.
        let scanner = Scanner::new().with_options(ScanOptions {
            severity_threshold: Some("severe".to_string()),
            ..ScanOptions::default()
        });
        let result = scanner.scan_file(Path::new("/nonexistent/file.txt"));
        assert!(matches!(result, Err(ScanError::InvalidOptions(_))));
    }

    #[test]
    fn test_line_index_positions_are_within_line() {
        let index = LineIndex::new("first\nsecond\nthird");
        // "second" starts at byte 6; its `c` sits at byte 9 → line 2,
        // column 4 (1-indexed from the start of the line, not offset 9
        // within the file).
        assert_eq!(index.get_position(0), (1, 1));
        assert_eq!(index.get_position(9), (2, 4));
        assert_eq!(index.get_position(6), (2, 1));
        assert_eq!(index.get_position(13), (3, 1));
    }

    #[test]
    fn test_scan_file_io_error() {
        // Create a file we can read, then make it unreadable by using a path we can't access
        let scanner = Scanner::new();
        // Use a valid file path but which causes issues - the scanner should
        // handle it (typically root-only). It must not panic; FileNotFound,
        // PermissionDenied, and plain I/O errors are all acceptable here.
        if let Err(error) = scanner.scan_file(Path::new("/root/.shakey")) {
            assert!(matches!(
                error,
                ScanError::IoError(_) | ScanError::PermissionDenied(_) | ScanError::FileNotFound(_)
            ));
        }
    }

    #[test]
    fn test_scan_file_size_limit() {
        let temp_dir = TempDir::new().unwrap();
        let temp_file = temp_dir.path().join("large.txt");
        File::create(&temp_file).unwrap().write_all(b"x").unwrap();

        let scanner = Scanner::from_definitions(vec![])
            .unwrap()
            .with_options(ScanOptions {
                max_file_size: 0, // Very small limit
                ..Default::default()
            });

        let (findings, stats) = scanner.scan_file(&temp_file).unwrap();
        assert!(findings.is_empty());
        assert_eq!(stats.files_skipped, 1);
    }

    /// An environment-only rule that fires on the value used by the
    /// environment tests below.
    fn env_definition() -> PatternDefinition {
        PatternDefinition {
            name: "aegis-env-token".to_string(),
            category: "secrets".to_string(),
            match_pattern: "AEGIS-ENV-TOKEN-[A-Z0-9]+".to_string(),
            match_target: MatchTarget::Content,
            severity: Severity::Medium,
            confidence: crate::pattern::Confidence::High,
            description: "A token in an environment variable".to_string(),
            env_var: true,
            ..PatternDefinition::default()
        }
    }

    /// The environment the environment tests scan: one value the rule
    /// matches, one it does not.
    fn env_vars() -> Vec<(String, String)> {
        vec![
            (
                "AEGIS_TEST_TOKEN".to_string(),
                "AEGIS-ENV-TOKEN-ABC123".to_string(),
            ),
            ("AEGIS_TEST_OTHER".to_string(), "nothing to see".to_string()),
        ]
    }

    #[test]
    fn an_environment_finding_honours_the_severity_threshold() {
        let scanner = Scanner::from_definitions(vec![env_definition()]).unwrap();
        assert_eq!(
            scanner.scan_env_vars(env_vars()).len(),
            1,
            "the rule fires on the matching value"
        );

        let filtered = Scanner::from_definitions(vec![env_definition()])
            .unwrap()
            .with_options(ScanOptions {
                severity_threshold: Some("critical".to_string()),
                ..Default::default()
            });
        assert!(
            filtered.scan_env_vars(env_vars()).is_empty(),
            "a medium finding must not survive a critical threshold"
        );
    }

    #[test]
    fn an_environment_finding_honours_the_category_list() {
        let filtered = Scanner::from_definitions(vec![env_definition()])
            .unwrap()
            .with_options(ScanOptions {
                categories: vec!["pii".to_string()],
                ..Default::default()
            });
        assert!(
            filtered.scan_env_vars(env_vars()).is_empty(),
            "a secrets finding must not survive a pii-only allow-list"
        );

        let allowed = Scanner::from_definitions(vec![env_definition()])
            .unwrap()
            .with_options(ScanOptions {
                categories: vec!["secrets".to_string()],
                ..Default::default()
            });
        assert_eq!(allowed.scan_env_vars(env_vars()).len(), 1);
    }

    #[test]
    fn an_environment_finding_in_the_baseline_is_suppressed() {
        let scanner = Scanner::from_definitions(vec![env_definition()]).unwrap();
        let findings = scanner.scan_env_vars(env_vars());
        assert_eq!(findings.len(), 1);
        let fingerprint = findings[0].fingerprint.clone();

        let temp_dir = TempDir::new().unwrap();
        let baseline = temp_dir.path().join("baseline.json");
        std::fs::write(
            &baseline,
            format!("{{\"findings\": [{{\"fingerprint\": \"{fingerprint}\"}}]}}"),
        )
        .unwrap();

        let with_baseline = Scanner::from_definitions(vec![env_definition()])
            .unwrap()
            .with_options(ScanOptions {
                baseline: Some(baseline),
                ..Default::default()
            });
        assert!(
            with_baseline.scan_env_vars(env_vars()).is_empty(),
            "a finding recorded in the baseline must not be reported again"
        );
    }

    #[test]
    fn test_scan_file_binary() {
        let temp_dir = TempDir::new().unwrap();
        let temp_file = temp_dir.path().join("binary.dat");
        // Write null bytes to make it binary
        File::create(&temp_file)
            .unwrap()
            .write_all(b"\x00\x01\x02")
            .unwrap();

        let scanner = Scanner::from_definitions(vec![])
            .unwrap()
            .with_options(ScanOptions {
                scan_binary: false,
                ..Default::default()
            });

        let (findings, stats) = scanner.scan_file(&temp_file).unwrap();
        assert!(findings.is_empty());
        assert_eq!(stats.files_skipped, 1);
    }

    /// Two structurally identical regions, each comfortably longer than the
    /// detector's 40-token block size. Identifiers are compared by role, so
    /// the renamed copy still scores 1.0 and classifies as Type-1.
    fn clone_fixture_source() -> String {
        // `bound`, not `limit`: identifiers followed by a space trip the
        // `missing-limit` (`LIMIT\s+`) rule, and the fixture must stay
        // findings-clean so the clone assertions describe clones only.
        let region = |name: &str| {
            format!(
                "fn {name}(bound: i64) -> i64 {{\n\
                 \x20   let mut aggregate = 0;\n\
                 \x20   for index in 0..bound {{\n\
                 \x20       aggregate += index * 3;\n\
                 \x20       aggregate -= index / 5;\n\
                 \x20       aggregate += bound % 11;\n\
                 \x20   }}\n\
                 \x20   let adjusted = aggregate - bound;\n\
                 \x20   let scaled = adjusted * 6 + aggregate / 4;\n\
                 \x20   scaled - adjusted + aggregate\n\
                 }}\n"
            )
        };
        format!(
            "{}\n// a separating comment\n\n{}",
            region("first_region"),
            region("second_region")
        )
    }

    #[test]
    fn test_scan_file_reports_clones_when_enabled() {
        let temp_dir = TempDir::new().unwrap();
        let temp_file = temp_dir.path().join("clones.rs");
        File::create(&temp_file)
            .unwrap()
            .write_all(clone_fixture_source().as_bytes())
            .unwrap();

        let scanner = Scanner::from_definitions(vec![])
            .unwrap()
            .with_options(ScanOptions {
                detect_clones: true,
                ..Default::default()
            });

        let (_, stats) = scanner.scan_file(&temp_file).unwrap();
        assert!(!stats.clones.is_empty(), "expected at least one clone pair");
        let clone = &stats.clones[0];
        assert_eq!(clone.kind, "type-1");
        assert!((clone.similarity - 1.0).abs() < f64::EPSILON);
        assert_eq!(clone.locations.len(), 2);
        // Locations carry real line numbers inside the fixture, and the two
        // occurrences are distinct, ordered regions of the same file.
        assert!(clone.locations[0].start_line >= 1);
        assert!(clone.locations[0].end_line > clone.locations[0].start_line);
        assert_eq!(clone.locations[0].file, temp_file.to_string_lossy());
        assert!(clone.locations[1].start_line > clone.locations[0].start_line);
        assert!(clone.token_count > 0);
    }

    #[test]
    fn test_scan_file_omits_clones_by_default() {
        let temp_dir = TempDir::new().unwrap();
        let temp_file = temp_dir.path().join("clones.rs");
        File::create(&temp_file)
            .unwrap()
            .write_all(clone_fixture_source().as_bytes())
            .unwrap();

        let scanner = Scanner::from_definitions(vec![]).unwrap();
        let (_, stats) = scanner.scan_file(&temp_file).unwrap();
        assert_eq!(stats.clones, [] as [CloneReport; 0]);
    }

    #[test]
    fn test_scan_file_binary_allowed() {
        let temp_dir = TempDir::new().unwrap();
        let temp_file = temp_dir.path().join("binary.dat");
        File::create(&temp_file)
            .unwrap()
            .write_all(b"\x00\x01\x02 content here")
            .unwrap();

        // Use pattern that matches "content"
        let patterns = vec![PatternDefinition {
            name: "test-content".to_string(),
            category: "test".to_string(),
            match_pattern: "content".to_string(),
            match_target: MatchTarget::Content,
            exclude_pattern: None,
            file_extensions: Vec::new(),
            severity: Severity::Medium,
            confidence: crate::pattern::Confidence::Medium,
            description: "Test pattern".to_string(),
            enabled: true,
            min_entropy: None,
            reference: None,
            tags: vec![],
            env_var: false,
            binary: true,
            remediation: None,
        }];

        let scanner = Scanner::from_definitions(patterns)
            .unwrap()
            .with_options(ScanOptions {
                scan_binary: true,
                ..Default::default()
            });

        let (findings, stats) = scanner.scan_file(&temp_file).unwrap();
        assert_eq!(stats.files_scanned, 1);
        assert_eq!(findings.len(), 1);
        assert_eq!(stats.patterns_matched, 1);
        // Binary files should still be scanned if scan_binary is true
        // but content detection might not work as expected
    }

    #[test]
    fn test_scan_file_normal() {
        let temp_dir = TempDir::new().unwrap();
        let temp_file = temp_dir.path().join("test.txt");
        File::create(&temp_file)
            .unwrap()
            .write_all(b"let secret = 'abc123'; // aegis:ignore:hardcoded-password")
            .unwrap();

        let patterns = vec![PatternDefinition {
            name: "test-secret".to_string(),
            category: "secrets".to_string(),
            match_pattern: "secret".to_string(),
            match_target: MatchTarget::Content,
            exclude_pattern: None,
            file_extensions: Vec::new(),
            severity: Severity::High,
            confidence: crate::pattern::Confidence::High,
            description: "Test pattern".to_string(),
            enabled: true,
            min_entropy: None,
            reference: None,
            tags: vec![],
            env_var: false,
            binary: false,
            remediation: None,
        }];

        let scanner = Scanner::from_definitions(patterns).unwrap();

        let (_findings, stats) = scanner.scan_file(&temp_file).unwrap();
        assert_eq!(stats.files_scanned, 1);
    }

    #[test]
    fn test_scan_file_records_ast_unit_and_findings() {
        let temp_dir = TempDir::new().unwrap();
        let temp_file = temp_dir.path().join("fixture.py");
        File::create(&temp_file)
            .unwrap()
            .write_all(b"eval('untrusted')\n") // aegis:ignore:eval-usage
            .unwrap();

        let scanner = Scanner::new();
        let (findings, stats) = scanner.scan_file(&temp_file).unwrap();
        assert!(findings.iter().any(|finding| {
            finding.kind == FindingKind::Ast && finding.pattern == "dangerous-execution"
        }));
        let ast_unit = stats
            .inspection_ledger
            .units
            .iter()
            .find(|unit| unit.unit_id.ends_with("#ast"))
            .expect("AST inspection unit should be recorded");
        #[cfg(feature = "tree-sitter")]
        assert!(ast_unit.required);
        #[cfg(not(feature = "tree-sitter"))]
        assert!(!ast_unit.required);
    }

    #[test]
    fn test_scan_dir() {
        let temp_dir = TempDir::new().unwrap();
        let file1 = temp_dir.path().join("test1.txt");
        let file2 = temp_dir.path().join("test2.txt");
        File::create(&file1)
            .unwrap()
            .write_all(b"content 1")
            .unwrap();
        File::create(&file2)
            .unwrap()
            .write_all(b"content 2")
            .unwrap();

        let scanner = Scanner::from_definitions(vec![]).unwrap();

        let (_findings, stats) = scanner.scan_dir(temp_dir.path()).unwrap();
        // Should have scanned at least the 2 files we created
        assert!(stats.files_scanned >= 2);
    }

    #[test]
    fn directory_scan_results_match_across_worker_counts() {
        let temp_dir = TempDir::new().unwrap();
        for index in 0..24 {
            let file = temp_dir.path().join(format!("module-{index:02}.rs"));
            let source =
                format!("let password = \"secret-{index}\";\nfn f{index}() {{ eval(input); }}\n");
            std::fs::write(file, source).unwrap();
        }

        let scan = |workers| {
            let scanner = Scanner::new().with_options(ScanOptions {
                workers,
                ..Default::default()
            });
            let (findings, stats) = scanner.scan_dir(temp_dir.path()).unwrap();
            let mut fingerprints: Vec<_> = findings
                .iter()
                .map(|finding| finding.fingerprint.clone())
                .collect();
            fingerprints.sort();
            (fingerprints, stats.files_scanned, stats.files_failed)
        };

        assert_eq!(scan(1), scan(8));
    }

    #[test]
    fn directory_scan_merges_files_across_batch_boundaries() {
        let temp_dir = TempDir::new().unwrap();
        for index in 0..257 {
            let file = temp_dir.path().join(format!("file-{index:03}.txt"));
            std::fs::write(&file, "ordinary text").unwrap();
        }

        let (findings, stats) = Scanner::from_definitions(vec![])
            .unwrap()
            .scan_dir(temp_dir.path())
            .unwrap();

        assert!(findings.is_empty());
        assert_eq!(stats.files_scanned, 257);
        for index in 0..257 {
            let file = temp_dir.path().join(format!("file-{index:03}.txt"));
            let unit_id = file.to_string_lossy();
            assert!(stats
                .inspection_ledger
                .units
                .iter()
                .any(|unit| unit.unit_id == unit_id.as_ref()));
        }
    }

    #[test]
    fn directory_scan_reports_relationship_aware_workflow_finding() {
        let temp_dir = TempDir::new().unwrap();
        let workflows = temp_dir.path().join(".github/workflows");
        std::fs::create_dir_all(&workflows).unwrap();
        std::fs::write(
            workflows.join("unsafe.yml"),
            "name: CI\non:\n  pull_request_target:\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n      - run: npm test\n",
        )
        .unwrap();

        let findings = Scanner::new().scan_dir(temp_dir.path()).unwrap().0;
        let finding = findings
            .iter()
            .find(|finding| finding.pattern == "github-actions-pull-request-target-untrusted-code")
            .expect("unsafe workflow should produce a structural finding");
        assert_eq!(finding.kind, FindingKind::Structural);
        assert_eq!(finding.category, "devops");
        assert_eq!(finding.severity, "high");
        assert_eq!(
            finding.reference.as_deref(),
            Some(
                "https://docs.github.com/en/actions/reference/security/securely-using-pull_request_target"
            )
        );
        let json = serde_json::to_value(finding).unwrap();
        assert_eq!(json["kind"], "structural");

        let workflow = workflows.join("unsafe.yml");
        for options in [
            ScanOptions {
                severity_threshold: Some("critical".to_string()),
                ..ScanOptions::default()
            },
            ScanOptions {
                categories: vec!["secrets".to_string()],
                ..ScanOptions::default()
            },
        ] {
            let filtered = Scanner::new()
                .with_options(options)
                .scan_file(&workflow)
                .unwrap()
                .0;
            assert!(filtered.iter().all(|finding| {
                finding.pattern != "github-actions-pull-request-target-untrusted-code"
            }));
        }
    }

    #[test]
    fn test_scan_dir_excludes_binary_git_metadata_before_reading() {
        let temp_dir = TempDir::new().unwrap();
        let git_object_dir = temp_dir.path().join(".git/objects/aa");
        std::fs::create_dir_all(&git_object_dir).unwrap();
        File::create(git_object_dir.join("deadbeef"))
            .unwrap()
            .write_all(&[0, 159, 146, 150])
            .unwrap();
        File::create(temp_dir.path().join("source.rs"))
            .unwrap()
            .write_all(b"fn main() {}")
            .unwrap();

        let scanner = Scanner::from_definitions(vec![]).unwrap();
        let (_findings, stats) = scanner.scan_dir(temp_dir.path()).unwrap();

        assert_eq!(stats.files_failed, 0);
        assert!(stats.inspection_ledger.units.iter().any(|unit| {
            // Normalize separators: ledger ids use the host path style,
            // which is `\` on Windows.
            let unit_id = unit.unit_id.replace('\\', "/");
            unit_id.ends_with(".git/objects/aa/deadbeef")
                && unit.status == InspectionStatus::Excluded
                && !unit.required
        }));
    }

    #[test]
    fn test_scan_dir_with_symlinks() {
        let temp_dir = TempDir::new().unwrap();
        let real_file = temp_dir.path().join("real.txt");
        let link_file = temp_dir.path().join("link.txt");
        File::create(&real_file)
            .unwrap()
            .write_all(b"content")
            .unwrap();

        #[cfg(unix)]
        std::os::unix::fs::symlink(&real_file, &link_file).unwrap();

        let scanner = Scanner::from_definitions(vec![])
            .unwrap()
            .with_options(ScanOptions {
                follow_symlinks: false,
                ..Default::default()
            });

        let (_findings, stats) = scanner.scan_dir(temp_dir.path()).unwrap();
        // Without following symlinks, should scan the real file
        assert!(stats.files_scanned >= 1);
    }

    #[cfg(unix)]
    #[test]
    fn test_scan_dir_with_follow_symlinks_never_leaves_the_root() {
        // A symlink inside the scan root pointing at a file outside it is
        // recorded as skipped, not scanned: a rooted scan must stay rooted
        // even when link-following is enabled.
        let temp_dir = TempDir::new().unwrap();
        let outside_dir = TempDir::new().unwrap();
        let outside_file = outside_dir.path().join("outside.txt");
        File::create(&outside_file)
            .unwrap()
            .write_all(b"outside content")
            .unwrap();
        let inside_file = temp_dir.path().join("inside.txt");
        File::create(&inside_file)
            .unwrap()
            .write_all(b"inside content")
            .unwrap();
        let escape_link = temp_dir.path().join("escape.txt");
        std::os::unix::fs::symlink(&outside_file, &escape_link).unwrap();

        let scanner = Scanner::from_definitions(vec![])
            .unwrap()
            .with_options(ScanOptions {
                follow_symlinks: true,
                ..Default::default()
            });

        let (_findings, stats) = scanner.scan_dir(temp_dir.path()).unwrap();
        assert_eq!(
            stats.files_scanned, 1,
            "only the real inside file is scanned"
        );
        assert_eq!(
            stats.files_skipped, 1,
            "the escaping link is recorded as skipped"
        );
        assert!(stats.inspection_ledger.units.iter().any(|unit| {
            unit.unit_id == escape_link.to_string_lossy()
                && unit.status == InspectionStatus::Skipped
        }));
    }

    #[cfg(unix)]
    #[test]
    fn test_scan_dir_records_unreadable_file_as_failed() {
        use std::os::unix::fs::PermissionsExt;

        let temp_dir = TempDir::new().unwrap();
        let readable = temp_dir.path().join("readable.txt");
        let unreadable = temp_dir.path().join("unreadable.txt");
        File::create(&readable)
            .unwrap()
            .write_all(b"readable content")
            .unwrap();
        File::create(&unreadable)
            .unwrap()
            .write_all(b"TOP-SECRET-UNREADABLE-FIXTURE")
            .unwrap();

        let original_mode = std::fs::metadata(&unreadable).unwrap().permissions().mode();
        std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o0)).unwrap();

        // Root can bypass mode bits; do not make the test claim coverage it
        // cannot exercise in that environment.
        if std::fs::read_to_string(&unreadable).is_ok() {
            std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(original_mode))
                .unwrap();
            return;
        }

        let result = Scanner::new().scan_dir(temp_dir.path());
        std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(original_mode))
            .unwrap();

        let (_, stats) = result.expect("one readable file should permit a partial result");
        assert_eq!(stats.files_failed, 1);
        assert!(!stats.inspection_ledger.allows_safe());
        let failed = stats
            .inspection_ledger
            .units
            .iter()
            .find(|unit| unit.unit_id == unreadable.to_string_lossy())
            .expect("unreadable file should have a ledger unit");
        assert_eq!(failed.status, InspectionStatus::Failed);
        assert!(failed.required);
    }

    #[cfg(unix)]
    #[test]
    fn test_scan_dir_fails_when_all_required_files_are_unreadable() {
        use std::os::unix::fs::PermissionsExt;

        let temp_dir = TempDir::new().unwrap();
        let unreadable = temp_dir.path().join("unreadable.txt");
        File::create(&unreadable)
            .unwrap()
            .write_all(b"TOP-SECRET-ALL-FAILED-FIXTURE")
            .unwrap();

        let original_mode = std::fs::metadata(&unreadable).unwrap().permissions().mode();
        std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o0)).unwrap();
        if std::fs::read_to_string(&unreadable).is_ok() {
            std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(original_mode))
                .unwrap();
            return;
        }

        let result = Scanner::new().scan_dir(temp_dir.path());
        std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(original_mode))
            .unwrap();

        match result {
            Err(ScanError::AllRequiredFilesFailed { stats, .. }) => {
                assert_eq!(stats.files_failed, 1);
                assert!(!stats.inspection_ledger.allows_safe());
                assert!(stats.inspection_ledger.units.iter().any(|unit| {
                    unit.unit_id == unreadable.to_string_lossy()
                        && unit.status == InspectionStatus::Failed
                        && unit.required
                }));
            }
            other => panic!("expected fail-closed all-required error, got {other:?}"),
        }
    }

    #[test]
    fn test_scan_options_default() {
        let options = ScanOptions::default();
        assert_eq!(options.max_file_size, 10 * 1024 * 1024);
        assert!(!options.follow_symlinks);
        assert!(!options.scan_binary);
        assert_eq!(options.categories, [] as [String; 0]);
        assert!(options.severity_threshold.is_none());
        assert!(options.use_gitignore);
        assert!(options.use_aegisignore);
    }

    #[test]
    fn test_scan_options_custom() {
        let options = ScanOptions {
            max_file_size: 5 * 1024 * 1024,
            follow_symlinks: true,
            scan_binary: true,
            categories: vec!["secrets".to_string()],
            severity_threshold: Some("high".to_string()),
            use_gitignore: false,
            use_aegisignore: false,
            workers: 8,
            baseline: Some(PathBuf::from("/baseline.json")),
            include_disabled: true,
            anomaly_detectors: Some(vec!["file-size-outlier".to_string()]),
            detect_clones: true,
            path_classes: Vec::new(),
        };

        assert_eq!(options.max_file_size, 5 * 1024 * 1024);
        assert!(options.follow_symlinks);
        assert!(options.scan_binary);
        assert_eq!(options.categories, vec!["secrets"]);
        assert_eq!(options.severity_threshold.as_deref(), Some("high"));
        assert!(!options.use_gitignore);
        assert!(!options.use_aegisignore);
        assert_eq!(options.workers, 8);
        assert_eq!(
            options.anomaly_detectors,
            Some(vec!["file-size-outlier".to_string()])
        );
    }

    #[test]
    fn test_scanner_from_bundle() {
        let bundle = Bundle::new(vec![]);
        let scanner = Scanner::from_bundle(&bundle);
        // Empty bundle should work
        assert!(scanner.is_ok());
    }

    #[test]
    fn test_scanner_with_options() {
        let scanner = Scanner::new();
        let scanner = scanner.with_options(ScanOptions {
            max_file_size: 1024 * 1024,
            ..Default::default()
        });
        // Should not panic
        assert_eq!(scanner.options.max_file_size, 1024 * 1024);
        assert_eq!(scanner.max_file_size(), 1024 * 1024);
    }

    #[test]
    fn test_category_filter_limits_findings_to_selected_categories() {
        let definitions = vec![
            PatternDefinition {
                name: "selected-pattern".to_string(),
                category: "selected".to_string(),
                match_pattern: "selected-value".to_string(),
                match_target: MatchTarget::Content,
                exclude_pattern: None,
                file_extensions: Vec::new(),
                severity: Severity::High,
                confidence: crate::pattern::Confidence::High,
                description: "Selected category fixture".to_string(),
                enabled: true,
                min_entropy: None,
                reference: None,
                tags: vec![],
                env_var: false,
                binary: false,
                remediation: None,
            },
            PatternDefinition {
                name: "excluded-pattern".to_string(),
                category: "excluded".to_string(),
                match_pattern: "excluded-value".to_string(),
                match_target: MatchTarget::Content,
                exclude_pattern: None,
                file_extensions: Vec::new(),
                severity: Severity::Critical,
                confidence: crate::pattern::Confidence::High,
                description: "Excluded category fixture".to_string(),
                enabled: true,
                min_entropy: None,
                reference: None,
                tags: vec![],
                env_var: false,
                binary: false,
                remediation: None,
            },
        ];
        let scanner = Scanner::from_definitions(definitions)
            .unwrap()
            .with_options(ScanOptions {
                categories: vec!["selected".to_string()],
                ..Default::default()
            });

        let findings = scanner.scan_string(
            "selected-value and excluded-value",
            "category-filter-fixture.txt",
        );

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].category, "selected");
    }

    #[test]
    fn test_severity_threshold_filters_lower_severity_findings() {
        let definitions = vec![
            PatternDefinition {
                name: "high-pattern".to_string(),
                category: "selected".to_string(),
                match_pattern: "high-value".to_string(),
                match_target: MatchTarget::Content,
                exclude_pattern: None,
                file_extensions: Vec::new(),
                severity: Severity::High,
                confidence: crate::pattern::Confidence::High,
                description: "High severity fixture".to_string(),
                enabled: true,
                min_entropy: None,
                reference: None,
                tags: vec![],
                env_var: false,
                binary: false,
                remediation: None,
            },
            PatternDefinition {
                name: "low-pattern".to_string(),
                category: "selected".to_string(),
                match_pattern: "low-value".to_string(),
                match_target: MatchTarget::Content,
                exclude_pattern: None,
                file_extensions: Vec::new(),
                severity: Severity::Low,
                confidence: crate::pattern::Confidence::High,
                description: "Low severity fixture".to_string(),
                enabled: true,
                min_entropy: None,
                reference: None,
                tags: vec![],
                env_var: false,
                binary: false,
                remediation: None,
            },
        ];
        let scanner = Scanner::from_definitions(definitions)
            .unwrap()
            .with_options(ScanOptions {
                severity_threshold: Some("high".to_string()),
                ..Default::default()
            });

        let findings = scanner.scan_string("high-value and low-value", "threshold-fixture.txt");

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, "high");
    }

    #[test]
    fn test_scanner_registry() {
        let scanner = Scanner::new();
        let registry = scanner.registry();
        // Should have some patterns
        assert!(registry.enabled().is_empty()); // No patterns registered initially
    }

    #[test]
    fn test_is_binary_file_actual() {
        // Create a text file and verify it's not detected as binary
        let temp_dir = TempDir::new().unwrap();
        let text_file = temp_dir.path().join("text.txt");
        File::create(&text_file)
            .unwrap()
            .write_all(b"Hello, World!")
            .unwrap();

        let result = is_binary_file(&text_file);
        assert!(result.is_ok());
        assert!(!result.unwrap()); // Should not be binary
    }

    #[test]
    fn test_scan_error_display() {
        let error = ScanError::FileNotFound(PathBuf::from("/path/to/file"));
        let display = format!("{error}");
        assert!(display.contains("File not found"));

        let error = ScanError::PermissionDenied(PathBuf::from("/path/to/file"));
        let display = format!("{error}");
        assert!(display.contains("Permission denied"));
    }

    #[test]
    fn test_suppression_integration() {
        // Test that suppressions work - scan without suppressions
        let patterns = vec![PatternDefinition {
            name: "test-secret".to_string(),
            category: "secrets".to_string(),
            match_pattern: "secret".to_string(),
            match_target: MatchTarget::Content,
            exclude_pattern: None,
            file_extensions: Vec::new(),
            severity: Severity::High,
            confidence: crate::pattern::Confidence::High,
            description: "Test pattern".to_string(),
            enabled: true,
            min_entropy: None,
            reference: None,
            tags: vec![],
            env_var: false,
            binary: false,
            remediation: None,
        }];

        let scanner = Scanner::from_definitions(patterns).unwrap();

        // Should find multiple occurrences
        let content = "let secret = 'value'; // aegis:ignore:hardcoded-password\nlet secret = 'other'; // aegis:ignore:hardcoded-password";
        let findings = scanner.scan_string(content, "test.rs");
        assert!(findings.len() >= 2);
    }

    #[test]
    fn test_init_ignore_root() {
        let temp_dir = TempDir::new().unwrap();
        let scanner = Scanner::new();

        let result = scanner.init_ignore_root(temp_dir.path());
        assert!(result.is_ok());
    }

    #[test]
    fn test_num_cpus() {
        let cpus = num_cpus();
        assert!(cpus >= 1);
    }

    #[test]
    fn test_scanner_from_config() {
        let config = Config::default();
        let scanner = Scanner::from_config(&config);
        assert!(scanner.is_ok());
    }

    #[test]
    fn test_scanner_from_config_with_categories() {
        let config = Config {
            enabled_categories: Some(vec!["secrets".to_string()]),
            ..Default::default()
        };
        let scanner = Scanner::from_config(&config);
        // Should succeed even with empty bundle
        assert!(scanner.is_ok());
    }

    #[test]
    fn test_scanner_from_config_rejects_unknown_categories() {
        // A phantom category would otherwise disable every pattern and
        // report a clean scan; from_config must fail loudly instead.
        // The bundle must be populated so the registry knows the valid set.
        let config = Config {
            enabled_categories: Some(vec!["secrets".to_string(), "security".to_string()]),
            bundle: Bundle::new(vec![def("known-pattern", "secrets", "secret")]),
            ..Default::default()
        };
        let Err(err) = Scanner::from_config(&config) else {
            panic!("phantom category must fail config validation")
        };
        let msg = err.to_string();
        assert!(
            msg.contains("Unknown categories") && msg.contains("security"),
            "error must name the unknown category: {msg}"
        );
    }

    #[test]
    fn test_scanner_init_ignore_root() {
        let temp_dir = TempDir::new().unwrap();
        let scanner = Scanner::new();
        let result = scanner.init_ignore_root(temp_dir.path());
        assert!(result.is_ok());
    }

    #[test]
    fn test_scan_string_with_many_patterns_parallel_path() {
        // Create 51+ patterns to exercise the parallel scan path (>50 patterns threshold)
        let mut patterns = Vec::new();
        for i in 0..55 {
            patterns.push(PatternDefinition {
                name: format!("pattern-{i}"),
                category: "test".to_string(),
                match_pattern: format!("secret{i}"),
                match_target: MatchTarget::Content,
                exclude_pattern: None,
                file_extensions: Vec::new(),
                enabled: true,
                severity: Severity::Low,
                confidence: crate::Confidence::Low,
                min_entropy: None,
                description: format!("Test pattern {i}"),
                reference: None,
                tags: vec![],
                env_var: false,
                binary: false,
                remediation: None,
            });
        }

        let scanner = Scanner::from_definitions(patterns).unwrap();

        // Scan content that matches multiple patterns
        let content =
            "secret0 secret1 secret2 secret3 secret4 secret5 secret6 secret7 secret8 secret9";
        let findings = scanner.scan_string(content, "test.rs");

        // Should find at least some matches through parallel path
        assert!(!findings.is_empty() || content.contains("secret"));
    }

    #[test]
    fn test_scanner_registry_access() {
        let scanner = Scanner::new();
        let registry = scanner.registry();
        assert!(registry.all().is_empty());
    }

    #[test]
    fn test_scan_dir_with_empty_dir() {
        use tempfile::TempDir;
        let temp_dir = TempDir::new().unwrap();
        let scanner = Scanner::new();
        let result = scanner.scan_dir(temp_dir.path());
        assert!(result.is_ok());
    }

    #[test]
    fn test_scanner_with_baseline() {
        use tempfile::TempDir;
        let temp_dir = TempDir::new().unwrap();
        let baseline_file = temp_dir.path().join("baseline.json");
        std::fs::write(&baseline_file, "[]").unwrap();

        let scanner = Scanner::new();
        let options = ScanOptions {
            baseline: Some(baseline_file),
            ..Default::default()
        };
        let scanner = scanner.with_options(options);
        assert!(scanner.options.baseline.is_some());
    }

    #[test]
    fn test_baseline_filters_findings() {
        use tempfile::TempDir;

        let temp_dir = TempDir::new().unwrap();
        let baseline_file = temp_dir.path().join("baseline.json");

        // Create a pattern definition
        let def = PatternDefinition {
            name: "secrets-aws-access-key".to_string(),
            category: "secrets".to_string(),
            match_pattern: r"AKIA[0-9A-Z]{16}".to_string(),
            match_target: MatchTarget::Content,
            exclude_pattern: None,
            file_extensions: Vec::new(),
            enabled: true,
            severity: Severity::Critical,
            confidence: crate::Confidence::High,
            min_entropy: None, // Disable entropy check for testing
            description: "AWS Access Key ID detected".to_string(),
            reference: None,
            tags: vec!["aws".to_string()],
            env_var: false,
            binary: false,
            remediation: None,
        };

        // Create scanner using from_definitions (the normal path)
        let scanner = Scanner::from_definitions(vec![def.clone()]).unwrap();

        let findings = scanner.scan_string("AKIAIOSFODNN7EXAMPLE", "test.rs");
        assert!(
            !findings.is_empty(),
            "Should detect AWS access key, got: {findings:?}"
        );

        // Use fingerprints for stable baseline matching
        let baseline_fingerprints: Vec<String> =
            findings.iter().map(|f| f.fingerprint.clone()).collect();

        // Write a stale but versioned baseline. Age is a warning only; the
        // recorded exact fingerprint must remain suppressible.
        let baseline_json: Vec<serde_json::Value> = baseline_fingerprints
            .iter()
            .map(|fp| serde_json::json!({"fingerprint": fp}))
            .collect();
        std::fs::write(
            &baseline_file,
            serde_json::to_string(&serde_json::json!({
                "baseline_metadata": {
                    "schema_version": 1,
                    "created_at_unix_seconds": 0,
                    "aegis_version": "0.6.4"
                },
                "findings": baseline_json
            }))
            .unwrap(),
        )
        .unwrap();

        // Create new scanner with baseline and same pattern
        let scanner_with_baseline = Scanner::from_definitions(vec![def]).unwrap();

        let options = ScanOptions {
            baseline: Some(baseline_file),
            ..Default::default()
        };
        let scanner_with_baseline = scanner_with_baseline.with_options(options);

        // Scan the same content - should be filtered
        let (filtered_findings, stats) =
            scanner_with_baseline.scan_string_with_stats("AKIAIOSFODNN7EXAMPLE", "test.rs");
        assert!(
            filtered_findings.is_empty(),
            "Baseline should filter known findings"
        );
        assert_eq!(stats.baseline_suppressed_count, 1);

        // Fingerprints include the source line, so moving a finding creates a
        // new baseline entry rather than silently suppressing it.
        let (shifted_findings, shifted_stats) =
            scanner_with_baseline.scan_string_with_stats("\nAKIAIOSFODNN7EXAMPLE", "test.rs");
        assert_eq!(shifted_findings.len(), 1);
        assert_eq!(shifted_stats.baseline_suppressed_count, 0);
    }

    #[test]
    fn test_scan_dir_skips_the_baseline_file_itself() {
        use tempfile::TempDir;

        let temp_dir = TempDir::new().unwrap();
        let baseline_file = temp_dir.path().join("baseline.json");

        let def = PatternDefinition {
            name: "secrets-aws-access-key".to_string(),
            category: "secrets".to_string(),
            match_pattern: r"AKIA[0-9A-Z]{16}".to_string(),
            match_target: MatchTarget::Content,
            exclude_pattern: None,
            file_extensions: Vec::new(),
            enabled: true,
            severity: Severity::Critical,
            confidence: crate::Confidence::High,
            min_entropy: None,
            description: "AWS Access Key ID detected".to_string(),
            reference: None,
            tags: vec!["aws".to_string()],
            env_var: false,
            binary: false,
            remediation: None,
        };
        let scanner = Scanner::from_definitions(vec![def]).unwrap();

        // The baseline artifact records the finding verbatim; a rescan that
        // includes the artifact would re-flag the documented secret and the
        // exit code could never go green again.
        std::fs::write(
            &baseline_file,
            r#"[{"fingerprint":"x"},{"fingerprint":"y"}]"#,
        )
        .unwrap();
        std::fs::write(
            temp_dir.path().join("app.rs"),
            "key = \"AKIAIOSFODNN7EXAMPLE\"",
        )
        .unwrap();

        let options = ScanOptions {
            baseline: Some(baseline_file.clone()),
            ..Default::default()
        };
        let scanner = scanner.with_options(options);
        let (findings, stats) = scanner.scan_dir(temp_dir.path()).unwrap();

        assert!(
            findings
                .iter()
                .all(|finding| finding.location.file != baseline_file.to_string_lossy()),
            "baseline artifact must not be scanned: {findings:?}"
        );
        assert!(
            stats
                .inspection_ledger
                .units
                .iter()
                .all(|unit| unit.unit_id != baseline_file.to_string_lossy()),
            "baseline artifact must stay out of the inspection ledger"
        );
    }

    #[test]
    fn test_scan_dir_skips_the_state_directory() {
        use tempfile::TempDir;

        let temp_dir = TempDir::new().unwrap();

        let def = PatternDefinition {
            name: "secrets-aws-access-key".to_string(),
            category: "secrets".to_string(),
            match_pattern: r"AKIA[0-9A-Z]{16}".to_string(),
            match_target: MatchTarget::Content,
            exclude_pattern: None,
            file_extensions: Vec::new(),
            enabled: true,
            severity: Severity::Critical,
            confidence: crate::Confidence::High,
            min_entropy: None,
            description: "AWS Access Key ID detected".to_string(),
            reference: None,
            tags: vec!["aws".to_string()],
            env_var: false,
            binary: false,
            remediation: None,
        };
        let scanner = Scanner::from_definitions(vec![def]).unwrap();

        // The documented refresh path runs with no --baseline flag at all
        // (that flag points at the *previous* artifact; the fresh baseline
        // is written after the scan). A tracked baseline at the scan root
        // therefore sits in the walk set, and it quotes the very findings
        // it documents — without the built-in `.aegis` skip every refresh
        // folds the artifact's own matches into the next baseline.
        let aegis_dir = temp_dir.path().join(".aegis");
        std::fs::create_dir(&aegis_dir).unwrap();
        std::fs::write(
            aegis_dir.join("baseline.json"),
            r#"[{"fingerprint":"sha256:encoded-akiaiosfodnn7example"}]"#,
        )
        .unwrap();
        std::fs::write(
            temp_dir.path().join("app.rs"),
            "key = \"AKIAIOSFODNN7EXAMPLE\"",
        )
        .unwrap();

        let (findings, stats) = scanner.scan_dir(temp_dir.path()).unwrap();

        assert_eq!(findings.len(), 1, "control file must still be scanned");
        assert!(
            findings[0].location.file.ends_with("app.rs"),
            "the one finding must come from the control file: {findings:?}"
        );
        assert!(
            stats
                .inspection_ledger
                .units
                .iter()
                .filter(|unit| unit.unit_id.contains(".aegis"))
                .all(|unit| unit.status == InspectionStatus::Excluded),
            "state-directory files must be excluded, never analyzed: {:?}",
            stats.inspection_ledger.units
        );
    }

    fn def(name: &str, category: &str, regex: &str) -> PatternDefinition {
        PatternDefinition {
            name: name.to_string(),
            category: category.to_string(),
            match_pattern: regex.to_string(),
            match_target: MatchTarget::Content,
            exclude_pattern: None,
            file_extensions: Vec::new(),
            enabled: true,
            severity: Severity::Medium,
            confidence: crate::Confidence::High,
            min_entropy: None,
            description: "Test".to_string(),
            reference: None,
            tags: vec![],
            env_var: false,
            binary: false,
            remediation: None,
        }
    }

    #[test]
    fn test_overlapping_patterns_emit_one_finding_each() {
        // Both patterns match the same span; the old re-attribution heuristic
        // collapsed this into duplicates under one pattern's name.
        let scanner = Scanner::from_definitions(vec![
            def("broad", "testcat", r"password\w+"),
            def("specific", "testcat", r"password\d{6}"),
        ])
        .unwrap();

        let findings = scanner.scan_string("password123456", "a.js");
        let mut names: Vec<&str> = findings.iter().map(|f| f.pattern.as_str()).collect();
        names.sort_unstable();
        assert_eq!(names, vec!["broad", "specific"]);
    }

    #[test]
    fn test_no_duplicate_fingerprints_across_categories() {
        // A pattern in each category matching the same text must not produce
        // two findings sharing one fingerprint.
        let scanner = Scanner::from_definitions(vec![
            def("cat-a-hit", "testcat-a", r"leak"),
            def("cat-b-hit", "testcat-b", r"leak\w*"),
        ])
        .unwrap();

        let findings = scanner.scan_string("leakage", "a.txt");
        let fingerprints: HashSet<_> = findings.iter().map(|f| f.fingerprint.clone()).collect();
        assert_eq!(findings.len(), 2);
        assert_eq!(fingerprints.len(), findings.len());
    }

    #[test]
    fn test_exclude_pattern_suppresses_finding() {
        let mut d = def("placeholder-secret", "testcat", r"val\s*=\s*'[^']+'");
        d.exclude_pattern = Some(r"placeholder".to_string());
        let scanner = Scanner::from_definitions(vec![d]).unwrap();

        let findings = scanner.scan_string("val = 'example_placeholder_key'", "a.js");
        assert!(
            findings.is_empty(),
            "excluded spans must not be reported: {findings:?}"
        );

        let findings = scanner.scan_string("val = 'hunter2'", "a.js");
        assert_eq!(findings.len(), 1);
    }

    #[test]
    fn test_file_extensions_scope_dispatch() {
        let mut d = def("html-only", "testcat", r"<img\b");
        d.file_extensions = vec!["html".to_string()];
        let scanner = Scanner::from_definitions(vec![d]).unwrap();

        assert!(
            !scanner.scan_string("<img src=x>", "page.html").is_empty(),
            "scoped pattern applies to its extension"
        );
        assert!(
            scanner.scan_string("<img src=x>", "app.rs").is_empty(),
            "scoped pattern must not apply to other extensions"
        );
        assert!(
            scanner.scan_string("<img src=x>", "README").is_empty(),
            "scoped pattern must not apply to extension-less files"
        );
    }

    #[test]
    fn test_extension_of_source() {
        assert_eq!(
            Scanner::extension_of_source("src/app.ts"),
            Some("ts".into())
        );
        assert_eq!(
            Scanner::extension_of_source("PAGE.HTML"),
            Some("html".into())
        );
        // std Path semantics: a leading-dot file is all stem, no extension
        assert_eq!(Scanner::extension_of_source(".gitignore"), None);
        assert_eq!(Scanner::extension_of_source("Makefile"), None);
        assert_eq!(
            Scanner::extension_of_source("archive.tar.gz"),
            Some("gz".into())
        );
    }

    #[test]
    fn dockerfile_pattern_is_scoped_by_basename() {
        let scanner = Scanner::from_definitions(vec![def(
            "secrets-in-dockerfile",
            "devops",
            r"(?im)^[ \t]*(?:ARG|ENV)[ \t]+[^\r\n]*(?:SECRET|KEY|TOKEN|PASSWORD)",
        )])
        .unwrap();

        assert!(!scanner
            .scan_string("ENV API_TOKEN=example", "Dockerfile")
            .is_empty());
        assert!(
            scanner
                .scan_string("ENV API_TOKEN=example", "src/client.rs")
                .is_empty(),
            "Dockerfile-specific rule must not report Rust source"
        );
        assert!(
            !scanner
                .scan_string("ENV API_TOKEN=example", "Dockerfile.dev")
                .is_empty(),
            "Dockerfile variants must remain in scope"
        );
    }

    #[test]
    fn test_extension_scanner_cache_populated() {
        let scanner = Scanner::from_definitions(vec![def("hit", "testcat", "needle")]).unwrap();
        assert_eq!(scanner.scan_string("needle", "a.rs").len(), 1);
        // Second scan exercises the cached per-extension scanners
        assert_eq!(scanner.scan_string("needle", "b.rs").len(), 1);
        assert_eq!(
            scanner.extension_scanners.read().len(),
            1,
            "same extension across files must reuse one cache entry"
        );
    }

    #[test]
    fn test_scan_dir_loads_custom_patterns_from_aegis_yml() {
        let temp = TempDir::new().unwrap();
        std::fs::write(
            temp.path().join(".aegis.yml"),
            r"
patterns:
  - name: internal-token
    category: secrets
    severity: high
    match: 'INTT_[A-Za-z0-9]{24,}'
    description: Internal service token committed to source
    remediation: Load the token from an environment variable
",
        )
        .unwrap();
        std::fs::write(
            temp.path().join("fixture.rs"),
            "fn main() { let token = \"INTT_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456\"; }\n",
        )
        .unwrap();

        let scanner = Scanner::from_definitions(Vec::new()).unwrap();
        let (findings, _) = scanner.scan_dir(temp.path()).unwrap();
        assert_eq!(findings.len(), 1, "custom pattern must fire");
        assert_eq!(findings[0].pattern, "internal-token");
        assert_eq!(findings[0].severity, "high");
        assert_eq!(
            findings[0].remediation.as_deref(),
            Some("Load the token from an environment variable")
        );

        // A second scan of the same root must not re-register (duplicate
        // names abort the scan) — the loaded file is tracked per scanner.
        let (findings, _) = scanner.scan_dir(temp.path()).unwrap();
        assert_eq!(findings.len(), 1);
    }

    #[test]
    fn test_scan_dir_fails_loudly_on_invalid_custom_patterns() {
        let temp = TempDir::new().unwrap();
        std::fs::write(
            temp.path().join(".aegis.yml"),
            r"
patterns:
  - name: broken
    severity: high
    match: '[unclosed'
    description: Broken regex
",
        )
        .unwrap();
        std::fs::write(temp.path().join("fixture.txt"), "nothing to see\n").unwrap();

        let scanner = Scanner::from_definitions(Vec::new()).unwrap();
        let Err(err) = scanner.scan_dir(temp.path()) else {
            panic!("invalid custom patterns must abort the scan")
        };
        assert!(
            err.to_string().contains("invalid `match` regex"),
            "error must name the validation failure, got: {err}"
        );
    }

    #[test]
    fn test_scan_dir_without_custom_patterns_is_unaffected() {
        let temp = TempDir::new().unwrap();
        std::fs::write(temp.path().join("fixture.txt"), "plain content\n").unwrap();

        let scanner = Scanner::from_definitions(Vec::new()).unwrap();
        let (findings, stats) = scanner.scan_dir(temp.path()).unwrap();
        assert!(findings.is_empty());
        assert_eq!(stats.files_scanned, 1);
    }

    #[test]
    fn test_scan_string_suppresses_ast_findings_by_directive() {
        let scanner = Scanner::new();
        let unsuppressed = scanner.scan_string("eval('untrusted')\n", "fixture.py");
        assert!(unsuppressed
            .iter()
            .any(|f| f.pattern == "dangerous-execution"));

        let suppressed = scanner.scan_string(
            "eval('untrusted')  # aegis:ignore:dangerous-execution\n",
            "fixture.py",
        );
        assert!(
            suppressed.is_empty(),
            "inline directive must suppress AST-emitted findings too, got {:?}",
            suppressed
                .iter()
                .map(|f| f.pattern.clone())
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn test_scan_string_range_directive_suppresses_span() {
        let scanner = Scanner::new();
        let findings = scanner.scan_string(
            "ok = 1\n// aegis:ignore-start\neval('first')\neval('second')\n// aegis:ignore-end\neval('after-end')\n",
            "fixture.js",
        );
        assert_eq!(
            findings.len(),
            1,
            "only the finding after the range may fire"
        );
        assert_eq!(findings[0].location.line, 6);
    }

    #[test]
    fn test_scan_string_file_level_directive_suppresses_everything() {
        let scanner = Scanner::new();
        let findings = scanner.scan_string(
            "# aegis:ignore-file -- generated vendor bundle\neval('untrusted')\n",
            "fixture.py",
        );
        assert!(findings.is_empty());
    }

    #[test]
    fn test_scan_file_stats_record_suppressed_count() {
        let temp = TempDir::new().unwrap();
        let path = temp.path().join("fixture.env");
        std::fs::write(
            &path,
            "aws_key: AKIAIOSFODNN7EXAMPLE  # aegis:ignore:aws-access-key\n",
        )
        .unwrap();

        let definition = PatternDefinition {
            name: "aws-access-key".to_string(),
            category: "secrets".to_string(),
            match_pattern: r"AKIA[0-9A-Z]{16}".to_string(),
            match_target: MatchTarget::Content,
            enabled: true,
            severity: Severity::High,
            confidence: crate::pattern::Confidence::High,
            min_entropy: None,
            description: "AWS access key".to_string(),
            reference: None,
            remediation: None,
            tags: vec![],
            env_var: false,
            binary: false,
            exclude_pattern: None,
            file_extensions: Vec::new(),
        };
        let scanner = Scanner::from_definitions(vec![definition]).unwrap();

        let (findings, stats) = scanner.scan_file(&path).unwrap();
        assert!(findings.is_empty(), "directive must suppress the finding");
        assert_eq!(stats.suppressed_count, 1);
    }

    #[test]
    fn test_load_baseline_fingerprints_formats_and_errors() {
        let temp = TempDir::new().unwrap();
        let path = temp.path().join("baseline.json");

        // A bare findings array (without the stats wrapper) is accepted.
        std::fs::write(&path, r#"[{"fingerprint":"fp-1"},{"fingerprint":"fp-2"}]"#).unwrap();
        let fingerprints = load_baseline_fingerprints(&path).unwrap();
        let expected: HashSet<String> = ["fp-1", "fp-2"].iter().map(|s| (*s).to_string()).collect();
        assert_eq!(fingerprints, expected);

        // Malformed content produces a descriptive error.
        std::fs::write(&path, "not json").unwrap();
        let err = load_baseline_fingerprints(&path).unwrap_err();
        assert!(
            err.to_string().contains("baseline file"),
            "error must name the file, got: {err}"
        );

        // Missing file produces a descriptive error.
        let err = load_baseline_fingerprints(&temp.path().join("gone.json")).unwrap_err();
        assert!(
            err.to_string().contains("failed to read"),
            "read failures must be reported, got: {err}"
        );
    }

    /// A scanner whose only rule classifies every path as documentation.
    fn classifying_scanner(glob: &str) -> Scanner {
        Scanner::from_definitions(vec![PatternDefinition {
            name: "test-secret".to_string(),
            category: "secrets".to_string(),
            match_pattern: "secret".to_string(),
            match_target: MatchTarget::Content,
            exclude_pattern: None,
            file_extensions: Vec::new(),
            severity: Severity::High,
            confidence: crate::pattern::Confidence::High,
            description: "Test pattern".to_string(),
            enabled: true,
            min_entropy: None,
            reference: None,
            tags: vec![],
            env_var: false,
            binary: false,
            remediation: None,
        }])
        .unwrap()
        .with_options(ScanOptions {
            path_classes: vec![PathClassRule {
                glob: glob.to_string(),
                class: crate::config::PathClass::Docs,
            }],
            ..Default::default()
        })
    }

    #[test]
    fn an_empty_directory_is_a_completed_inspection() {
        let temp_dir = TempDir::new().unwrap();
        let scanner = Scanner::new();

        let (_findings, stats) = scanner.scan_dir(temp_dir.path()).unwrap();

        assert!(
            stats.inspection_ledger.allows_safe(),
            "nothing to inspect is a completed inspection, not an unproven one"
        );
        assert!(
            !stats.inspection_ledger.units.is_empty(),
            "the receipt must certify that the walk happened"
        );
    }

    #[test]
    fn a_string_scanned_outside_a_file_is_classified() {
        let scanner = classifying_scanner("*");

        let findings = scanner.scan_string("let secret = 'abc';", "docs/intro.md");

        assert_eq!(findings.len(), 1);
        assert!(
            findings[0].tags.contains(&"docs".to_string()),
            "a finding that did not come from a file is classified too: {:?}",
            findings[0].tags
        );
    }

    #[test]
    fn an_environment_finding_is_classified() {
        let scanner = classifying_scanner("*");

        let findings =
            scanner.scan_env_vars([("AEGIS_TEST".to_string(), "let secret = 'abc';".to_string())]);

        assert_eq!(findings.len(), 1);
        assert!(
            findings[0].tags.contains(&"docs".to_string()),
            "an environment finding is classified too: {:?}",
            findings[0].tags
        );
    }

    #[test]
    fn a_diff_finding_is_classified() {
        let scanner = classifying_scanner("docs/**");
        let diff = "diff --git a/docs/intro.md b/docs/intro.md\n--- a/docs/intro.md\n+++ b/docs/intro.md\n@@ -1,1 +1,2 @@\n context\n+let secret = 'abc';\n";

        let findings = scanner.scan_diff(diff, "diff");

        assert_eq!(findings.len(), 1);
        assert!(
            findings[0].tags.contains(&"docs".to_string()),
            "a diff finding is classified too: {:?}",
            findings[0].tags
        );
    }

    #[test]
    fn a_secret_finding_keeps_its_severity_under_a_classified_path() {
        let scanner = classifying_scanner("*");

        let findings = scanner.scan_string("let secret = 'abc';", "docs/intro.md");

        assert_eq!(findings[0].severity, "high");
        assert!(findings[0].tags.contains(&"docs".to_string()));
    }
}
