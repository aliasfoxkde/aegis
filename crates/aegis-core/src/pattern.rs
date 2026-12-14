//! Pattern registry and management
//!
//! Patterns are the core detection units. Each pattern has:
//! - A unique name
//! - A category
//! - A regex to match against
//! - Severity and confidence levels
//! - Optional entropy threshold for secrets

use parking_lot::RwLock;
use regex::{Regex, RegexSet};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::hash::Hash;
use std::sync::Arc;

use crate::entropy::shannon_entropy;

/// Severity level of a pattern
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Highest weight (40): an exposed credential or immediately exploitable issue.
    Critical,
    /// Weight 25: a real vulnerability that needs no exposed secret to matter.
    High,
    /// Weight 10: a hygiene problem worth fixing but rarely urgent.
    Medium,
    /// Weight 3: style and cleanliness findings that survive triage.
    Low,
    /// Weight 0: purely informational. Never contributes to risk score and
    /// never fails a CI run; the scanner reports it but the exit code
    /// ignores it.
    Info,
}

impl Severity {
    /// Get the numeric weight for risk calculation
    #[must_use]
    pub fn weight(&self) -> i32 {
        match self {
            Severity::Critical => 40,
            Severity::High => 25,
            Severity::Medium => 10,
            Severity::Low => 3,
            Severity::Info => 0,
        }
    }

    /// Parse from string
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_lowercase().as_str() {
            "critical" | "crit" => Some(Severity::Critical),
            "high" => Some(Severity::High),
            "medium" | "med" => Some(Severity::Medium),
            "low" => Some(Severity::Low),
            "info" | "informational" => Some(Severity::Info),
            _ => None,
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Severity::Critical => write!(f, "critical"),
            Severity::High => write!(f, "high"),
            Severity::Medium => write!(f, "medium"),
            Severity::Low => write!(f, "low"),
            Severity::Info => write!(f, "info"),
        }
    }
}

/// Confidence level of a pattern
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    /// Multiplier 1.0: the shape alone identifies the issue reliably.
    High,
    /// Multiplier 0.7: shape is suggestive but can flag legitimate code.
    Medium,
    /// Multiplier 0.4: heuristic; treat hits as a signal to review, not a verdict.
    Low,
}

impl Confidence {
    /// Get the multiplier for risk calculation
    #[must_use]
    pub fn multiplier(&self) -> f64 {
        match self {
            Confidence::High => 1.0,
            Confidence::Medium => 0.7,
            Confidence::Low => 0.4,
        }
    }

    /// Parse from string
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_lowercase().as_str() {
            "high" => Some(Confidence::High),
            "medium" | "med" => Some(Confidence::Medium),
            "low" => Some(Confidence::Low),
            _ => None,
        }
    }
}

impl fmt::Display for Confidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Confidence::High => write!(f, "high"),
            Confidence::Medium => write!(f, "medium"),
            Confidence::Low => write!(f, "low"),
        }
    }
}

/// Category of a pattern
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Category {
    /// Registry key patterns are grouped under and selected by via
    /// `--categories`; must match the category string on each pattern.
    pub name: String,
    /// Human-readable summary shown in listings and reports.
    pub description: String,
    /// Risk multiplier applied to every finding in this category (1.0 is
    /// neutral; `secrets` scores 1.5, `performance` 0.6).
    pub weight: f64,
}

/// Input a rule evaluates: scanned file content or the source path itself.
///
/// Existing rules default to [`MatchTarget::Content`], preserving their
/// serialized behavior. Path rules are evaluated only by scanner entry
/// points that can state how the path was observed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MatchTarget {
    /// Match the text of the scanned unit.
    #[default]
    Content,
    /// Match the path of the scanned unit, never its content.
    Path,
}

impl MatchTarget {
    /// Whether this is the historical content target.
    #[must_use]
    pub const fn is_content(target: &Self) -> bool {
        matches!(target, Self::Content)
    }
}

impl Category {
    /// Create a new category
    pub fn new(name: impl Into<String>, description: impl Into<String>, weight: f64) -> Self {
        Self {
            name: name.into(),
            description: description.into(),
            weight,
        }
    }
}

/// A pattern definition
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PatternDefinition {
    /// Unique name of the pattern
    pub name: String,
    /// Category name
    pub category: String,
    /// Regex pattern to match
    #[serde(alias = "match")]
    pub match_pattern: String,
    /// Whether `match_pattern` is applied to content (default) or to the
    /// candidate source path. Absent values in older pattern files mean
    /// content, preserving backward compatibility.
    #[serde(default, skip_serializing_if = "MatchTarget::is_content")]
    pub match_target: MatchTarget,
    /// Whether the pattern is enabled by default
    pub enabled: bool,
    /// Severity level
    pub severity: Severity,
    /// Confidence level
    pub confidence: Confidence,
    /// Minimum entropy for secrets (0.0 = no entropy check)
    #[serde(default)]
    pub min_entropy: Option<f64>,
    /// Human-readable description
    pub description: String,
    /// Reference URL
    #[serde(default)]
    pub reference: Option<String>,
    /// Actionable fix guidance surfaced with findings; user-defined patterns
    /// set this from `.aegis.yml` to explain how to resolve a hit
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
    /// Taxonomy tags
    #[serde(default)]
    pub tags: Vec<String>,
    /// Only match in environment variables
    #[serde(default)]
    pub env_var: bool,
    /// Allow matching in binary files
    #[serde(default)]
    pub binary: bool,
    /// Regex checked against each candidate match span: when it also matches,
    /// the finding is suppressed. Enables "element without attribute" rules.
    #[serde(default, alias = "exclude")]
    pub exclude_pattern: Option<String>,
    /// File extensions (without dot) this pattern applies to; empty = all files
    #[serde(default)]
    pub file_extensions: Vec<String>,
}

impl Default for PatternDefinition {
    fn default() -> Self {
        Self {
            name: String::new(),
            category: String::new(),
            match_pattern: String::new(),
            match_target: MatchTarget::Content,
            enabled: true,
            severity: Severity::Low,
            confidence: Confidence::Low,
            min_entropy: None,
            description: String::new(),
            reference: None,
            remediation: None,
            tags: Vec::new(),
            env_var: false,
            binary: false,
            exclude_pattern: None,
            file_extensions: Vec::new(),
        }
    }
}

/// A compiled pattern ready for matching
#[derive(Clone)]
pub struct Pattern {
    inner: Arc<PatternInner>,
}

impl fmt::Debug for Pattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pattern")
            .field("name", &self.inner.definition.name)
            .field("category", &self.inner.definition.category)
            .finish()
    }
}

struct PatternInner {
    definition: PatternDefinition,
    regex: Regex,
    exclude_regex: Option<Regex>,
}

impl Pattern {
    /// Create a new pattern from a definition
    ///
    /// # Errors
    ///
    /// Returns [`PatternError::InvalidRegex`] if the match pattern or the
    /// optional exclude pattern does not compile, or
    /// [`PatternError::InvalidDefinition`] if a path target uses a
    /// content-only option.
    pub fn new(definition: PatternDefinition) -> Result<Self, PatternError> {
        if definition.match_target == MatchTarget::Path
            && (definition.env_var || definition.min_entropy.is_some())
        {
            return Err(PatternError::InvalidDefinition(format!(
                "path-targeted pattern `{}` cannot be environment-only or use a content entropy floor",
                definition.name
            )));
        }

        let regex = Regex::new(&definition.match_pattern)
            .map_err(|e| PatternError::InvalidRegex(e.to_string()))?;

        let exclude_regex = match &definition.exclude_pattern {
            Some(exclude) => {
                Some(Regex::new(exclude).map_err(|e| PatternError::InvalidRegex(e.to_string()))?)
            }
            None => None,
        };

        Ok(Self {
            inner: Arc::new(PatternInner {
                definition,
                regex,
                exclude_regex,
            }),
        })
    }

    /// Create a new pattern from components
    ///
    /// # Errors
    ///
    /// Returns [`PatternError::InvalidRegex`] if the assembled definition's
    /// match pattern does not compile.
    pub fn with_components(
        name: impl Into<String>,
        category: impl Into<String>,
        pattern: impl Into<String>,
        severity: Severity,
        confidence: Confidence,
        description: impl Into<String>,
    ) -> Result<Self, PatternError> {
        let definition = PatternDefinition {
            name: name.into(),
            category: category.into(),
            match_pattern: pattern.into(),
            match_target: crate::pattern::MatchTarget::Content,
            enabled: true,
            severity,
            confidence,
            min_entropy: None,
            description: description.into(),
            reference: None,
            remediation: None,
            tags: Vec::new(),
            env_var: false,
            binary: false,
            exclude_pattern: None,
            file_extensions: Vec::new(),
        };
        Self::new(definition)
    }

    /// Get the pattern name
    #[must_use]
    pub fn name(&self) -> &str {
        &self.inner.definition.name
    }

    /// Get the category
    #[must_use]
    pub fn category(&self) -> &str {
        &self.inner.definition.category
    }

    /// Get the severity
    #[must_use]
    pub fn severity(&self) -> Severity {
        self.inner.definition.severity
    }

    /// Get the confidence
    #[must_use]
    pub fn confidence(&self) -> Confidence {
        self.inner.definition.confidence
    }

    /// Check if pattern is enabled
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.inner.definition.enabled
    }

    /// Get the description
    #[must_use]
    pub fn description(&self) -> &str {
        &self.inner.definition.description
    }

    /// Get the reference URL
    #[must_use]
    pub fn reference(&self) -> Option<&str> {
        self.inner.definition.reference.as_deref()
    }
    /// Remediation guidance for this pattern, when provided
    #[must_use]
    pub fn remediation(&self) -> Option<&str> {
        self.inner.definition.remediation.as_deref()
    }

    /// Get the tags
    #[must_use]
    pub fn tags(&self) -> &[String] {
        &self.inner.definition.tags
    }

    /// Get the minimum entropy
    #[must_use]
    pub fn min_entropy(&self) -> Option<f64> {
        self.inner.definition.min_entropy
    }

    /// Check if this is an env-var only pattern
    #[must_use]
    pub fn is_env_var_only(&self) -> bool {
        self.inner.definition.env_var
    }

    /// Whether this pattern is matched against a candidate source path.
    #[must_use]
    pub fn is_path_scoped(&self) -> bool {
        self.inner.definition.match_target == MatchTarget::Path
    }

    /// Match this path-scoped pattern against a normalized candidate path.
    #[must_use]
    pub fn path_match<'a>(&self, path: &'a str) -> Option<PatternMatch<'a>> {
        if !self.is_path_scoped() {
            return None;
        }
        self.inner.regex.captures(path).map(|captures| {
            let matched = captures.get(0);
            PatternMatch {
                start: matched.map_or(0, |matched| matched.start()),
                end: matched.map_or(0, |matched| matched.end()),
                matched_text: matched.map_or("", |matched| matched.as_str()),
                groups: captures
                    .iter()
                    .skip(1)
                    .map(|group| group.map(|group| group.as_str()))
                    .collect(),
            }
        })
    }

    /// Check if binary files are allowed
    #[must_use]
    pub fn allows_binary(&self) -> bool {
        self.inner.definition.binary
    }

    /// Check whether a candidate match span should be suppressed because it
    /// also matches this pattern's exclude regex
    #[must_use]
    pub fn is_excluded(&self, matched_text: &str) -> bool {
        self.inner
            .exclude_regex
            .as_ref()
            .is_some_and(|re| re.is_match(matched_text))
    }

    /// Check whether this pattern applies to a file extension
    ///
    /// `None` means the source has no recognizable extension (stdin, env scan,
    /// in-memory snippets without a filename). Extension-scoped patterns do not
    /// run there; universal patterns (empty `file_extensions`) always do.
    #[must_use]
    pub fn matches_extension(&self, ext: Option<&str>) -> bool {
        let extensions = &self.inner.definition.file_extensions;
        if extensions.is_empty() {
            return true;
        }
        let Some(ext) = ext else {
            return false;
        };
        let ext = ext.trim_start_matches('.');
        extensions
            .iter()
            .any(|candidate| candidate.trim_start_matches('.').eq_ignore_ascii_case(ext))
    }

    /// Match against a string
    #[must_use]
    pub fn matches(&self, content: &str) -> bool {
        if self.is_path_scoped() {
            return false;
        }
        // Check entropy if required
        if let Some(min_entropy) = self.inner.definition.min_entropy {
            let entropy = shannon_entropy(content);
            if entropy < min_entropy {
                return false;
            }
        }

        self.inner.regex.is_match(content)
    }

    /// Match and return all captures
    #[must_use]
    pub fn find_matches<'a>(&self, content: &'a str) -> Vec<PatternMatch<'a>> {
        if self.is_path_scoped() {
            return Vec::new();
        }
        if let Some(min_entropy) = self.inner.definition.min_entropy {
            let entropy = shannon_entropy(content);
            if entropy < min_entropy {
                return Vec::new();
            }
        }

        let mut matches = Vec::new();
        for cap in self.inner.regex.captures_iter(content) {
            // Group 0 is the whole match; `captures_iter` only yields
            // successful matches, so it is always present.
            let Some(m) = cap.get(0) else {
                continue;
            };
            matches.push(PatternMatch {
                start: m.start(),
                end: m.end(),
                matched_text: m.as_str(),
                groups: cap.iter().skip(1).map(|g| g.map(|m| m.as_str())).collect(),
            });
        }
        matches
    }

    /// Get the raw regex pattern string
    #[must_use]
    pub fn pattern_str(&self) -> &str {
        &self.inner.definition.match_pattern
    }

    /// Get a reference to the definition
    #[must_use]
    pub fn definition(&self) -> &PatternDefinition {
        &self.inner.definition
    }
}

/// Category scanner with set-based candidate selection.
/// Groups patterns by category and identifies matching rules in one set scan.
#[derive(Clone)]
pub struct CategoryScanner {
    /// Identifies all patterns that match without capturing their spans.
    pattern_set: RegexSet,
    /// Category name
    category: String,
    /// Individual patterns within this category
    patterns: Vec<Pattern>,
}

impl CategoryScanner {
    /// Create a new category scanner from patterns
    ///
    /// # Errors
    ///
    /// Returns [`PatternError::InvalidRegex`] when `patterns` is empty or
    /// when the set of patterns does not compile.
    pub fn new(category: &str, patterns: Vec<Pattern>) -> Result<Self, PatternError> {
        if patterns.is_empty() {
            return Err(PatternError::InvalidRegex(
                "Cannot create CategoryScanner with no patterns".to_string(),
            ));
        }

        let pattern_set = RegexSet::new(patterns.iter().map(Pattern::pattern_str))
            .map_err(|e| PatternError::InvalidRegex(e.to_string()))?;

        Ok(Self {
            pattern_set,
            category: category.to_string(),
            patterns,
        })
    }

    /// Check if this category might have any matches (fast pre-filter)
    #[must_use]
    pub fn might_match(&self, content: &str) -> bool {
        self.pattern_set.is_match(content)
    }

    /// Get the category name
    #[must_use]
    pub fn category(&self) -> &str {
        &self.category
    }

    /// Get the number of patterns
    #[must_use]
    pub fn len(&self) -> usize {
        self.patterns.len()
    }

    /// Check if there are no patterns
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }

    /// Get patterns
    #[must_use]
    pub fn patterns(&self) -> &[Pattern] {
        &self.patterns
    }

    /// Find matching pattern IDs in one set scan, then capture matches only
    /// for those patterns.
    ///
    /// Every match is attributed to the pattern that produced it. Earlier
    /// versions re-matched each hit against the pattern list and attributed it
    /// to the first pattern whose regex fit, which double-reported overlapping
    /// patterns and misattributed findings.
    #[must_use]
    pub fn find_matches<'a>(&'a self, content: &'a str) -> Vec<AttributedMatch<'a>> {
        let matching_patterns = self.pattern_set.matches(content);
        let mut matches = Vec::new();
        for (pattern_index, pattern) in self.patterns.iter().enumerate() {
            if !matching_patterns.matched(pattern_index) || !pattern.is_enabled() {
                continue;
            }

            for cap in pattern.inner.regex.captures_iter(content) {
                // Group 0 is always present for a successful match.
                let Some(m) = cap.get(0) else {
                    continue;
                };
                matches.push(AttributedMatch {
                    pattern_index,
                    pattern,
                    start: m.start(),
                    end: m.end(),
                    matched_text: m.as_str(),
                    groups: cap.iter().skip(1).map(|g| g.map(|m| m.as_str())).collect(),
                });
            }
        }
        matches
    }
}

/// A single pattern match
#[derive(Debug, Clone)]
pub struct PatternMatch<'a> {
    /// Byte offset of the first byte of the match within the scanned content.
    pub start: usize,
    /// Byte offset one past the last byte of the match; `end - start` is the
    /// match length in bytes, so the span is always valid for slicing.
    pub end: usize,
    /// The matched source text, borrowed from the scanned content.
    pub matched_text: &'a str,
    /// Capture group texts in declaration order, skipping group 0 (the whole
    /// match). `None` marks a group that did not participate in this match.
    pub groups: Vec<Option<&'a str>>,
}

/// A pattern match together with the pattern that produced it
#[derive(Debug)]
pub struct AttributedMatch<'a> {
    /// Index into the category scanner's pattern list
    pub pattern_index: usize,
    /// The pattern whose regex produced this hit; borrows from the scanner
    /// that yielded the match, so it stays valid while the scanner does.
    pub pattern: &'a Pattern,
    /// Byte offset of the first byte of the match within the scanned content.
    pub start: usize,
    /// Byte offset one past the last byte of the match.
    pub end: usize,
    /// The matched source text, borrowed from the scanned content.
    pub matched_text: &'a str,
    /// Capture group texts in declaration order, skipping group 0. `None`
    /// marks a group that did not participate in this match.
    pub groups: Vec<Option<&'a str>>,
}

/// Pattern error types
#[derive(Debug, thiserror::Error)]
pub enum PatternError {
    /// A match or exclude pattern failed to compile as a Rust `regex` syntax.
    #[error("Invalid regex pattern: {0}")]
    InvalidRegex(String),
    /// A definition combines a path target with content-only options.
    #[error("Invalid pattern definition: {0}")]
    InvalidDefinition(String),
    /// A lookup by name found no registered pattern with that name.
    #[error("Pattern not found: {0}")]
    NotFound(String),
    /// A registration attempted to reuse the unique name of an existing
    /// pattern.
    #[error("Duplicate pattern: {0}")]
    Duplicate(String),
    /// A category filter named categories that no registered pattern uses;
    /// carrying the accepted list lets the caller suggest a correction.
    #[error(
        "Unknown categories: {}. Valid categories: {}",
        unknown.join(", "),
        valid.join(", ")
    )]
    UnknownCategories {
        /// Category names from the request that matched no registered pattern.
        unknown: Vec<String>,
        /// Sorted, deduplicated category names present in the registry.
        valid: Vec<String>,
    },
    /// A path-class rule named a glob that does not compile. The rule would
    /// classify nothing, so the caller is told instead of discovering that
    /// the rule stopped applying.
    #[error("Invalid path class rule: {0}")]
    InvalidPathClass(String),
}

/// Pattern registry for managing all patterns
pub struct PatternRegistry {
    patterns: RwLock<HashMap<String, Pattern>>,
    enabled: RwLock<HashMap<String, bool>>,
}

impl PatternRegistry {
    /// Create a new empty registry
    #[must_use]
    pub fn new() -> Self {
        Self {
            patterns: RwLock::new(HashMap::new()),
            enabled: RwLock::new(HashMap::new()),
        }
    }

    /// Create a registry from a list of pattern definitions
    ///
    /// # Errors
    ///
    /// Returns the first error raised by [`PatternRegistry::register`]:
    /// [`PatternError::InvalidRegex`] for an uncompilable pattern or
    /// [`PatternError::Duplicate`] for a repeated name.
    pub fn from_definitions(definitions: Vec<PatternDefinition>) -> Result<Self, PatternError> {
        let registry = Self::new();
        for def in definitions {
            registry.register(def)?;
        }
        Ok(registry)
    }

    /// Register a new pattern
    ///
    /// # Errors
    ///
    /// Returns [`PatternError::InvalidRegex`] if the pattern does not
    /// compile and [`PatternError::Duplicate`] if its name is already
    /// registered.
    pub fn register(&self, definition: PatternDefinition) -> Result<(), PatternError> {
        let name = definition.name.clone();

        let pattern = Pattern::new(definition)?;

        let mut patterns = self.patterns.write();
        if patterns.contains_key(&name) {
            return Err(PatternError::Duplicate(name));
        }

        patterns.insert(name.clone(), pattern);

        drop(patterns);

        let mut enabled = self.enabled.write();
        enabled.insert(name, true);

        Ok(())
    }

    /// Get a pattern by name
    pub fn get(&self, name: &str) -> Option<Pattern> {
        self.patterns.read().get(name).cloned()
    }

    /// Get all pattern names
    pub fn names(&self) -> Vec<String> {
        self.patterns.read().keys().cloned().collect()
    }

    /// Get all patterns
    pub fn all(&self) -> Vec<Pattern> {
        self.patterns.read().values().cloned().collect()
    }

    /// Get enabled patterns
    pub fn enabled(&self) -> Vec<Pattern> {
        let patterns = self.patterns.read();
        let enabled = self.enabled.read();

        patterns
            .iter()
            .filter(|(name, _)| enabled.get(*name).copied().unwrap_or(false))
            .map(|(_, p)| p.clone())
            .collect()
    }

    /// Get patterns by category
    pub fn by_category(&self, category: &str) -> Vec<Pattern> {
        self.patterns
            .read()
            .values()
            .filter(|p| p.category() == category)
            .cloned()
            .collect()
    }

    /// Get all categories
    pub fn categories(&self) -> Vec<String> {
        let patterns = self.patterns.read();
        let mut categories: Vec<String> = patterns
            .values()
            .map(|p| p.category().to_string())
            .collect();
        categories.sort();
        categories.dedup();
        categories
    }

    /// Validate a list of requested categories against the registry.
    ///
    /// An unknown category would silently match nothing if it reached the
    /// scanner filter, so callers gate on this before scanning and fail
    /// loudly instead of reporting a clean pass.
    ///
    /// # Errors
    ///
    /// Returns [`PatternError::UnknownCategories`] listing the requested
    /// categories the registry does not know.
    pub fn validate_categories(&self, requested: &[String]) -> Result<(), PatternError> {
        let valid = self.categories();
        let unknown: Vec<String> = requested
            .iter()
            .filter(|c| !valid.contains(c))
            .cloned()
            .collect();
        if unknown.is_empty() {
            Ok(())
        } else {
            Err(PatternError::UnknownCategories { unknown, valid })
        }
    }

    /// Enable a pattern
    pub fn enable(&self, name: &str) -> bool {
        let mut enabled = self.enabled.write();
        if self.patterns.read().contains_key(name) {
            enabled.insert(name.to_string(), true);
            true
        } else {
            false
        }
    }

    /// Disable a pattern
    pub fn disable(&self, name: &str) -> bool {
        let mut enabled = self.enabled.write();
        if self.patterns.read().contains_key(name) {
            enabled.insert(name.to_string(), false);
            true
        } else {
            false
        }
    }

    /// Enable all patterns
    pub fn enable_all(&self) {
        let mut enabled = self.enabled.write();
        let patterns = self.patterns.read();
        for name in patterns.keys() {
            enabled.insert(name.clone(), true);
        }
    }

    /// Disable all patterns
    pub fn disable_all(&self) {
        let mut enabled = self.enabled.write();
        enabled.clear();
    }

    /// Set enabled state for a category
    pub fn set_category_enabled(&self, category: &str, enabled: bool) {
        let mut enabled_map = self.enabled.write();
        let patterns = self.patterns.read();

        for (name, pattern) in patterns.iter() {
            if pattern.category() == category {
                enabled_map.insert(name.clone(), enabled);
            }
        }
    }

    /// Check if a pattern is enabled
    pub fn is_enabled(&self, name: &str) -> bool {
        self.enabled.read().get(name).copied().unwrap_or(false)
    }

    /// Get the count of patterns
    pub fn len(&self) -> usize {
        self.patterns.read().len()
    }

    /// Check if registry is empty
    pub fn is_empty(&self) -> bool {
        self.patterns.read().is_empty()
    }

    /// Build category scanners with regex-set candidate selection, narrowed
    /// to a file extension before any regex is compiled.
    ///
    /// Groups the applicable patterns by category and creates one regex set
    /// per category, so only potentially matching individual patterns need
    /// capture scans. `ext = None` keeps only universal
    /// patterns (extension-scoped ones never run on extension-less sources).
    pub fn build_category_scanners_for_extension(
        &self,
        ext: Option<&str>,
        include_disabled: bool,
    ) -> Vec<CategoryScanner> {
        let patterns = if include_disabled {
            self.all()
        } else {
            self.enabled()
        };
        let mut by_category: HashMap<String, Vec<Pattern>> = HashMap::new();

        for p in patterns {
            if p.is_env_var_only() || p.is_path_scoped() || !p.matches_extension(ext) {
                continue;
            }
            by_category
                .entry(p.category().to_string())
                .or_default()
                .push(p);
        }

        let mut scanners = Vec::new();
        for (category, cat_patterns) in by_category {
            match CategoryScanner::new(&category, cat_patterns.clone()) {
                Ok(scanner) => scanners.push(scanner),
                Err(error) => {
                    // If the category set fails, fall back to individual patterns.
                    tracing::warn!(
                        category,
                        error = %error,
                        "category regex set failed; falling back to individual patterns"
                    );
                    for p in cat_patterns.clone() {
                        if let Ok(single) = CategoryScanner::new(&category, vec![p.clone()]) {
                            scanners.push(single);
                        } else {
                            let name = p.name();
                            tracing::error!(
                                category,
                                pattern = name,
                                "pattern is unscannable (regex failed even in isolation) and is DROPPED from scans"
                            );
                        }
                    }
                }
            }
        }
        scanners
    }
}

impl Default for PatternRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for PatternRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let patterns = self.patterns.read();
        let enabled = self.enabled.read();

        f.debug_struct("PatternRegistry")
            .field("count", &patterns.len())
            .field("enabled", &enabled.values().filter(|&&v| v).count())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_match_target_keeps_legacy_content_semantics() {
        let definition: PatternDefinition = serde_json::from_value(serde_json::json!({
            "name": "legacy",
            "category": "test",
            "match_pattern": "secret",
            "enabled": true,
            "severity": "high",
            "confidence": "high",
            "description": "legacy rule"
        }))
        .unwrap();

        assert_eq!(definition.match_target, MatchTarget::Content);
        let encoded = serde_json::to_value(definition).unwrap();
        assert!(encoded.get("match_target").is_none());
    }

    #[test]
    fn path_target_rejects_content_only_options() {
        let definition = PatternDefinition {
            name: "path-with-entropy".to_string(),
            match_pattern: r"\.env$".to_string(),
            match_target: MatchTarget::Path,
            min_entropy: Some(3.0),
            ..PatternDefinition::default()
        };
        let error = Pattern::new(definition).unwrap_err();
        assert!(error.to_string().contains("content entropy floor"));
    }

    #[test]
    fn test_severity_parsing() {
        assert_eq!(Severity::parse("critical"), Some(Severity::Critical));
        assert_eq!(Severity::parse("high"), Some(Severity::High));
        assert_eq!(Severity::parse("medium"), Some(Severity::Medium));
        assert_eq!(Severity::parse("low"), Some(Severity::Low));
        assert_eq!(Severity::parse("invalid"), None);
    }

    #[test]
    fn test_confidence_parsing() {
        assert_eq!(Confidence::parse("high"), Some(Confidence::High));
        assert_eq!(Confidence::parse("medium"), Some(Confidence::Medium));
        assert_eq!(Confidence::parse("low"), Some(Confidence::Low));
        assert_eq!(Confidence::parse("invalid"), None);
    }

    #[test]
    fn test_pattern_creation() {
        let pattern = Pattern::with_components(
            "test-pattern",
            "test",
            r"test\d+",
            Severity::High,
            Confidence::High,
            "A test pattern",
        )
        .unwrap();

        assert_eq!(pattern.name(), "test-pattern");
        assert_eq!(pattern.category(), "test");
        assert!(pattern.matches("test123"));
        assert!(!pattern.matches("test"));
        assert!(pattern.matches("test999"));
    }

    #[test]
    fn test_registry_basic() {
        let registry = PatternRegistry::new();

        let def = PatternDefinition {
            name: "test".to_string(),
            category: "test".to_string(),
            match_pattern: "test".to_string(),
            match_target: crate::pattern::MatchTarget::Content,
            exclude_pattern: None,
            file_extensions: Vec::new(),
            enabled: true,
            severity: Severity::Low,
            confidence: Confidence::High,
            min_entropy: None,
            description: "Test".to_string(),
            reference: None,
            tags: vec![],
            env_var: false,
            binary: false,
            remediation: None,
        };

        registry.register(def).unwrap();

        assert_eq!(registry.len(), 1);
        assert!(registry.is_enabled("test"));

        registry.disable("test");
        assert!(!registry.is_enabled("test"));

        registry.enable("test");
        assert!(registry.is_enabled("test"));
    }

    #[test]
    fn test_registry_enable_disable_all() {
        let registry = PatternRegistry::new();

        for i in 0..5 {
            let def = PatternDefinition {
                name: format!("pattern-{i}"),
                category: "test".to_string(),
                match_pattern: format!("test{i}"),
                match_target: crate::pattern::MatchTarget::Content,
                exclude_pattern: None,
                file_extensions: Vec::new(),
                enabled: true,
                severity: Severity::Low,
                confidence: Confidence::High,
                min_entropy: None,
                description: "Test".to_string(),
                reference: None,
                tags: vec![],
                env_var: false,
                binary: false,
                remediation: None,
            };
            registry.register(def).unwrap();
        }

        registry.disable_all();
        assert_eq!(registry.enabled().len(), 0);

        registry.enable_all();
        assert_eq!(registry.enabled().len(), 5);
    }

    #[test]
    fn test_duplicate_pattern() {
        let registry = PatternRegistry::new();

        let def = PatternDefinition {
            name: "duplicate".to_string(),
            category: "test".to_string(),
            match_pattern: "test".to_string(),
            match_target: crate::pattern::MatchTarget::Content,
            exclude_pattern: None,
            file_extensions: Vec::new(),
            enabled: true,
            severity: Severity::Low,
            confidence: Confidence::High,
            min_entropy: None,
            description: "Test".to_string(),
            reference: None,
            tags: vec![],
            env_var: false,
            binary: false,
            remediation: None,
        };

        registry.register(def.clone()).unwrap();
        assert!(matches!(
            registry.register(def),
            Err(PatternError::Duplicate(_))
        ));
    }

    #[test]
    fn test_severity_weight() {
        assert_eq!(Severity::Critical.weight(), 40);
        assert_eq!(Severity::High.weight(), 25);
        assert_eq!(Severity::Medium.weight(), 10);
        assert_eq!(Severity::Low.weight(), 3);
    }

    #[test]
    fn test_confidence_multiplier() {
        assert!((Confidence::High.multiplier() - 1.0).abs() < f64::EPSILON);
        assert!((Confidence::Medium.multiplier() - 0.7).abs() < f64::EPSILON);
        assert!((Confidence::Low.multiplier() - 0.4).abs() < f64::EPSILON);
    }

    #[test]
    fn test_severity_display() {
        assert_eq!(format!("{}", Severity::Critical), "critical");
        assert_eq!(format!("{}", Severity::High), "high");
        assert_eq!(format!("{}", Severity::Medium), "medium");
        assert_eq!(format!("{}", Severity::Low), "low");
    }

    #[test]
    fn test_confidence_display() {
        assert_eq!(format!("{}", Confidence::High), "high");
        assert_eq!(format!("{}", Confidence::Medium), "medium");
        assert_eq!(format!("{}", Confidence::Low), "low");
    }

    #[test]
    fn test_pattern_new() {
        let def = PatternDefinition {
            name: "test".to_string(),
            category: "test".to_string(),
            match_pattern: "test\\d+".to_string(),
            match_target: crate::pattern::MatchTarget::Content,
            exclude_pattern: None,
            file_extensions: Vec::new(),
            enabled: true,
            severity: Severity::Medium,
            confidence: Confidence::Medium,
            min_entropy: None,
            description: "Test".to_string(),
            reference: None,
            tags: vec![],
            env_var: false,
            binary: false,
            remediation: None,
        };

        let pattern = Pattern::new(def).unwrap();
        assert_eq!(pattern.name(), "test");
        assert!(pattern.matches("test123"));
        assert!(!pattern.matches("test"));
    }

    #[test]
    fn test_pattern_definition() {
        let def = PatternDefinition {
            name: "def-test".to_string(),
            category: "test".to_string(),
            match_pattern: "pattern".to_string(),
            match_target: crate::pattern::MatchTarget::Content,
            exclude_pattern: None,
            file_extensions: Vec::new(),
            enabled: true,
            severity: Severity::Low,
            confidence: Confidence::Low,
            min_entropy: None,
            description: "Definition test".to_string(),
            reference: Some("https://example.com".to_string()),
            tags: vec!["tag1".to_string()],
            env_var: false,
            binary: false,
            remediation: None,
        };

        let pattern = Pattern::new(def).unwrap();
        assert_eq!(pattern.definition().name, "def-test");
        assert!(pattern.reference().is_some());
        assert_eq!(pattern.tags().len(), 1);
    }

    #[test]
    fn test_registry_by_category() {
        let registry = PatternRegistry::new();

        let def1 = PatternDefinition {
            name: "secret-1".to_string(),
            category: "secrets".to_string(),
            match_pattern: "secret1".to_string(),
            match_target: crate::pattern::MatchTarget::Content,
            exclude_pattern: None,
            file_extensions: Vec::new(),
            enabled: true,
            severity: Severity::High,
            confidence: Confidence::High,
            min_entropy: None,
            description: "Secret 1".to_string(),
            reference: None,
            tags: vec![],
            env_var: false,
            binary: false,
            remediation: None,
        };

        let def2 = PatternDefinition {
            name: "secret-2".to_string(),
            category: "secrets".to_string(),
            match_pattern: "secret2".to_string(),
            match_target: crate::pattern::MatchTarget::Content,
            exclude_pattern: None,
            file_extensions: Vec::new(),
            enabled: true,
            severity: Severity::High,
            confidence: Confidence::High,
            min_entropy: None,
            description: "Secret 2".to_string(),
            reference: None,
            tags: vec![],
            env_var: false,
            binary: false,
            remediation: None,
        };

        let def3 = PatternDefinition {
            name: "pii-1".to_string(),
            category: "pii".to_string(),
            match_pattern: "pii1".to_string(),
            match_target: crate::pattern::MatchTarget::Content,
            exclude_pattern: None,
            file_extensions: Vec::new(),
            enabled: true,
            severity: Severity::Medium,
            confidence: Confidence::Medium,
            min_entropy: None,
            description: "PII 1".to_string(),
            reference: None,
            tags: vec![],
            env_var: false,
            binary: false,
            remediation: None,
        };

        registry.register(def1).unwrap();
        registry.register(def2).unwrap();
        registry.register(def3).unwrap();

        let secrets = registry.by_category("secrets");
        assert_eq!(secrets.len(), 2);

        let pii = registry.by_category("pii");
        assert_eq!(pii.len(), 1);

        let unknown = registry.by_category("unknown");
        assert_eq!(unknown.len(), 0);
    }

    #[test]
    fn test_registry_all() {
        let registry = PatternRegistry::new();
        let all = registry.all();
        assert!(all.is_empty());

        let def = PatternDefinition {
            name: "test".to_string(),
            category: "test".to_string(),
            match_pattern: "test".to_string(),
            match_target: crate::pattern::MatchTarget::Content,
            exclude_pattern: None,
            file_extensions: Vec::new(),
            enabled: true,
            severity: Severity::Low,
            confidence: Confidence::Low,
            min_entropy: None,
            description: "Test".to_string(),
            reference: None,
            tags: vec![],
            env_var: false,
            binary: false,
            remediation: None,
        };
        registry.register(def).unwrap();

        let all = registry.all();
        assert_eq!(all.len(), 1);
    }

    #[test]
    fn test_registry_names() {
        let registry = PatternRegistry::new();

        let def = PatternDefinition {
            name: "unique-name".to_string(),
            category: "test".to_string(),
            match_pattern: "pattern".to_string(),
            match_target: crate::pattern::MatchTarget::Content,
            exclude_pattern: None,
            file_extensions: Vec::new(),
            enabled: true,
            severity: Severity::Low,
            confidence: Confidence::Low,
            min_entropy: None,
            description: "Test".to_string(),
            reference: None,
            tags: vec![],
            env_var: false,
            binary: false,
            remediation: None,
        };
        registry.register(def).unwrap();

        let names = registry.names();
        assert_eq!(names.len(), 1);
        assert!(names.contains(&"unique-name".to_string()));
    }

    #[test]
    fn test_registry_get() {
        let registry = PatternRegistry::new();

        let def = PatternDefinition {
            name: "get-test".to_string(),
            category: "test".to_string(),
            match_pattern: "pattern".to_string(),
            match_target: crate::pattern::MatchTarget::Content,
            exclude_pattern: None,
            file_extensions: Vec::new(),
            enabled: true,
            severity: Severity::Low,
            confidence: Confidence::Low,
            min_entropy: None,
            description: "Test".to_string(),
            reference: None,
            tags: vec![],
            env_var: false,
            binary: false,
            remediation: None,
        };
        registry.register(def).unwrap();

        let found = registry.get("get-test");
        assert!(found.is_some());
        assert_eq!(found.unwrap().name(), "get-test");

        let not_found = registry.get("nonexistent");
        assert!(not_found.is_none());
    }

    #[test]
    fn test_registry_categories() {
        let registry = PatternRegistry::new();

        let def1 = PatternDefinition {
            name: "test1".to_string(),
            category: "cat1".to_string(),
            match_pattern: "test1".to_string(),
            match_target: crate::pattern::MatchTarget::Content,
            exclude_pattern: None,
            file_extensions: Vec::new(),
            enabled: true,
            severity: Severity::Low,
            confidence: Confidence::Low,
            min_entropy: None,
            description: "Test 1".to_string(),
            reference: None,
            tags: vec![],
            env_var: false,
            binary: false,
            remediation: None,
        };

        let def2 = PatternDefinition {
            name: "test2".to_string(),
            category: "cat2".to_string(),
            match_pattern: "test2".to_string(),
            match_target: crate::pattern::MatchTarget::Content,
            exclude_pattern: None,
            file_extensions: Vec::new(),
            enabled: true,
            severity: Severity::Low,
            confidence: Confidence::Low,
            min_entropy: None,
            description: "Test 2".to_string(),
            reference: None,
            tags: vec![],
            env_var: false,
            binary: false,
            remediation: None,
        };

        registry.register(def1).unwrap();
        registry.register(def2).unwrap();

        let cats = registry.categories();
        assert_eq!(cats.len(), 2);
        assert!(cats.contains(&"cat1".to_string()));
        assert!(cats.contains(&"cat2".to_string()));
    }

    #[test]
    fn test_pattern_error_display() {
        let error = PatternError::Duplicate("test".to_string());
        assert!(error.to_string().contains("test"));

        let error = PatternError::InvalidRegex("bad".to_string());
        assert!(error.to_string().contains("bad"));
    }

    #[test]
    fn test_pattern_is_env_var_only() {
        let def = PatternDefinition {
            name: "env-only".to_string(),
            category: "secrets".to_string(),
            match_pattern: "secret".to_string(),
            match_target: crate::pattern::MatchTarget::Content,
            exclude_pattern: None,
            file_extensions: Vec::new(),
            enabled: true,
            severity: Severity::High,
            confidence: Confidence::High,
            min_entropy: None,
            description: "Env only".to_string(),
            reference: None,
            tags: vec![],
            env_var: true,
            binary: false,
            remediation: None,
        };

        let pattern = Pattern::new(def).unwrap();
        assert!(pattern.is_env_var_only());
    }

    #[test]
    fn test_pattern_allows_binary() {
        let def_enabled = PatternDefinition {
            name: "binary-allowed".to_string(),
            category: "test".to_string(),
            match_pattern: "test".to_string(),
            match_target: crate::pattern::MatchTarget::Content,
            exclude_pattern: None,
            file_extensions: Vec::new(),
            enabled: true,
            severity: Severity::Low,
            confidence: Confidence::Low,
            min_entropy: None,
            description: "Test".to_string(),
            reference: None,
            tags: vec![],
            env_var: false,
            binary: true,
            remediation: None,
        };

        let def_disabled = PatternDefinition {
            name: "binary-not-allowed".to_string(),
            category: "test".to_string(),
            match_pattern: "test".to_string(),
            match_target: crate::pattern::MatchTarget::Content,
            exclude_pattern: None,
            file_extensions: Vec::new(),
            enabled: true,
            severity: Severity::Low,
            confidence: Confidence::Low,
            min_entropy: None,
            description: "Test".to_string(),
            reference: None,
            tags: vec![],
            env_var: false,
            binary: false,
            remediation: None,
        };

        let pattern_enabled = Pattern::new(def_enabled).unwrap();
        let pattern_disabled = Pattern::new(def_disabled).unwrap();

        assert!(pattern_enabled.allows_binary());
        assert!(!pattern_disabled.allows_binary());
    }

    #[test]
    fn test_severity_serialization() {
        let json = serde_json::to_string(&Severity::High).unwrap();
        assert_eq!(json, "\"high\"");

        let deserialized: Severity = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized, Severity::High);
    }

    #[test]
    fn test_confidence_serialization() {
        let json = serde_json::to_string(&Confidence::Medium).unwrap();
        assert_eq!(json, "\"medium\"");

        let deserialized: Confidence = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized, Confidence::Medium);
    }

    #[test]
    fn test_pattern_definition_serialization() {
        let def = PatternDefinition {
            name: "serial-test".to_string(),
            category: "test".to_string(),
            match_pattern: "pattern".to_string(),
            match_target: crate::pattern::MatchTarget::Content,
            exclude_pattern: None,
            file_extensions: Vec::new(),
            enabled: true,
            severity: Severity::Medium,
            confidence: Confidence::Medium,
            min_entropy: Some(4.0),
            description: "Serialization test".to_string(),
            reference: Some("https://test.com".to_string()),
            tags: vec!["test".to_string()],
            env_var: false,
            binary: true,
            remediation: None,
        };

        let json = serde_json::to_string(&def).unwrap();
        let deserialized: PatternDefinition = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized.name, "serial-test");
        assert_eq!(deserialized.min_entropy, Some(4.0));
    }

    #[test]
    fn test_pattern_find_matches() {
        let def = PatternDefinition {
            name: "find-test".to_string(),
            category: "test".to_string(),
            match_pattern: "\\d+".to_string(),
            match_target: crate::pattern::MatchTarget::Content,
            exclude_pattern: None,
            file_extensions: Vec::new(),
            enabled: true,
            severity: Severity::Low,
            confidence: Confidence::Low,
            min_entropy: None,
            description: "Find test".to_string(),
            reference: None,
            tags: vec![],
            env_var: false,
            binary: false,
            remediation: None,
        };

        let pattern = Pattern::new(def).unwrap();
        let matches = pattern.find_matches("abc 123 def 456 ghi");
        assert_eq!(matches.len(), 2);
    }

    #[test]
    fn test_category_new() {
        let cat = Category::new("test-category", "A test category", 1.5);
        assert_eq!(cat.name, "test-category");
        assert_eq!(cat.description, "A test category");
        assert!((cat.weight - 1.5).abs() < f64::EPSILON);
    }

    #[test]
    fn test_category_fields() {
        let cat = Category::new("fields-test", "Test fields", 3.0);
        assert_eq!(cat.name, "fields-test");
        assert!((cat.weight - 3.0).abs() < f64::EPSILON);
        assert_eq!(cat.description, "Test fields");
    }

    #[test]
    fn test_pattern_is_enabled() {
        let def = PatternDefinition {
            name: "enabled-test".to_string(),
            category: "test".to_string(),
            match_pattern: "test".to_string(),
            match_target: crate::pattern::MatchTarget::Content,
            exclude_pattern: None,
            file_extensions: Vec::new(),
            enabled: true,
            severity: Severity::Low,
            confidence: Confidence::Low,
            min_entropy: None,
            description: "Test".to_string(),
            reference: None,
            tags: vec![],
            env_var: false,
            binary: false,
            remediation: None,
        };
        let pattern = Pattern::new(def).unwrap();
        assert!(pattern.is_enabled());
    }

    #[test]
    fn test_pattern_min_entropy() {
        let def = PatternDefinition {
            name: "entropy-test".to_string(),
            category: "test".to_string(),
            match_pattern: "\\d+".to_string(),
            match_target: crate::pattern::MatchTarget::Content,
            exclude_pattern: None,
            file_extensions: Vec::new(),
            enabled: true,
            severity: Severity::Low,
            confidence: Confidence::Low,
            min_entropy: Some(3.5),
            description: "Test".to_string(),
            reference: None,
            tags: vec![],
            env_var: false,
            binary: false,
            remediation: None,
        };
        let pattern = Pattern::new(def).unwrap();
        assert_eq!(pattern.min_entropy(), Some(3.5));
    }

    #[test]
    fn test_pattern_matches_with_entropy_filter() {
        // Create a pattern with entropy requirement
        let def = PatternDefinition {
            name: "entropy-test".to_string(),
            category: "test".to_string(),
            match_pattern: "\\d+".to_string(),
            match_target: crate::pattern::MatchTarget::Content,
            exclude_pattern: None,
            file_extensions: Vec::new(),
            enabled: true,
            severity: Severity::High,
            confidence: Confidence::High,
            min_entropy: Some(3.0), // Entropy threshold
            description: "Test".to_string(),
            reference: None,
            tags: vec![],
            env_var: false,
            binary: false,
            remediation: None,
        };
        let pattern = Pattern::new(def).unwrap();

        // Very low entropy (all same char) - should not match even though regex would match
        assert!(!pattern.matches("1111111111111111"));

        // Higher entropy digits - should match
        assert!(pattern.matches("1234567890"));
    }

    #[test]
    fn test_find_matches_with_entropy_filter() {
        // Test find_matches with entropy filtering
        let def = PatternDefinition {
            name: "find-entropy-test".to_string(),
            category: "test".to_string(),
            match_pattern: "\\d+".to_string(),
            match_target: crate::pattern::MatchTarget::Content,
            exclude_pattern: None,
            file_extensions: Vec::new(),
            enabled: true,
            severity: Severity::High,
            confidence: Confidence::High,
            min_entropy: Some(3.0),
            description: "Test".to_string(),
            reference: None,
            tags: vec![],
            env_var: false,
            binary: false,
            remediation: None,
        };
        let pattern = Pattern::new(def).unwrap();

        // Low entropy content - find_matches should return empty
        let matches = pattern.find_matches("1111111111");
        assert!(matches.is_empty());

        // Higher entropy content - should find matches
        let matches = pattern.find_matches("abc 9876543210 def");
        assert!(!matches.is_empty());
    }

    #[test]
    fn test_pattern_pattern_str() {
        let def = PatternDefinition {
            name: "str-test".to_string(),
            category: "test".to_string(),
            match_pattern: r"\d+".to_string(),
            match_target: crate::pattern::MatchTarget::Content,
            exclude_pattern: None,
            file_extensions: Vec::new(),
            enabled: true,
            severity: Severity::Low,
            confidence: Confidence::Low,
            min_entropy: None,
            description: "Test".to_string(),
            reference: None,
            tags: vec![],
            env_var: false,
            binary: false,
            remediation: None,
        };
        let pattern = Pattern::new(def).unwrap();
        assert_eq!(pattern.pattern_str(), r"\d+");
    }

    #[test]
    fn test_registry_enable_nonexistent() {
        let registry = PatternRegistry::new();
        // Should return false for nonexistent pattern
        assert!(!registry.enable("nonexistent"));
    }

    #[test]
    fn test_registry_disable_nonexistent() {
        let registry = PatternRegistry::new();
        // Should return false for nonexistent pattern
        assert!(!registry.disable("nonexistent"));
    }

    #[test]
    fn test_registry_set_category_enabled() {
        let registry = PatternRegistry::new();

        let def1 = PatternDefinition {
            name: "cat-test1".to_string(),
            category: "test-cat".to_string(),
            match_pattern: "test1".to_string(),
            match_target: crate::pattern::MatchTarget::Content,
            exclude_pattern: None,
            file_extensions: Vec::new(),
            enabled: true,
            severity: Severity::Low,
            confidence: Confidence::Low,
            min_entropy: None,
            description: "Test".to_string(),
            reference: None,
            tags: vec![],
            env_var: false,
            binary: false,
            remediation: None,
        };

        let def2 = PatternDefinition {
            name: "cat-test2".to_string(),
            category: "test-cat".to_string(),
            match_pattern: "test2".to_string(),
            match_target: crate::pattern::MatchTarget::Content,
            exclude_pattern: None,
            file_extensions: Vec::new(),
            enabled: true,
            severity: Severity::Low,
            confidence: Confidence::Low,
            min_entropy: None,
            description: "Test".to_string(),
            reference: None,
            tags: vec![],
            env_var: false,
            binary: false,
            remediation: None,
        };

        registry.register(def1).unwrap();
        registry.register(def2).unwrap();

        // Disable all in category
        registry.set_category_enabled("test-cat", false);
        assert!(!registry.is_enabled("cat-test1"));
        assert!(!registry.is_enabled("cat-test2"));

        // Re-enable
        registry.set_category_enabled("test-cat", true);
        assert!(registry.is_enabled("cat-test1"));
        assert!(registry.is_enabled("cat-test2"));
    }

    #[test]
    fn test_registry_is_empty() {
        let registry = PatternRegistry::new();
        assert!(registry.is_empty());
    }

    #[test]
    fn test_registry_debug() {
        let registry = PatternRegistry::new();
        let def = PatternDefinition {
            name: "debug-test".to_string(),
            category: "test".to_string(),
            match_pattern: "test".to_string(),
            match_target: crate::pattern::MatchTarget::Content,
            exclude_pattern: None,
            file_extensions: Vec::new(),
            enabled: true,
            severity: Severity::Low,
            confidence: Confidence::Low,
            min_entropy: None,
            description: "Test".to_string(),
            reference: None,
            tags: vec![],
            env_var: false,
            binary: false,
            remediation: None,
        };
        registry.register(def).unwrap();
        let debug_str = format!("{registry:?}");
        assert!(debug_str.contains("PatternRegistry"));
    }

    #[test]
    fn test_registry_default() {
        // Test Default trait implementation
        let registry = PatternRegistry::default();
        assert!(registry.is_empty());
        assert_eq!(registry.len(), 0);
    }

    fn definition(name: &str, category: &str, regex: &str) -> PatternDefinition {
        PatternDefinition {
            name: name.to_string(),
            category: category.to_string(),
            match_pattern: regex.to_string(),
            match_target: crate::pattern::MatchTarget::Content,
            exclude_pattern: None,
            file_extensions: Vec::new(),
            enabled: true,
            severity: Severity::Medium,
            confidence: Confidence::High,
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
    fn test_validate_categories_accepts_known_categories() {
        let registry = PatternRegistry::from_definitions(vec![
            definition("a", "secrets", "x"),
            definition("b", "pii", "y"),
        ])
        .unwrap();

        let requested = vec!["secrets".to_string(), "pii".to_string()];
        assert!(registry.validate_categories(&requested).is_ok());
        // Empty request = no filter, always valid
        assert!(registry.validate_categories(&[]).is_ok());
    }

    #[test]
    fn test_validate_categories_rejects_unknown_with_valid_list() {
        let registry = PatternRegistry::from_definitions(vec![
            definition("a", "secrets", "x"),
            definition("b", "security-hardening", "y"),
        ])
        .unwrap();

        let requested = vec!["secrets".to_string(), "security".to_string()];
        let err = registry.validate_categories(&requested).unwrap_err();

        let msg = err.to_string();
        assert!(
            msg.contains("security"),
            "error must name the unknown category: {msg}"
        );
        assert!(
            msg.contains("security-hardening"),
            "error must list the valid categories: {msg}"
        );
    }

    #[test]
    fn test_find_matches_attributes_to_producing_pattern() {
        // Two patterns whose matches overlap in text. Each hit must be
        // attributed to the pattern that produced it, exactly once.
        let scanner = CategoryScanner::new(
            "test",
            vec![
                Pattern::new(definition("secret-token", "test", r"token\s*=\s*'[^']+'")).unwrap(),
                Pattern::new(definition("secret-prefix", "test", r"secret\s*=\s*'[^']+'")).unwrap(),
            ],
        )
        .unwrap();

        let content = "token = 'abc';\nsecret = 'xyz';\n"; // aegis:ignore:hardcoded-password,password-field
        let matches = scanner.find_matches(content);

        assert_eq!(matches.len(), 2);
        let mut names: Vec<&str> = matches.iter().map(|m| m.pattern.name()).collect();
        names.sort_unstable();
        assert_eq!(names, vec!["secret-prefix", "secret-token"]);
        // Each hit keeps the text of the pattern that matched it
        let token_hit = matches
            .iter()
            .find(|m| m.pattern.name() == "secret-token")
            .unwrap();
        assert_eq!(token_hit.matched_text, "token = 'abc'");
    }

    #[test]
    fn test_find_matches_scans_candidates_and_preserves_all_captures() {
        let scanner = CategoryScanner::new(
            "test",
            vec![
                Pattern::new(definition("token-pair", "test", r"(?P<key>token)=(\w+)")).unwrap(),
                Pattern::new(definition("token-prefix", "test", r"token=\w+")).unwrap(),
                Pattern::new(definition("never-matches", "test", r"not-present")).unwrap(),
            ],
        )
        .unwrap();
        let content = "token=alpha token=beta";

        assert!(scanner.might_match(content));
        assert!(!scanner.might_match("unrelated content"));
        let matches = scanner.find_matches(content);
        assert_eq!(matches.len(), 4);
        let captured: Vec<_> = matches
            .iter()
            .filter(|matched| matched.pattern.name() == "token-pair")
            .collect();
        assert_eq!(captured.len(), 2);
        assert_eq!(captured[0].matched_text, "token=alpha");
        assert_eq!(captured[0].groups, vec![Some("token"), Some("alpha")]);
        assert_eq!(captured[1].matched_text, "token=beta");
        assert!(!matches
            .iter()
            .any(|matched| matched.pattern.name() == "never-matches"));
    }

    #[test]
    fn test_find_matches_reports_overlapping_patterns_once_each() {
        // "password123456" matches both patterns; the old re-match heuristic
        // reported it twice under whichever pattern was checked first.
        let scanner = CategoryScanner::new(
            "test",
            vec![
                Pattern::new(definition("broad", "test", r"password\w+")).unwrap(),
                Pattern::new(definition("specific", "test", r"password\d{6}")).unwrap(),
            ],
        )
        .unwrap();

        let matches = scanner.find_matches("password123456");
        assert_eq!(matches.len(), 2);
        assert_eq!(matches[0].pattern.name(), "broad");
        assert_eq!(matches[1].pattern.name(), "specific");
        assert_eq!(matches[0].start, matches[1].start);
    }

    #[test]
    fn test_exclude_pattern_suppresses_match() {
        let mut def = definition("generic-secret", "test", r#"secret\s*=\s*['"][^'"]+['"]"#);
        def.exclude_pattern = Some(r"placeholder|example".to_string());

        let pattern = Pattern::new(def).unwrap();
        assert!(pattern.matches("secret = 'hunter2'")); // aegis:ignore:hardcoded-password,password-field
        assert!(pattern.is_excluded("secret = 'example_key'")); // aegis:ignore:hardcoded-password,hardcoded-tf-secrets,password-field,rust-hardcoded-secret
        assert!(!pattern.is_excluded("secret = 'hunter2'")); // aegis:ignore:hardcoded-password,password-field
    }

    #[test]
    fn test_matches_extension_scoping() {
        let mut def = definition("html-img-alt", "test", r"<img\b[^>]*>");
        def.file_extensions = vec!["html".to_string(), "htm".to_string()];

        let pattern = Pattern::new(def).unwrap();
        assert!(pattern.matches_extension(Some("html")));
        assert!(pattern.matches_extension(Some(".HTM")));
        assert!(!pattern.matches_extension(Some("js")));
        // Extension-less content cannot satisfy a scoped pattern
        assert!(!pattern.matches_extension(None));
    }

    #[test]
    fn test_matches_extension_unscoped_matches_everything() {
        let pattern = Pattern::new(definition("any-file", "test", "needle")).unwrap();
        assert!(pattern.matches_extension(Some("rs")));
        assert!(pattern.matches_extension(None));
    }

    #[test]
    fn test_category_scanner_extension_filter() {
        let registry = PatternRegistry::new();
        let mut html_only = definition("html-only", "test", "<img");
        html_only.file_extensions = vec!["html".to_string()];
        registry.register(html_only).unwrap();
        registry
            .register(definition("everywhere", "test", "needle"))
            .unwrap();

        let html = registry.build_category_scanners_for_extension(Some("html"), false);
        assert_eq!(html.len(), 1);
        assert_eq!(html[0].len(), 2);

        let rs = registry.build_category_scanners_for_extension(Some("rs"), false);
        assert_eq!(rs.len(), 1);
        assert_eq!(rs[0].patterns()[0].name(), "everywhere");

        // Extension-less sources keep only universal patterns
        let any = registry.build_category_scanners_for_extension(None, false);
        assert_eq!(any.len(), 1);
        assert_eq!(any[0].patterns()[0].name(), "everywhere");
    }
}
