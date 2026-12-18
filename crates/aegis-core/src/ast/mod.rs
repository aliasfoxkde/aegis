//! AST-based pattern analysis
//!
//! Provides AST analysis for Go and Rust code.

use serde::{Deserialize, Serialize};
use std::path::Path;

/// AST analysis result
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AstAnalysis {
    /// Findings from AST analysis
    pub findings: Vec<AstFinding>,
    /// Complexity metrics
    pub complexity: ComplexityMetrics,
}

/// Outcome of attempting structural analysis for one source unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AstInspectionStatus {
    /// The source extension is not recognized by Aegis.
    NotApplicable,
    /// A tree-sitter parse completed successfully.
    Parsed,
    /// The parser feature is unavailable; line-based AST rules were used.
    Fallback,
    /// A supported parser reported a syntax error.
    ParseError,
    /// The language is known, but no parser grammar is available.
    Unsupported,
}

/// Bounded AST inspection result used by scanner and ledger integrations.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AstInspection {
    /// How far structural analysis got for this source unit.
    pub status: AstInspectionStatus,
    /// Recognized file extension the analysis ran under (for example `"rs"`),
    /// or `None` when the source had no usable extension.
    pub language: Option<String>,
    /// Whether the scan receipt treats this unit as mandatory coverage. It is
    /// `true` whenever a grammar-backed parse was expected, so a failure makes
    /// [`crate::finding::InspectionLedger::allows_safe`] return `false`.
    pub required: bool,
    /// Machine-readable explanation for a non-`Parsed` status, such as
    /// `"tree_sitter_feature_disabled"` or `"unsupported_extension"`.
    pub reason: Option<String>,
    /// Findings produced by the line-based AST rules; emitted regardless of
    /// whether a parser-backed parse also succeeded.
    pub findings: Vec<AstFinding>,
}

/// An AST-based finding
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AstFinding {
    /// Pattern that triggered
    pub pattern: String,
    /// File location
    pub file: String,
    /// Line number
    pub line: usize,
    /// Description
    pub description: String,
    /// Severity
    pub severity: String,
    /// Confidence
    pub confidence: String,
}

/// Complexity metrics for a file or function
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ComplexityMetrics {
    /// Cyclomatic complexity
    pub cyclomatic: usize,
    /// Cognitive complexity
    pub cognitive: usize,
    /// Lines of code
    pub loc: usize,
    /// Parameter count
    pub param_count: usize,
    /// Nesting depth
    pub max_nesting: usize,
    /// Has early return
    pub has_early_return: bool,
    /// Has TODO/FIXME
    pub has_todo: bool,
}

/// AST analyzer
#[derive(Debug, PartialEq)]
pub struct AstAnalyzer {
    /// Language to analyze
    language: Language,
}

/// Languages an [`AstAnalyzer`] can be built for, as recognized by
/// [`AstAnalyzer::from_extension`].
///
/// Only the first five ship rule sets: `Go`, `Rust`, `Python`, `JavaScript`
/// and `TypeScript` run through the line-based analyzers, and with the
/// `tree-sitter` feature they also have a grammar for parser-backed coverage.
/// `Java`, `C` and `Cpp` are recognized so callers get a stable language
/// label, but analysis over them yields no findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Language {
    /// Go sources (`.go`).
    Go,
    /// Rust sources (`.rs`).
    Rust,
    /// Python sources (`.py`).
    Python,
    /// JavaScript sources (`.js`, `.mjs`, `.cjs`); TypeScript shares this
    /// rule set.
    JavaScript,
    /// TypeScript sources (`.ts`, `.mts`, `.cts`); parsed with the
    /// TypeScript grammar, analyzed with the JavaScript rules.
    TypeScript,
    /// Java sources (`.java`); recognized only, no rules or grammar.
    Java,
    /// C sources (`.c`, `.h`); recognized only, no rules or grammar.
    C,
    /// C++ sources (`.cpp`, `.cc`, `.cxx`, `.hpp`, `.hxx`); recognized only,
    /// no rules or grammar.
    Cpp,
}

impl AstAnalyzer {
    /// Create a new analyzer
    #[must_use]
    pub fn new(language: Language) -> Self {
        Self { language }
    }

    /// Detect language from file extension
    #[must_use]
    pub fn from_extension(ext: &str) -> Option<Self> {
        match ext.to_lowercase().as_str() {
            "go" => Some(Self {
                language: Language::Go,
            }),
            "rs" => Some(Self {
                language: Language::Rust,
            }),
            "py" => Some(Self {
                language: Language::Python,
            }),
            "js" | "mjs" | "cjs" => Some(Self {
                language: Language::JavaScript,
            }),
            "ts" | "mts" | "cts" => Some(Self {
                language: Language::TypeScript,
            }),
            "java" => Some(Self {
                language: Language::Java,
            }),
            "c" | "h" => Some(Self {
                language: Language::C,
            }),
            "cpp" | "cc" | "cxx" | "hpp" | "hxx" => Some(Self {
                language: Language::Cpp,
            }),
            _ => None,
        }
    }

    /// Analyze a file
    ///
    /// # Errors
    ///
    /// Returns [`AstError::IoError`] if the file cannot be read.
    pub fn analyze_file(&self, path: &Path) -> Result<AstAnalysis, AstError> {
        let content = std::fs::read_to_string(path)?;
        self.analyze_content(&content, path.to_str().unwrap_or("unknown"))
    }

    /// Analyze content
    ///
    /// # Errors
    ///
    /// Never returns `Err` today: every language path is line-based and
    /// infallible. The `Result` leaves room for parser-backed analysis to
    /// report [`AstError::ParseError`].
    pub fn analyze_content(&self, content: &str, source: &str) -> Result<AstAnalysis, AstError> {
        match self.language {
            Language::Go => Ok(Self::analyze_go(content, source)),
            Language::Rust => Ok(Self::analyze_rust(content, source)),
            Language::Python => Ok(Self::analyze_python(content, source)),
            Language::JavaScript | Language::TypeScript => {
                Ok(Self::analyze_javascript(content, source))
            }
            _ => Ok(AstAnalysis {
                findings: Vec::new(),
                complexity: ComplexityMetrics::default(),
            }),
        }
    }

    /// Run the configured AST rules and report whether parser-backed coverage
    /// was actually available. This keeps fallback analysis useful without
    /// allowing a scan receipt to claim parser coverage it did not perform.
    #[must_use]
    pub fn inspect_source(content: &str, source: &str) -> AstInspection {
        let extension = Path::new(source)
            .extension()
            .and_then(|extension| extension.to_str());
        let Some(extension) = extension else {
            return AstInspection {
                status: AstInspectionStatus::NotApplicable,
                language: None,
                required: false,
                reason: Some("source_has_no_extension".to_string()),
                findings: Vec::new(),
            };
        };
        let Some(analyzer) = Self::from_extension(extension) else {
            return AstInspection {
                status: AstInspectionStatus::NotApplicable,
                language: None,
                required: false,
                reason: Some("unsupported_extension".to_string()),
                findings: Vec::new(),
            };
        };

        let language = extension.to_string();
        let analysis = analyzer
            .analyze_content(content, source)
            .unwrap_or(AstAnalysis {
                findings: Vec::new(),
                complexity: ComplexityMetrics::default(),
            });

        #[cfg(feature = "tree-sitter")]
        {
            match tree_sitter_analysis::parse_source_checked(content, analyzer.language) {
                Ok(_) => AstInspection {
                    status: AstInspectionStatus::Parsed,
                    language: Some(language),
                    required: true,
                    reason: None,
                    findings: analysis.findings,
                },
                Err(error) => AstInspection {
                    status: AstInspectionStatus::ParseError,
                    language: Some(language),
                    required: true,
                    reason: Some(error.to_string()),
                    findings: analysis.findings,
                },
            }
        }

        #[cfg(not(feature = "tree-sitter"))]
        AstInspection {
            status: AstInspectionStatus::Fallback,
            language: Some(language),
            required: false,
            reason: Some("tree_sitter_feature_disabled".to_string()),
            findings: analysis.findings,
        }
    }

    /// Analyze Python code
    fn analyze_python(content: &str, source: &str) -> AstAnalysis {
        let mut findings = Vec::new();
        let mut complexity = ComplexityMetrics::default();

        for (i, line) in content.lines().enumerate() {
            let line_num = i + 1;
            let trimmed = line.trim();

            // Skip comments
            if trimmed.starts_with('#') || trimmed.starts_with("\"\"\"") {
                continue;
            }

            // Check for SQL injection (format with % or f-string concatenation)
            if (trimmed.contains("format(") || trimmed.contains("'%'"))
                && (trimmed.contains("SELECT")
                    || trimmed.contains("INSERT")
                    || trimmed.contains("UPDATE"))
            {
                findings.push(AstFinding {
                    pattern: "sql-injection".to_string(),
                    file: source.to_string(),
                    line: line_num,
                    description: "Potential SQL injection - string formatting in query".to_string(),
                    severity: "high".to_string(),
                    confidence: "medium".to_string(),
                });
            }

            // Check for pickle deserialization
            if trimmed.contains("pickle.load") || trimmed.contains("pickle.loads") {
                findings.push(AstFinding {
                    pattern: "insecure-deserialization".to_string(),
                    file: source.to_string(),
                    line: line_num,
                    description: "Use of insecure pickle deserialization".to_string(),
                    severity: "high".to_string(),
                    confidence: "high".to_string(),
                });
            }

            // Check for hardcoded secrets
            if (trimmed.contains("password")
                || trimmed.contains("secret")
                || trimmed.contains("api_key"))
                && trimmed.contains('=')
                && !trimmed.starts_with('#')
            {
                if trimmed.contains("os.environ") || trimmed.contains("getenv") {
                    // Environment variable access - likely checking, not hardcoding
                } else if trimmed.contains('"') || trimmed.contains('\'') {
                    findings.push(AstFinding {
                        pattern: "hardcoded-credential".to_string(),
                        file: source.to_string(),
                        line: line_num,
                        description: "Potential hardcoded credential or secret".to_string(),
                        severity: "high".to_string(),
                        confidence: "medium".to_string(),
                    });
                }
            }

            // Check for eval usage. This detection string names the very
            // rule it implements, so the suppression directive must share
            // the line the scanner flags (rustfmt keeps `let`-line trailing
            // comments in place; a comment after `{` moves into the block).
            let flags_eval = trimmed.contains("eval("); // aegis:ignore:eval-usage
            if flags_eval {
                findings.push(AstFinding {
                    pattern: "dangerous-execution".to_string(),
                    file: source.to_string(),
                    line: line_num,
                    description: "Use of eval() - dynamic code execution".to_string(), // aegis:ignore:eval-usage
                    severity: "high".to_string(),
                    confidence: "high".to_string(),
                });
            }

            // Check for exec usage
            if trimmed.contains("exec(") {
                findings.push(AstFinding {
                    pattern: "command-injection".to_string(),
                    file: source.to_string(),
                    line: line_num,
                    description: "Use of exec() - command injection risk".to_string(),
                    severity: "high".to_string(),
                    confidence: "high".to_string(),
                });
            }

            // Check for subprocess with shell=True
            if trimmed.contains("subprocess") && trimmed.contains("shell=True") {
                findings.push(AstFinding {
                    pattern: "command-injection".to_string(),
                    file: source.to_string(),
                    line: line_num,
                    description: "subprocess with shell=True is a command injection risk"
                        .to_string(),
                    severity: "high".to_string(),
                    confidence: "high".to_string(),
                });
            }

            // Check for input without sanitization
            if trimmed.contains("input(") && !trimmed.contains("int(") {
                // raw input without type conversion might be risky
            }

            // Check for yaml.load without Loader
            if trimmed.contains("yaml.load") && !trimmed.contains("Loader=yaml.SafeLoader") {
                findings.push(AstFinding {
                    pattern: "insecure-deserialization".to_string(),
                    file: source.to_string(),
                    line: line_num,
                    description: "yaml.load without SafeLoader is insecure".to_string(),
                    severity: "medium".to_string(),
                    confidence: "high".to_string(),
                });
            }

            // Check for MD5 usage
            if trimmed.contains("hashlib.md5") {
                findings.push(AstFinding {
                    pattern: "weak-crypto".to_string(),
                    file: source.to_string(),
                    line: line_num,
                    description: "Use of MD5 for security purposes is insecure".to_string(),
                    severity: "medium".to_string(),
                    confidence: "high".to_string(),
                });
            }

            // Check for SHA1 usage
            if trimmed.contains("hashlib.sha1") {
                findings.push(AstFinding {
                    pattern: "weak-crypto".to_string(),
                    file: source.to_string(),
                    line: line_num,
                    description: "Use of SHA1 for security purposes is insecure".to_string(),
                    severity: "medium".to_string(),
                    confidence: "high".to_string(),
                });
            }

            // Check for TODO/FIXME
            if trimmed.contains("TODO") || trimmed.contains("FIXME") || trimmed.contains("HACK") {
                complexity.has_todo = true;
            }

            // Count complexity
            complexity.cyclomatic += line.matches("if ").count();
            complexity.cyclomatic += line.matches("elif ").count();
            complexity.cyclomatic += line.matches("for ").count();
            complexity.cyclomatic += line.matches("while ").count();
            complexity.cyclomatic += line.matches("and ").count();
            complexity.cyclomatic += line.matches("or ").count();
            complexity.cyclomatic += line.matches(" try:").count();
            complexity.cyclomatic += line.matches("except").count();
        }

        complexity.loc = content.lines().count();

        AstAnalysis {
            findings,
            complexity,
        }
    }

    /// Analyze JavaScript/TypeScript code
    fn analyze_javascript(content: &str, source: &str) -> AstAnalysis {
        let mut findings = Vec::new();
        let mut complexity = ComplexityMetrics::default();

        for (i, line) in content.lines().enumerate() {
            let line_num = i + 1;
            let trimmed = line.trim();

            // Skip comments
            if trimmed.starts_with("//") || trimmed.starts_with("/*") || trimmed.starts_with("*/") {
                continue;
            }

            // Check for eval usage. This detection string names the very
            // rule it implements, so the suppression directive must share
            // the line the scanner flags (rustfmt keeps `let`-line trailing
            // comments in place; a comment after `{` moves into the block).
            let flags_eval = trimmed.contains("eval("); // aegis:ignore:eval-usage
            if flags_eval {
                findings.push(AstFinding {
                    pattern: "dangerous-execution".to_string(),
                    file: source.to_string(),
                    line: line_num,
                    description: "Use of eval() - dynamic code execution".to_string(), // aegis:ignore:eval-usage
                    severity: "high".to_string(),
                    confidence: "high".to_string(),
                });
            }

            // Check for document.domain
            if trimmed.contains("document.domain") {
                findings.push(AstFinding {
                    pattern: "xss".to_string(),
                    file: source.to_string(),
                    line: line_num,
                    description: "document.domain manipulation can cause XSS".to_string(),
                    severity: "medium".to_string(),
                    confidence: "medium".to_string(),
                });
            }

            // Check for innerHTML without sanitization
            if trimmed.contains("innerHTML") && !trimmed.contains("textContent") {
                findings.push(AstFinding {
                    pattern: "xss".to_string(),
                    file: source.to_string(),
                    line: line_num,
                    description: "Use of innerHTML without sanitization can cause XSS".to_string(),
                    severity: "high".to_string(),
                    confidence: "medium".to_string(),
                });
            }

            // Check for eval in setTimeout/setInterval
            if (trimmed.contains("setTimeout(") || trimmed.contains("setInterval("))
                && trimmed.contains("eval")
            {
                findings.push(AstFinding {
                    pattern: "dangerous-execution".to_string(),
                    file: source.to_string(),
                    line: line_num,
                    description: "eval in setTimeout/setInterval is dangerous".to_string(),
                    severity: "high".to_string(),
                    confidence: "high".to_string(),
                });
            }

            // Check for hardcoded credentials
            if (trimmed.contains("password")
                || trimmed.contains("secret")
                || trimmed.contains("apiKey"))
                && trimmed.contains('=')
                && !trimmed.starts_with("//")
                && (trimmed.contains('"') || trimmed.contains('\''))
            {
                findings.push(AstFinding {
                    pattern: "hardcoded-credential".to_string(),
                    file: source.to_string(),
                    line: line_num,
                    description: "Potential hardcoded credential".to_string(),
                    severity: "high".to_string(),
                    confidence: "medium".to_string(),
                });
            }

            // Check for crypto.createCipher (deprecated)
            if trimmed.contains("crypto.createCipher") {
                findings.push(AstFinding {
                    pattern: "weak-crypto".to_string(),
                    file: source.to_string(),
                    line: line_num,
                    description: "crypto.createCipher is deprecated, use crypto.createCipheriv"
                        .to_string(),
                    severity: "medium".to_string(),
                    confidence: "high".to_string(),
                });
            }

            // Check for process.env without validation  // aegis:ignore:env-file-in-git
            if trimmed.contains("process.env")  // aegis:ignore:env-file-in-git
                && !trimmed.contains("=== \"\"")
                && !trimmed.contains("|| \"\"")
            {
                // Accessing env vars without defaults might cause issues
            }

            // Check for TODO/FIXME
            if trimmed.contains("TODO") || trimmed.contains("FIXME") || trimmed.contains("HACK") {
                complexity.has_todo = true;
            }

            // Count complexity
            complexity.cyclomatic += line.matches("if ").count();
            complexity.cyclomatic += line.matches("else if").count();
            complexity.cyclomatic += line.matches("for ").count();
            complexity.cyclomatic += line.matches("while ").count();
            complexity.cyclomatic += line.matches("&&").count();
            complexity.cyclomatic += line.matches("||").count();
            complexity.cyclomatic += line.matches('?').count();
        }

        complexity.loc = content.lines().count();

        AstAnalysis {
            findings,
            complexity,
        }
    }

    /// Analyze Go code
    fn analyze_go(content: &str, source: &str) -> AstAnalysis {
        let mut findings = Vec::new();
        let mut complexity = ComplexityMetrics::default();

        // Simple line-based analysis (full AST parsing would require go_parser crate)
        for (i, line) in content.lines().enumerate() {
            let line_num = i + 1;

            // Check for dangerous patterns
            if line.contains("exec.Command") && !line.starts_with("//") {
                let trimmed = line.trim();
                if !trimmed.starts_with("//") && !trimmed.starts_with("/*") {
                    findings.push(AstFinding {
                        pattern: "command-injection".to_string(),
                        file: source.to_string(),
                        line: line_num,
                        description:
                            "Potential command injection: exec.Command with string concatenation"
                                .to_string(),
                        severity: "high".to_string(),
                        confidence: "medium".to_string(),
                    });
                }
            }

            // Check for hardcoded credentials
            if line.contains(":=")
                && (line.contains("password")
                    || line.contains("secret")
                    || line.contains("api_key"))
            {
                findings.push(AstFinding {
                    pattern: "hardcoded-credentials".to_string(),
                    file: source.to_string(),
                    line: line_num,
                    description: "Potential hardcoded credentials".to_string(),
                    severity: "high".to_string(),
                    confidence: "low".to_string(),
                });
            }

            // Check for unchecked errors
            if line.contains('_') && line.contains('=') && !line.contains("_ =") {
                // '_' as left-hand side of assignment might be unchecked error
            }

            // Check for TODO
            if line.contains("TODO") || line.contains("FIXME") || line.contains("HACK") {
                complexity.has_todo = true;
            }

            // Count braces for complexity estimation
            complexity.cyclomatic += line.matches("if").count();
            complexity.cyclomatic += line.matches("for").count();
            complexity.cyclomatic += line.matches("case").count();
            complexity.cyclomatic += line.matches("&&").count();
            complexity.cyclomatic += line.matches("||").count();
        }

        complexity.loc = content.lines().count();

        AstAnalysis {
            findings,
            complexity,
        }
    }

    /// Analyze Rust code
    fn analyze_rust(content: &str, source: &str) -> AstAnalysis {
        let mut findings = Vec::new();
        let mut complexity = ComplexityMetrics::default();

        for (i, line) in content.lines().enumerate() {
            let line_num = i + 1;
            let trimmed = line.trim();

            // Skip comments
            if trimmed.starts_with("//") || trimmed.starts_with("/*") || trimmed.starts_with("*/") {
                continue;
            }

            // Check for unsafe blocks
            if trimmed.contains("unsafe ") && !trimmed.starts_with("//") {
                findings.push(AstFinding {
                    pattern: "unsafe-code".to_string(),
                    file: source.to_string(),
                    line: line_num,
                    description: "Use of unsafe code block".to_string(),
                    severity: "medium".to_string(),
                    confidence: "high".to_string(),
                });
            }

            // Note: unwrap()/expect() panics are intentionally NOT reported
            // here. The regex pack already owns that signal
            // (`rust-unwrap-usage`, `rust-expect-usage`); reporting it from
            // both layers triple-counts every occurrence.

            // Check for TODO
            if trimmed.contains("TODO") || trimmed.contains("FIXME") || trimmed.contains("HACK") {
                complexity.has_todo = true;
            }

            // Count complexity
            complexity.cyclomatic += line.matches("if").count();
            complexity.cyclomatic += line.matches("match").count();
            complexity.cyclomatic += line.matches("for").count();
            complexity.cyclomatic += line.matches("while").count();
            complexity.cyclomatic += line.matches("||").count();
            complexity.cyclomatic += line.matches("&&").count();

            // Count function definitions
            if line.contains("fn ") && !line.contains("//") {
                // Estimate parameter count
                if let Some(paren_start) = line.find('(') {
                    if let Some(paren_end) = line.find(')') {
                        let params = &line[paren_start..paren_end];
                        if params.len() > 1 {
                            complexity.param_count = complexity
                                .param_count
                                .max(params.chars().filter(|&c| c == ',').count() + 1);
                        }
                    }
                }
            }
        }

        complexity.loc = content.lines().count();

        AstAnalysis {
            findings,
            complexity,
        }
    }

    /// Check for common patterns across languages
    #[must_use]
    pub fn check_common_patterns(&self, content: &str, source: &str) -> Vec<AstFinding> {
        let mut findings = Vec::new();

        for (i, line) in content.lines().enumerate() {
            let line_num = i + 1;
            let trimmed = line.trim();

            // Console.log/print statements
            if trimmed.contains("console.log")
                || trimmed.contains("console.error")
                || trimmed.contains("System.out.println")
                || trimmed.contains("print(")
            {
                findings.push(AstFinding {
                    pattern: "debug-artifact".to_string(),
                    file: source.to_string(),
                    line: line_num,
                    description: "Debug output statement found".to_string(),
                    severity: "low".to_string(),
                    confidence: "high".to_string(),
                });
            }

            // Hardcoded IP addresses
            if trimmed.contains("localhost") || trimmed.contains("127.0.0.1") {
                // Only flag if not in comments and part of actual code
                if !trimmed.starts_with("//")
                    && !trimmed.starts_with('#')
                    && !trimmed.starts_with("/*")
                    && trimmed.len() > 5
                {
                    findings.push(AstFinding {
                        pattern: "hardcoded-host".to_string(),
                        file: source.to_string(),
                        line: line_num,
                        description: "Hardcoded localhost or IP address".to_string(),
                        severity: "low".to_string(),
                        confidence: "medium".to_string(),
                    });
                }
            }

            // Eval/exec usage
            if trimmed.contains("eval(")  // aegis:ignore:eval-usage
                || trimmed.contains("exec(")
                || trimmed.contains("Runtime.getRuntime().exec")
            {
                findings.push(AstFinding {
                    pattern: "dangerous-execution".to_string(),
                    file: source.to_string(),
                    line: line_num,
                    description: "Use of dynamic code execution".to_string(),
                    severity: "high".to_string(),
                    confidence: "high".to_string(),
                });
            }
        }

        findings
    }
}

/// AST error types
#[derive(Debug, thiserror::Error)]
pub enum AstError {
    /// A parse could not be completed: no grammar for the language, the
    /// parser failed to configure or produced no tree, or the source
    /// contained a syntax error. Details are in the message.
    #[error("Parse error: {0}")]
    ParseError(String),

    /// Reading the source file failed; the [`std::io::Error`] is carried as
    /// the source.
    #[error("I/O error: {0}")]
    IoError(#[from] std::io::Error),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_language_detection() {
        assert_eq!(
            AstAnalyzer::from_extension("go"),
            Some(AstAnalyzer {
                language: Language::Go
            })
        );
        assert_eq!(
            AstAnalyzer::from_extension("rs"),
            Some(AstAnalyzer {
                language: Language::Rust
            })
        );
        assert_eq!(
            AstAnalyzer::from_extension("py"),
            Some(AstAnalyzer {
                language: Language::Python
            })
        );
        assert_eq!(AstAnalyzer::from_extension("unknown"), None);
    }

    #[test]
    fn test_go_analysis() {
        let analyzer = AstAnalyzer::new(Language::Go);
        let content = r#"
package main

import "os/exec"

func main() {
    cmd := exec.Command("ls", "-la")
}
"#;
        let result = analyzer.analyze_content(content, "test.go").unwrap();
        assert!(!result.findings.is_empty());
        assert!(result
            .findings
            .iter()
            .any(|f| f.pattern == "command-injection"));
    }

    #[test]
    fn test_rust_analysis_flags_unsafe_not_unwrap() {
        let analyzer = AstAnalyzer::new(Language::Rust);
        let content = r#"
fn main() {
    let x = Some(1);
    let y = unsafe { x };  // aegis:ignore:rust-unsafe-block
    println!("{:?}", x.unwrap());
}
"#;
        let result = analyzer.analyze_content(content, "test.rs").unwrap();
        // unsafe blocks are AST-reported; unwrap() is left to the regex
        // pack (rust-unwrap-usage) to avoid double-counting.
        assert!(result.findings.iter().any(|f| f.pattern == "unsafe-code"));
        assert!(result
            .findings
            .iter()
            .all(|f| f.pattern != "panic-possible"));
    }

    #[test]
    fn test_common_patterns() {
        let analyzer = AstAnalyzer::new(Language::JavaScript);
        let content = r#"
function test() {
    console.log("debug");
    eval("dynamic code");  // aegis:ignore:eval-usage
}
"#;
        let findings = analyzer.check_common_patterns(content, "test.js");
        assert!(findings.iter().any(|f| f.pattern == "debug-artifact"));
        assert!(findings.iter().any(|f| f.pattern == "dangerous-execution"));
    }

    #[test]
    fn test_complexity_counting() {
        let analyzer = AstAnalyzer::new(Language::Rust);
        let content = r#"
fn complex(a: bool, b: bool, c: bool) {
    if a && b {
        if c {
            match x {
                1 => println!("one"),
                2 => println!("two"),
                _ => {},
            }
        }
    }
}
"#;
        let result = analyzer.analyze_content(content, "test.rs").unwrap();
        assert!(result.complexity.cyclomatic >= 4);
    }

    #[test]
    fn test_rust_unsafe_detection() {
        let analyzer = AstAnalyzer::new(Language::Rust);
        let content = r"
fn main() {
    unsafe {  // aegis:ignore:rust-unsafe-block
        do_thing();
    }
}
";
        let result = analyzer.analyze_content(content, "test.rs").unwrap();
        assert!(result.findings.iter().any(|f| f.pattern == "unsafe-code"));
    }

    #[test]
    fn test_go_hardcoded_credentials() {
        let analyzer = AstAnalyzer::new(Language::Go);
        let content = r#"
package main

func main() {
    password := "secret123"
    api_key := "key-12345"
}
"#;
        let result = analyzer.analyze_content(content, "test.go").unwrap();
        assert!(result
            .findings
            .iter()
            .any(|f| f.pattern == "hardcoded-credentials"));
    }

    #[test]
    fn test_go_todo_detection() {
        let analyzer = AstAnalyzer::new(Language::Go);
        let content = r"
package main
// TODO: fix this
func main() {}
";
        let result = analyzer.analyze_content(content, "test.go").unwrap();
        assert!(result.complexity.has_todo);
    }

    #[test]
    fn test_go_fixme_detection() {
        let analyzer = AstAnalyzer::new(Language::Go);
        let content = r"
package main
// FIXME: fix this
func main() {}
";
        let result = analyzer.analyze_content(content, "test.go").unwrap();
        assert!(result.complexity.has_todo);
    }

    #[test]
    fn test_rust_hack_detection() {
        let analyzer = AstAnalyzer::new(Language::Rust);
        // HACK must be on a non-comment line to be detected
        let content = "fn main() { let x = 1; /* HACK: temporary */ }\n";
        let result = analyzer.analyze_content(content, "test.rs").unwrap();
        assert!(result.complexity.has_todo);
    }

    #[test]
    fn test_go_analysis_loc() {
        let analyzer = AstAnalyzer::new(Language::Go);
        let content = "line1\nline2\nline3\n";
        let result = analyzer.analyze_content(content, "test.go").unwrap();
        assert_eq!(result.complexity.loc, 3);
    }

    #[test]
    fn test_rust_analysis_loc() {
        let analyzer = AstAnalyzer::new(Language::Rust);
        let content = "line1\nline2\nline3\n";
        let result = analyzer.analyze_content(content, "test.rs").unwrap();
        assert_eq!(result.complexity.loc, 3);
    }

    #[test]
    fn test_language_detection_java() {
        assert_eq!(
            AstAnalyzer::from_extension("java"),
            Some(AstAnalyzer {
                language: Language::Java
            })
        );
    }

    #[test]
    fn test_language_detection_c() {
        assert_eq!(
            AstAnalyzer::from_extension("c"),
            Some(AstAnalyzer {
                language: Language::C
            })
        );
        assert_eq!(
            AstAnalyzer::from_extension("h"),
            Some(AstAnalyzer {
                language: Language::C
            })
        );
    }

    #[test]
    fn test_language_detection_cpp() {
        assert_eq!(
            AstAnalyzer::from_extension("cpp"),
            Some(AstAnalyzer {
                language: Language::Cpp
            })
        );
        assert_eq!(
            AstAnalyzer::from_extension("hpp"),
            Some(AstAnalyzer {
                language: Language::Cpp
            })
        );
        assert_eq!(
            AstAnalyzer::from_extension("cxx"),
            Some(AstAnalyzer {
                language: Language::Cpp
            })
        );
    }

    #[test]
    fn test_language_detection_js() {
        assert_eq!(
            AstAnalyzer::from_extension("js"),
            Some(AstAnalyzer {
                language: Language::JavaScript
            })
        );
        assert_eq!(
            AstAnalyzer::from_extension("mjs"),
            Some(AstAnalyzer {
                language: Language::JavaScript
            })
        );
        assert_eq!(
            AstAnalyzer::from_extension("cjs"),
            Some(AstAnalyzer {
                language: Language::JavaScript
            })
        );
    }

    #[test]
    fn test_language_detection_ts() {
        assert_eq!(
            AstAnalyzer::from_extension("ts"),
            Some(AstAnalyzer {
                language: Language::TypeScript
            })
        );
        assert_eq!(
            AstAnalyzer::from_extension("mts"),
            Some(AstAnalyzer {
                language: Language::TypeScript
            })
        );
        assert_eq!(
            AstAnalyzer::from_extension("cts"),
            Some(AstAnalyzer {
                language: Language::TypeScript
            })
        );
    }

    #[test]
    fn test_check_common_patterns_localhost() {
        let analyzer = AstAnalyzer::new(Language::Python);
        let content = "server = '127.0.0.1'\n";
        let findings = analyzer.check_common_patterns(content, "test.py");
        assert!(findings.iter().any(|f| f.pattern == "hardcoded-host"));
    }

    #[test]
    fn test_check_common_patterns_print() {
        let analyzer = AstAnalyzer::new(Language::Python);
        let content = "print('debug')\n";
        let findings = analyzer.check_common_patterns(content, "test.py");
        assert!(findings.iter().any(|f| f.pattern == "debug-artifact"));
    }

    #[test]
    fn test_check_common_patterns_system_out() {
        let analyzer = AstAnalyzer::new(Language::Java);
        let content = "System.out.println('debug');\n";
        let findings = analyzer.check_common_patterns(content, "test.java");
        assert!(findings.iter().any(|f| f.pattern == "debug-artifact"));
    }

    #[test]
    fn test_check_common_patterns_exec() {
        let analyzer = AstAnalyzer::new(Language::JavaScript);
        let content = "eval('code');\n"; // aegis:ignore:eval-usage
        let findings = analyzer.check_common_patterns(content, "test.js");
        assert!(findings.iter().any(|f| f.pattern == "dangerous-execution"));
    }

    #[test]
    fn test_check_common_patterns_runtime_exec() {
        let analyzer = AstAnalyzer::new(Language::Java);
        let content = "Runtime.getRuntime().exec('cmd');\n";
        let findings = analyzer.check_common_patterns(content, "test.java");
        assert!(findings.iter().any(|f| f.pattern == "dangerous-execution"));
    }

    #[test]
    fn test_analyze_unsupported_language() {
        let analyzer = AstAnalyzer::new(Language::Python);
        let content = "x = 1\n";
        let result = analyzer.analyze_content(content, "test.py").unwrap();
        // Python is now supported, should return complexity
        assert_eq!(result.complexity.loc, 1); // 1 line of code
    }

    #[test]
    fn test_python_analysis_flags_language_patterns() {
        let analyzer = AstAnalyzer::new(Language::Python);
        let content = r#"
cursor.execute("SELECT * FROM users WHERE id = '{}'".format(user_id))
data = pickle.loads(payload)  # aegis:ignore:deserialization-vulnerability,insecure-deserialization -- synthetic fixtures
api_key = "hardcoded-value"
password = os.environ.get("APP_PASSWORD")
eval(user_input)  # aegis:ignore:eval-usage
exec(user_input)
subprocess.run(cmd, shell=True)
data = yaml.load(stream)  # aegis:ignore:deserialization-vulnerability,insecure-deserialization -- synthetic fixtures
digest = hashlib.md5(password)  # aegis:ignore:weak-password-hash -- synthetic fixtures
digest2 = hashlib.sha1(password)  # aegis:ignore:weak-password-hash -- synthetic fixtures
note = "TODO: revisit"
"#;
        let result = analyzer.analyze_content(content, "test.py").unwrap();
        let patterns: Vec<&str> = result.findings.iter().map(|f| f.pattern.as_str()).collect();
        assert!(patterns.contains(&"sql-injection"), "{patterns:?}");
        assert!(
            patterns.contains(&"insecure-deserialization"),
            "{patterns:?}"
        );
        assert!(patterns.contains(&"hardcoded-credential"), "{patterns:?}");
        assert!(patterns.contains(&"dangerous-execution"), "{patterns:?}");
        assert!(patterns.contains(&"command-injection"), "{patterns:?}");
        assert!(patterns.contains(&"weak-crypto"), "{patterns:?}");
        assert!(result.complexity.has_todo);
        // The os.environ line reads its secret from the environment, so
        // exactly one hardcoded-credential finding is expected (api_key).
        assert_eq!(
            patterns
                .iter()
                .filter(|p| **p == "hardcoded-credential")
                .count(),
            1
        );
    }

    #[test]
    fn test_javascript_analysis_flags_browser_and_crypto_patterns() {
        let analyzer = AstAnalyzer::new(Language::JavaScript);
        let content = r#"
document.domain = "example.com";
el.innerHTML = userInput; // aegis:ignore:stored-xss -- synthetic fixtures
setTimeout("eval(code)", 100); // aegis:ignore:eval-usage -- synthetic fixtures
crypto.createCipher("aes-256", key);
const todoText = "TODO: migrate";
"#;
        let result = analyzer.analyze_content(content, "test.js").unwrap();
        let patterns: Vec<&str> = result.findings.iter().map(|f| f.pattern.as_str()).collect();
        assert_eq!(
            patterns.iter().filter(|p| **p == "xss").count(),
            2,
            "{patterns:?}"
        );
        assert!(patterns.contains(&"dangerous-execution"), "{patterns:?}");
        assert!(patterns.contains(&"weak-crypto"), "{patterns:?}");
        assert!(result.complexity.has_todo);
    }

    #[test]
    fn test_analyze_content_unsupported_language_is_empty() {
        let analyzer = AstAnalyzer::new(Language::Java);
        let result = analyzer
            .analyze_content("class App { void main() {} }\n", "App.java")
            .unwrap();
        assert!(result.findings.is_empty());
        assert_eq!(result.complexity.loc, 0);
    }

    #[test]
    fn test_inspect_source_reports_parser_coverage() {
        let inspection = AstAnalyzer::inspect_source("eval('x')\n", "fixture.py"); // aegis:ignore:eval-usage
        assert_eq!(inspection.language.as_deref(), Some("py"));
        assert!(!inspection.findings.is_empty());
        #[cfg(feature = "tree-sitter")]
        assert_eq!(inspection.status, AstInspectionStatus::Parsed);
        #[cfg(not(feature = "tree-sitter"))]
        assert_eq!(inspection.status, AstInspectionStatus::Fallback);
    }

    #[test]
    fn test_complexity_with_while_loop() {
        let analyzer = AstAnalyzer::new(Language::Rust);
        let content = "while condition {\n    do_something();\n}\n";
        let result = analyzer.analyze_content(content, "test.rs").unwrap();
        assert!(result.complexity.cyclomatic >= 1);
    }

    #[test]
    fn test_complexity_function_params() {
        let analyzer = AstAnalyzer::new(Language::Rust);
        let content = "fn foo(a: i32, b: i32, c: i32) {}\n";
        let result = analyzer.analyze_content(content, "test.rs").unwrap();
        assert_eq!(result.complexity.param_count, 3);
    }

    #[test]
    fn test_analyze_file_nonexistent() {
        let analyzer = AstAnalyzer::new(Language::Rust);
        let result = analyzer.analyze_file(Path::new("/nonexistent/file.rs"));
        assert!(result.is_err());
    }

    #[test]
    fn analyze_file_reads_real_sources() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("sample.go");
        std::fs::write(&file, "package main\n\nfunc main() {}\n").expect("write sample");

        let analyzer = AstAnalyzer::new(Language::Go);
        let result = analyzer.analyze_file(&file).expect("analyze file");
        assert!(result.complexity.loc > 0);
    }

    #[test]
    fn from_extension_maps_every_supported_variant_case_insensitively() {
        let cases: &[(&str, Language)] = &[
            ("GO", Language::Go),
            ("RS", Language::Rust),
            ("PY", Language::Python),
            ("js", Language::JavaScript),
            ("mjs", Language::JavaScript),
            ("cjs", Language::JavaScript),
            ("ts", Language::TypeScript),
            ("mts", Language::TypeScript),
            ("cts", Language::TypeScript),
            ("java", Language::Java),
            ("c", Language::C),
            ("h", Language::C),
            ("cpp", Language::Cpp),
            ("cc", Language::Cpp),
            ("cxx", Language::Cpp),
            ("hpp", Language::Cpp),
            ("hxx", Language::Cpp),
        ];
        for (extension, language) in cases {
            assert_eq!(
                AstAnalyzer::from_extension(extension).map(|a| a.language),
                Some(*language),
                "extension {extension}"
            );
        }
        assert_eq!(AstAnalyzer::from_extension("TXT"), None);
    }

    #[test]
    fn inspect_source_classifies_non_sources() {
        let no_extension = AstAnalyzer::inspect_source("text", "README");
        assert_eq!(no_extension.status, AstInspectionStatus::NotApplicable);
        assert_eq!(
            no_extension.reason.as_deref(),
            Some("source_has_no_extension")
        );
        assert!(!no_extension.required);

        let unsupported = AstAnalyzer::inspect_source("text", "notes.weird");
        assert_eq!(unsupported.status, AstInspectionStatus::NotApplicable);
        assert_eq!(unsupported.reason.as_deref(), Some("unsupported_extension"));

        let error_source = AstAnalyzer::inspect_source("{{{", "broken.rs");
        assert_eq!(error_source.language.as_deref(), Some("rs"));
        #[cfg(feature = "tree-sitter")]
        assert_eq!(error_source.status, AstInspectionStatus::ParseError);
        #[cfg(not(feature = "tree-sitter"))]
        assert_eq!(error_source.status, AstInspectionStatus::Fallback);
    }

    #[test]
    fn ast_node_type_queries_reach_deep_descendants() {
        let tree = AstNode {
            node_type: "root".to_string(),
            text: String::new(),
            start_byte: 0,
            end_byte: 0,
            children: vec![AstNode {
                node_type: "branch".to_string(),
                text: String::new(),
                start_byte: 0,
                end_byte: 0,
                children: vec![
                    AstNode {
                        node_type: "leaf".to_string(),
                        text: String::new(),
                        start_byte: 0,
                        end_byte: 0,
                        children: Vec::new(),
                    },
                    AstNode {
                        node_type: "leaf".to_string(),
                        text: String::new(),
                        start_byte: 0,
                        end_byte: 0,
                        children: Vec::new(),
                    },
                ],
            }],
        };
        assert!(tree.is_type("root"));
        assert!(!tree.is_type("leaf"));
        // Only descendants: the root itself never appears in the results.
        assert_eq!(tree.descendants_of_type("leaf").len(), 2);
        assert!(tree.descendants_of_type("root").is_empty());
    }

    #[test]
    fn taint_tracker_sanitization_clears_taint() {
        let mut tracker = TaintTracker::new();
        assert!(!tracker.is_tainted("input"));

        tracker.taint("input");
        assert!(tracker.is_tainted("input"));

        // A tainted variable that is also marked sanitized is treated as
        // clean; an untouched variable stays unaffected.
        tracker.sanitize("input");
        assert!(!tracker.is_tainted("input"));

        tracker.sanitize("other");
        assert!(!tracker.is_tainted("other"));
    }

    #[test]
    fn security_patterns_catalog_is_non_empty_and_well_formed() {
        let patterns = get_security_patterns();
        assert!(!patterns.is_empty());
        for pattern in &patterns {
            assert!(
                !pattern.node_types.is_empty(),
                "{} has node types",
                pattern.name
            );
            assert_ne!(pattern.description, "");
            assert_ne!(pattern.severity, "");
        }
        assert!(patterns.iter().any(|p| p.name == "sql-injection"));
    }
}

// =============================================================================
// Enhanced AST Analysis with Tree-sitter Integration
// =============================================================================

use std::collections::HashSet;

/// Represents a node in the AST during traversal
#[derive(Debug, Clone)]
pub struct AstNode {
    /// Node type
    pub node_type: String,
    /// Source text
    pub text: String,
    /// Start byte offset
    pub start_byte: usize,
    /// End byte offset
    pub end_byte: usize,
    /// Children
    pub children: Vec<AstNode>,
}

impl AstNode {
    /// Check if this node matches a type pattern
    #[must_use]
    pub fn is_type(&self, node_type: &str) -> bool {
        self.node_type == node_type
    }

    /// Get all descendant nodes of a specific type
    #[must_use]
    pub fn descendants_of_type(&self, node_type: &str) -> Vec<&AstNode> {
        let mut results = Vec::new();
        self.collect_descendants_of_type(node_type, &mut results);
        results
    }

    fn collect_descendants_of_type<'a>(&'a self, node_type: &str, results: &mut Vec<&'a AstNode>) {
        for child in &self.children {
            if child.node_type == node_type {
                results.push(child);
            }
            child.collect_descendants_of_type(node_type, results);
        }
    }
}

/// Security pattern to detect in code
#[derive(Debug, Clone)]
pub struct SecurityPattern {
    /// Pattern name
    pub name: String,
    /// AST node types to look for
    pub node_types: Vec<String>,
    /// Dangerous parent types
    pub dangerous_parents: Vec<String>,
    /// Description
    pub description: String,
    /// Severity
    pub severity: &'static str,
    /// Confidence
    pub confidence: &'static str,
}

/// Data flow tracker for taint analysis
#[derive(Debug, Clone, Default)]
pub struct TaintTracker {
    /// Variables that contain tainted (user-controlled) data
    pub tainted_vars: HashSet<String>,
    /// Sanitized variables
    pub sanitized_vars: HashSet<String>,
}

impl TaintTracker {
    /// Create a new taint tracker
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Mark a variable as tainted
    pub fn taint(&mut self, var: &str) {
        self.tainted_vars.insert(var.to_string());
    }

    /// Mark a variable as sanitized
    pub fn sanitize(&mut self, var: &str) {
        self.sanitized_vars.insert(var.to_string());
    }

    /// Check if a variable is tainted
    #[must_use]
    pub fn is_tainted(&self, var: &str) -> bool {
        self.tainted_vars.contains(var) && !self.sanitized_vars.contains(var)
    }
}

/// Enhanced AST analyzer with tree-sitter support
#[cfg(feature = "tree-sitter")]
pub mod tree_sitter_analysis {
    use super::{AstError, AstNode, Language};
    use tree_sitter::{Language as TsLanguage, Parser};

    fn grammar(language: Language) -> Option<TsLanguage> {
        Some(match language {
            Language::Go => tree_sitter_go::LANGUAGE.into(),
            Language::Rust => tree_sitter_rust::LANGUAGE.into(),
            Language::Python => tree_sitter_python::LANGUAGE.into(),
            Language::JavaScript => tree_sitter_javascript::LANGUAGE.into(),
            Language::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
            _ => return None,
        })
    }

    fn convert_node(node: tree_sitter::Node<'_>, content: &str) -> AstNode {
        let mut cursor = node.walk();
        let children = node
            .children(&mut cursor)
            .map(|child| convert_node(child, content))
            .collect();
        let text = content
            .get(node.byte_range())
            .unwrap_or_default()
            .to_string();

        AstNode {
            node_type: node.kind().to_string(),
            text,
            start_byte: node.start_byte(),
            end_byte: node.end_byte(),
            children,
        }
    }

    /// Parse source code and preserve parser failures for callers that need a
    /// fail-closed quality/security decision.
    ///
    /// # Errors
    ///
    /// Returns [`AstError::ParseError`] when no grammar is available for the
    /// language, the parser cannot be configured or produces no tree, or the
    /// source contains a syntax error.
    pub fn parse_source_checked(content: &str, language: Language) -> Result<AstNode, AstError> {
        let grammar = grammar(language).ok_or_else(|| {
            AstError::ParseError(format!("tree-sitter grammar unavailable for {language:?}"))
        })?;
        let mut parser = Parser::new();
        parser
            .set_language(&grammar)
            .map_err(|error| AstError::ParseError(error.to_string()))?;
        let tree = parser
            .parse(content, None)
            .ok_or_else(|| AstError::ParseError("parser returned no tree".to_string()))?;
        let root = tree.root_node();
        if root.has_error() {
            return Err(AstError::ParseError(format!(
                "tree-sitter reported a syntax error for {language:?}"
            )));
        }
        Ok(convert_node(root, content))
    }
}

#[cfg(all(test, feature = "tree-sitter"))]
mod tree_sitter_tests {
    use super::{tree_sitter_analysis, Language};

    #[test]
    fn parses_supported_source_into_a_real_tree() {
        let root = tree_sitter_analysis::parse_source_checked(
            "fn main() { let value = 1; }",
            Language::Rust,
        )
        .expect("valid Rust should parse");

        assert_eq!(root.node_type, "source_file");
        assert!(!root.children.is_empty());
        assert_eq!(root.descendants_of_type("function_item").len(), 1);
    }

    #[test]
    fn reports_syntax_errors_and_unsupported_grammars() {
        let syntax_error = tree_sitter_analysis::parse_source_checked("fn main( {", Language::Rust);
        assert!(syntax_error.is_err());

        let unsupported = tree_sitter_analysis::parse_source_checked("class X {}", Language::Java);
        assert!(unsupported.is_err());
    }
}

/// Built-in security patterns
#[must_use]
pub fn get_security_patterns() -> Vec<SecurityPattern> {
    vec![
        SecurityPattern {
            name: "sql-injection".to_string(),
            node_types: vec!["string".to_string()],
            dangerous_parents: vec!["call".to_string()],
            description: "Potential SQL injection - string concatenated to query".to_string(),
            severity: "high",
            confidence: "medium",
        },
        SecurityPattern {
            name: "command-injection".to_string(),
            node_types: vec!["string".to_string()],
            dangerous_parents: vec!["call".to_string()],
            description: "Potential command injection - string passed to exec".to_string(),
            severity: "high",
            confidence: "medium",
        },
        SecurityPattern {
            name: "path-traversal".to_string(),
            node_types: vec!["string".to_string()],
            dangerous_parents: vec!["call".to_string()],
            description: "Potential path traversal - unsanitized path input".to_string(),
            severity: "medium",
            confidence: "low",
        },
        SecurityPattern {
            name: "xss".to_string(),
            node_types: vec!["string".to_string()],
            dangerous_parents: vec!["call".to_string()],
            description: "Potential XSS - HTML output without encoding".to_string(),
            severity: "high",
            confidence: "medium",
        },
        SecurityPattern {
            name: "hardcoded-secret".to_string(),
            node_types: vec!["string".to_string()],
            dangerous_parents: vec!["declaration".to_string()],
            description: "Hardcoded secret or credential".to_string(),
            severity: "high",
            confidence: "high",
        },
        SecurityPattern {
            name: "insecure-random".to_string(),
            node_types: vec!["call".to_string()],
            dangerous_parents: vec![],
            description: "Use of cryptographically insecure random".to_string(),
            severity: "medium",
            confidence: "high",
        },
        SecurityPattern {
            name: "eval-usage".to_string(),
            node_types: vec!["call".to_string()],
            dangerous_parents: vec![],
            description: "Use of eval() - dynamic code execution".to_string(), // aegis:ignore:eval-usage
            severity: "high",
            confidence: "high",
        },
        SecurityPattern {
            name: "xml-external-entity".to_string(),
            node_types: vec!["call".to_string()],
            dangerous_parents: vec![],
            description: "Potential XML external entity (XXE) attack".to_string(),
            severity: "high",
            confidence: "medium",
        },
        SecurityPattern {
            name: "deserialization".to_string(),
            node_types: vec!["call".to_string()],
            dangerous_parents: vec![],
            description: "Use of insecure deserialization".to_string(),
            severity: "critical",
            confidence: "medium",
        },
        SecurityPattern {
            name: "weak-crypto".to_string(),
            node_types: vec!["call".to_string()],
            dangerous_parents: vec![],
            description: "Use of weak cryptographic algorithm".to_string(),
            severity: "medium",
            confidence: "high",
        },
    ]
}
