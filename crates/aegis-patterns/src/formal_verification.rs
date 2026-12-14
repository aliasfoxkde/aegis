//! Lean proof-integrity signals that can be found without executing Lean.

use crate::Pattern;

/// Return static Lean source markers related to proof completeness and trust.
///
/// These rules do not validate theorem statements or resolve transitive
/// dependencies. `sorry` is a likely incomplete proof; explicit axioms and
/// `native_decide` are informational policy-review signals.
#[must_use]
pub fn get() -> Vec<Pattern> {
    vec![
        Pattern {
            name: "lean-incomplete-proof".to_string(),
            category: "formal-verification".to_string(),
            match_pattern: r"\b(?:sorry|admit|sorryAx)\b".to_string(),
            match_target: aegis_core::MatchTarget::Content,
            enabled: true,
            severity: "high".to_string(),
            confidence: "high".to_string(),
            min_entropy: None,
            description: "Lean source contains `sorry`, `admit`, or a direct `sorryAx` marker; this may leave a declaration unproved".to_string(),
            reference: Some("https://github.com/leanprover/reference-manual/blob/main/Manual/ValidatingProofs.lean".to_string()),
            tags: vec!["lean".to_string(), "incomplete-proof".to_string()],
            env_var: false,
            binary: false,
            exclude: None,
            file_extensions: vec!["lean".to_string()],
        },
        Pattern {
            name: "lean-explicit-axiom".to_string(),
            category: "formal-verification".to_string(),
            match_pattern: r"(?m)^\s*(?:(?:private|protected|noncomputable|unsafe|partial|opaque)\s+)*axiom\b".to_string(),
            match_target: aegis_core::MatchTarget::Content,
            enabled: true,
            severity: "info".to_string(),
            confidence: "high".to_string(),
            min_entropy: None,
            description: "Lean source declares an explicit axiom; review it against the project's accepted assumptions".to_string(),
            reference: Some("https://github.com/leanprover/reference-manual/blob/main/Manual/Axioms.lean".to_string()),
            tags: vec!["lean".to_string(), "axiom-policy".to_string()],
            env_var: false,
            binary: false,
            exclude: None,
            file_extensions: vec!["lean".to_string()],
        },
        Pattern {
            name: "lean-native-decide".to_string(),
            category: "formal-verification".to_string(),
            match_pattern: r"\bnative_decide\b".to_string(),
            match_target: aegis_core::MatchTarget::Content,
            enabled: true,
            severity: "info".to_string(),
            confidence: "high".to_string(),
            min_entropy: None,
            description: "Lean proof uses `native_decide`; review whether the project's trust policy accepts compiler-backed evaluation".to_string(),
            reference: Some("https://github.com/leanprover/reference-manual/blob/main/Manual/Axioms.lean".to_string()),
            tags: vec!["lean".to_string(), "trust-policy".to_string()],
            env_var: false,
            binary: false,
            exclude: None,
            file_extensions: vec!["lean".to_string()],
        },
    ]
}
