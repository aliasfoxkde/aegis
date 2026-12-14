//! Metadata patterns
//!
//! Editor, OS, and backup residue: `.idea` and `.vscode` configs leak machine names
//! and plugin state, while `*.bak`, `*.swp`, `.DS_Store`, and `Thumbs.db` files
//! arrive in a commit by accident.

use crate::Pattern;

/// Editor, OS, and backup artifacts that leak machine detail or are pure noise.
#[must_use]
pub fn get() -> Vec<Pattern> {
    vec![
        Pattern {
            name: "backup-file".to_string(),
            category: "metadata".to_string(),
            match_pattern: r#"\.(bak|old|backup|orig|rpmorig|dpkg-(?:old|dist)|~\")$"#.to_string(),
            match_target: aegis_core::MatchTarget::Content,
            enabled: true,
            severity: "low".to_string(),
            confidence: "high".to_string(),
            min_entropy: None,
            description: "Detects backup files that may contain sensitive data".to_string(),
            reference: None,
            tags: vec!["metadata".to_string(), "backup".to_string()],
            env_var: false,
            binary: false,
            exclude: None,
            file_extensions: Vec::new(),
        },
        Pattern {
            name: "ide-config-leak".to_string(),
            category: "metadata".to_string(),
            match_pattern: r"\.(idea|vscode|vscodium|settings\.json|workspace\.json)$".to_string(),
            match_target: aegis_core::MatchTarget::Content,
            enabled: true,
            severity: "medium".to_string(),
            confidence: "high".to_string(),
            min_entropy: None,
            description: "Detects IDE configuration files that may contain sensitive settings"
                .to_string(),
            reference: None,
            tags: vec!["metadata".to_string(), "ide".to_string()],
            env_var: false,
            binary: false,
            exclude: None,
            file_extensions: Vec::new(),
        },
        Pattern {
            name: "os-cache-file".to_string(),
            category: "metadata".to_string(),
            match_pattern: r"\.(DS_Store|Thumbs\.db|desktop\.ini|\.AppleDouble|\.LSOverride)$"
                .to_string(),
            match_target: aegis_core::MatchTarget::Content,
            enabled: true,
            severity: "low".to_string(),
            confidence: "high".to_string(),
            min_entropy: None,
            description: "Detects operating system cache files that may contain metadata"
                .to_string(),
            reference: None,
            tags: vec!["metadata".to_string(), "os-cache".to_string()],
            env_var: false,
            binary: false,
            exclude: None,
            file_extensions: Vec::new(),
        },
        Pattern {
            name: "temporary-file".to_string(),
            category: "metadata".to_string(),
            match_pattern: r"\.(tmp|temp|cache|swp|swo)$".to_string(),
            match_target: aegis_core::MatchTarget::Content,
            enabled: true,
            severity: "low".to_string(),
            confidence: "high".to_string(),
            min_entropy: None,
            description: "Detects temporary files that may contain sensitive data".to_string(),
            reference: None,
            tags: vec!["metadata".to_string(), "temporary".to_string()],
            env_var: false,
            binary: false,
            exclude: None,
            file_extensions: Vec::new(),
        },
    ]
}
