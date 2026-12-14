//! ARM/Azure patterns
//!
//! Two hardening checks for JSON ARM templates: a SQL firewall opened to every
//! address and a storage account still serving plain HTTP.

use crate::Pattern;

/// ARM template hardening: permissive Azure SQL firewall and plain-HTTP storage.
#[must_use]
pub fn get() -> Vec<Pattern> {
    vec![
        Pattern {
            name: "arm-azure-sql-no-firewall".to_string(),
            category: "arm".to_string(),
            match_pattern: r#"startIpAddress\s*[:=]\s*["\x27]0\.0\.0\.0["\x27]"#.to_string(),
            match_target: aegis_core::MatchTarget::Content,
            enabled: true,
            severity: "high".to_string(),
            confidence: "high".to_string(),
            min_entropy: None,
            description: "Detects Azure ARM template SQL server without proper firewall rules"
                .to_string(),
            reference: None,
            tags: vec!["arm".to_string(), "azure".to_string(), "sql".to_string()],
            env_var: false,
            binary: false,
            exclude: None,
            file_extensions: Vec::new(),
        },
        Pattern {
            name: "arm-azure-storage-enable-https".to_string(),
            category: "arm".to_string(),
            match_pattern: r"enableHttpsTrafficOnly\s*[:=]\s*(?:false|0|no)".to_string(),
            match_target: aegis_core::MatchTarget::Content,
            enabled: true,
            severity: "high".to_string(),
            confidence: "high".to_string(),
            min_entropy: None,
            description: "Detects Azure ARM template storage account with HTTPS traffic disabled"
                .to_string(),
            reference: None,
            tags: vec![
                "arm".to_string(),
                "azure".to_string(),
                "storage".to_string(),
            ],
            env_var: false,
            binary: false,
            exclude: None,
            file_extensions: Vec::new(),
        },
    ]
}
