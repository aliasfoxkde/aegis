//! Behavior tests for the Lean formal-verification pattern category.

use aegis_core::{PatternDefinition, Scanner};
use aegis_patterns::by_category;

fn lean_scanner() -> Result<Scanner, String> {
    Scanner::from_definitions(
        by_category("formal-verification")
            .into_iter()
            .map(PatternDefinition::from)
            .collect(),
    )
    .map_err(|error| error.to_string())
}

#[test]
fn reports_lean_code_markers_but_ignores_comments_and_strings() {
    let source = concat!(
        "-- sorry axiom Commented : False\n",
        "/- sorry /- axiom Nested : False -/ comment -/\n",
        "/-! native_decide in module documentation -/\n",
        "def exampleText : String := \"sorry axiom native_decide\"\n",
        "def «sorry» : Nat := 1\n",
        "axiom project_assumption : True\n",
        "unsafe axiom unsafe_assumption : False\n",
        "private unsafe axiom hidden_assumption : False\n",
        "theorem unfinished : True := by\n",
        "  sorry\n",
        "theorem admitted : True := by admit\n",
        "axiom direct_hole : True := sorryAx\n",
        "theorem computed : (2 : Nat) = 2 := by native_decide\n",
    );
    let findings = lean_scanner()
        .expect("formal-verification patterns must compile")
        .scan_string(source, "Math/Example.lean");

    assert_eq!(
        findings.len(),
        8,
        "expected only the Lean code markers; got {:?}",
        findings
            .iter()
            .map(|finding| (finding.pattern.as_str(), finding.location.line))
            .collect::<Vec<_>>()
    );
    let axiom = findings
        .iter()
        .find(|finding| finding.pattern == "lean-explicit-axiom")
        .expect("explicit axiom should be reported");
    assert_eq!(axiom.location.line, 6);
    assert_eq!(axiom.severity, "info");
    assert_eq!(
        findings
            .iter()
            .filter(|finding| finding.pattern == "lean-explicit-axiom")
            .count(),
        4,
        "axiom declarations with valid modifiers must be recognized"
    );

    let sorry = findings
        .iter()
        .find(|finding| finding.pattern == "lean-incomplete-proof")
        .expect("sorry placeholder should be reported");
    assert_eq!(sorry.location.line, 10);
    assert_eq!(sorry.severity, "high");
    assert_eq!(
        findings
            .iter()
            .filter(|finding| finding.pattern == "lean-incomplete-proof")
            .count(),
        3,
        "sorry, admit and sorryAx must all be recognized"
    );

    let native = findings
        .iter()
        .find(|finding| finding.pattern == "lean-native-decide")
        .expect("native_decide should be reported as a trust-policy signal");
    assert_eq!(native.location.line, 13);
    assert_eq!(native.severity, "info");
}

#[test]
fn lean_rules_are_scoped_to_lean_files() {
    let findings = lean_scanner()
        .expect("formal-verification patterns must compile")
        .scan_string(
            "axiom project_assumption : True\ntheorem unfinished : True := by sorry",
            "notes.txt",
        );

    assert!(findings.is_empty());
}

#[test]
fn lean_rules_are_visible_through_category_dispatch() {
    let patterns = by_category("formal-verification");
    let names: Vec<&str> = patterns
        .iter()
        .map(|pattern| pattern.name.as_str())
        .collect();

    assert_eq!(
        names,
        [
            "lean-incomplete-proof",
            "lean-explicit-axiom",
            "lean-native-decide"
        ]
    );
    assert!(by_category("Lean").is_empty());
}
