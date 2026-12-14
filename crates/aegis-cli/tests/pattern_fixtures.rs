//! Fixture-based pattern regression tests.
//!
//! These lock in the two directions every pattern pack must satisfy:
//! compliant code produces zero findings, and planted violations each
//! produce exactly the expected finding. They exist because the packs
//! previously shipped patterns that fired on their own positive examples.

use aegis_core::{Finding, Scanner};

// Test-only helper, but not a `#[test]` function, so clippy.toml's
// allow-expect-in-tests exemption does not reach it.
#[allow(clippy::expect_used)]
fn scanner() -> Scanner {
    let definitions: Vec<aegis_core::PatternDefinition> = aegis_patterns::all_patterns()
        .into_iter()
        .map(Into::into)
        .collect();
    Scanner::from_definitions(definitions).expect("all shipped patterns must compile")
}

fn findings(scanner: &Scanner, content: &str, source: &str) -> Vec<Finding> {
    let mut found = scanner.scan_string(content, source);
    found.sort_by(|a, b| {
        (a.pattern.clone(), a.location.line).cmp(&(b.pattern.clone(), b.location.line))
    });
    found
}

fn pattern_names(fs: &[Finding]) -> Vec<&str> {
    fs.iter().map(|f| f.pattern.as_str()).collect()
}

const COMPLIANT_HTML: &str = r##"<html lang="en">
<head><title>Fully accessible page</title></head>
<body>
<a href="#main" class="skip-link">Skip to main content</a>
<main id="main">
<img src="logo.png" alt="Company logo" width="120" height="40">
<button aria-label="Close dialog">Close</button>
<input type="text" id="name" name="name" aria-label="Your name" autocomplete="name">
<a href="/home">Home</a>
</main>
</body>
</html>
"##;

/// Fully compliant markup must not trip a single accessibility rule.
#[test]
fn compliant_html_has_zero_accessibility_findings() {
    let scanner = scanner();
    let fs = findings(&scanner, COMPLIANT_HTML, "fixtures/compliant.html");
    let a11y: Vec<_> = fs
        .iter()
        .filter(|f| f.category == "accessibility")
        .map(|f| f.pattern.as_str())
        .collect();
    assert!(a11y.is_empty(), "unexpected a11y findings: {a11y:?}");
}

const BROKEN_HTML: &str = r#"<html>
<head></head>
<body>
<img src="chart.png">
<button></button>
<a href="/x"></a>
<input type="text" id="q">
<iframe src="https://ads.example.com"></iframe>
<table><tr><td>1</td></tr></table>
<div onclick="submit()">Go</div>
<video autoplay><source src="a.mp4"></video>
<span role="text">hi</span>
<h7>bad</h7>
</body>
</html>
"#;

/// Every planted violation must be caught by exactly the intended rule.
#[test]
fn broken_html_triggers_expected_accessibility_rules() {
    let scanner = scanner();
    let fs = findings(&scanner, BROKEN_HTML, "fixtures/broken.html");
    let names = pattern_names(&fs);

    let expected = [
        "missing-lang-attribute",
        "missing-title",
        "missing-skip-link",
        "missing-main-landmark",
        "missing-alt-text",
        "empty-button",
        "empty-link-text",
        "missing-form-label",
        "iframe-missing-title",
        "missing-table-headers",
        "click-without-keyboard",
        "autoplay-media",
        "video-missing-captions",
        "aria-role-invalid",
        "invalid-heading-level",
    ];
    for rule in expected {
        assert!(
            names.contains(&rule),
            "rule {rule} did not fire on its violation; findings: {names:?}"
        );
    }
}

/// Compliant CSS (focus style, readable font, reduced-motion guard) is clean.
#[test]
fn compliant_css_has_zero_findings() {
    let scanner = scanner();
    let css = "a:focus { outline: 2px solid blue; box-shadow: 0 0 4px blue; }\n\
               p { font-size: 16px; }\n\
               @media (prefers-reduced-motion: reduce) { .anim { animation: none; } }\n";
    let fs = findings(&scanner, css, "fixtures/compliant.css");
    assert!(
        fs.is_empty(),
        "compliant CSS must be clean, got: {:?}",
        pattern_names(&fs)
    );
}

const SUSPICIOUS_TXT: &str = r#"# real credential in URL - should fire
curl https://admin:s3cretP@ss@api.internal.com/v1
# placeholder docs examples - should NOT fire
# See https://user:password@example.com/path
# GET https://{username}:{password}@host/resource
fetch("https://user:pass@example.org/api");
"#;

/// Credential-URL detection must catch real credentials and skip the
/// placeholder forms that documentation uses.
#[test]
fn credential_url_patterns_skip_documentation_placeholders() {
    let scanner = scanner();
    let fs = findings(&scanner, SUSPICIOUS_TXT, "fixtures/urls.txt");

    let url_hits: Vec<_> = fs
        .iter()
        .filter(|f| matches!(f.pattern.as_str(), "password-in-url" | "basic-auth-url"))
        .collect();
    assert_eq!(url_hits.len(), 2, "exactly the two URL rules fire once");
    assert_eq!(
        url_hits[0].location.line, 2,
        "only the real credential line"
    );

    let placeholder_lines: Vec<_> = fs
        .iter()
        .filter(|f| f.location.line >= 4)
        .map(|f| f.pattern.as_str())
        .collect();
    assert!(
        !placeholder_lines.contains(&"password-in-url"),
        "placeholders must not be flagged: {placeholder_lines:?}"
    );
}

/// Prose and manifest files that previously produced hundreds of self-scan
/// findings must stay clean.
#[test]
fn prose_and_manifests_stay_clean() {
    let scanner = scanner();
    let cargo_toml = "[dependencies]\n\
                      aegis-core = { path = \"../aegis-core\", version = \"0.2\" }\n\
                      serde = { path = \"../../other/lib\" }\n";
    let fs = findings(&scanner, cargo_toml, "Cargo.toml");
    assert!(
        fs.is_empty(),
        "manifest relative paths must not be flagged: {:?}",
        pattern_names(&fs)
    );

    let prose = "// Retrieval of cached records with strict typing throughout.\n\
                 const x = \"../relative/path/in/comment.txt\";\n\
                 import { a } from \"./mod\";\n\
                 let total = 2026;\n";
    let fs = findings(&scanner, prose, "fixtures/clean.js");
    assert!(
        fs.is_empty(),
        "prose mentioning eval-adjacent words must stay clean: {:?}",
        pattern_names(&fs)
    );
}

/// Positive controls for the repaired quality/security patterns.
#[test]
fn repaired_patterns_still_catch_real_violations() {
    let scanner = scanner();
    let bad_js = "eval(userInput);\n\
                  with (obj) { doThing(); }\n\
                  var oldStyle = 1;\n\
                  if (a == b) { }\n\
                  const cfg = { alg: \"none\", typ: \"JWT\" };\n\
                  document.write(\"<b>\" + user + \"</b>\");\n";
    let findings_vec = findings(&scanner, bad_js, "fixtures/bad.js");
    let names = pattern_names(&findings_vec);

    for rule in [
        "code-quality-eval-usage",
        "with-statement",
        "var-declaration",
        "loose-equality",
        "jwt-none-algorithm",
    ] {
        assert!(
            names.contains(&rule),
            "repaired rule {rule} stopped detecting its target; findings: {names:?}"
        );
    }

    let dockerfile = "ARG API_KEY=abc123\n";
    let dockerfile_findings = findings(&scanner, dockerfile, "Dockerfile.dev");
    let names = pattern_names(&dockerfile_findings);
    assert!(
        names.contains(&"secrets-in-dockerfile"),
        "ARG API_KEY must be detected: {names:?}"
    );
}

/// Files without an extension must not trip extension-scoped patterns.
#[test]
fn extension_scoped_patterns_skip_extensionless_files() {
    let scanner = scanner();
    // The img tag only trips rules scoped to html/jsx/...; a bare README
    // containing one is documentation, not a web page.
    let fs = findings(&scanner, "<img src=\"x.png\">", "README");
    assert!(
        fs.iter().all(|f| f.category != "accessibility"),
        "extensionless files must skip scoped rules: {:?}",
        pattern_names(&fs)
    );
}

/// Literal-assignment secret rules must suppress complete shell expansions
/// after matching them, rather than passing because their matchers stopped
/// recognizing the assignment. Empty fallbacks are pinned in both accepted
/// operator families: the `:-` default and the empty single-dash fallbacks
/// `-`/`=` (`${V-}`, `${V=}`).
#[test]
fn literal_secret_rules_skip_dynamic_shell_credentials() {
    let scanner = scanner();
    let assignments = [
        r#"api_key="${AMORTYX_API_KEY:-}""#,
        r#"api_key="${AMORTYX_API_KEY-}""#,
        r#"api_key="${AMORTYX_API_KEY=}""#,
        r#"api_key="${AMORTYX_API_KEY:-${MINIMAX_API_KEY:-}}""#,
        r#"api_key="$(read_router_key)""#,
        r#"api_key="`read_router_key`""#,
    ];
    let definitions = aegis_patterns::all_patterns();
    for pattern_name in ["hardcoded-tf-secrets", "rust-hardcoded-secret"] {
        let definition: aegis_core::PatternDefinition = definitions
            .iter()
            .find(|pattern| pattern.name == pattern_name)
            .cloned()
            .map(Into::into)
            .expect("the tested secret rule must exist");
        let pattern =
            aegis_core::Pattern::new(definition).expect("the tested secret rule must compile");
        for assignment in assignments.iter().copied() {
            let matches = pattern.find_matches(assignment);
            assert_eq!(
                matches.len(),
                1,
                "{pattern_name} must match the dynamic assignment before exclusion"
            );
            assert!(
                pattern.is_excluded(matches[0].matched_text),
                "{pattern_name} must exclude dynamic assignment {assignment:?} (matched {:?})",
                matches[0].matched_text
            );
        }
        let single_quoted = r"api_key='$AMORTYX_API_KEY'";
        let matches = pattern.find_matches(single_quoted);
        assert_eq!(
            matches.len(),
            1,
            "{pattern_name} must match the literal assignment"
        );
        assert!(
            !pattern.is_excluded(matches[0].matched_text),
            "{pattern_name} must not suppress a single-quoted literal"
        );
    }

    let shell = r#"
api_key="${AMORTYX_API_KEY:-}"
api_key="${AMORTYX_API_KEY-}"
api_key="${AMORTYX_API_KEY=}"
api_key="${AMORTYX_API_KEY:-${MINIMAX_API_KEY:-}}"
api_key="$(read_router_key)"
api_key="`read_router_key`"
"#;
    let fs = findings(&scanner, shell, "scripts/verify_amortyx_batch.sh");
    // Complete finding set, not a filtered subset: anything firing on these
    // six lines is a regression, whatever rule produced it.
    assert!(
        fs.is_empty(),
        "dynamic shell lookups must not be reported at all, got: {:?}",
        pattern_names(&fs)
    );
}

/// A non-empty literal fallback inside a braced expansion is a committed
/// credential, not a runtime lookup: the exclusion must leave it reported.
/// The scanner-level assertion pins the COMPLETE finding set — each rule
/// by name and line — so a rule that stops (or starts) firing here fails
/// loudly instead of hiding behind an existence check. Fixture payloads
/// are assembled with `concat!` (as in `examples.rs`) so the source text
/// never carries a complete quoted credential.
#[test]
fn literal_fallback_in_expansion_stays_reported() {
    let scanner = scanner();
    let definitions = aegis_patterns::all_patterns();
    let assignments = [
        concat!(
            r#"api_key"#,
            r#"="${"#,
            r#"AMORTYX_API_KEY:-st4"#,
            r#"tic-fallback}""#
        ),
        concat!(
            r#"api_key"#,
            r#"="${"#,
            r#"AMORTYX_API_KEY-singledash"#,
            r#"-fb}""#
        ),
        concat!(
            r#"api_key"#,
            r#"="${"#,
            r#"AMORTYX_API_KEY:-${MINIMAX_API_KEY:-st4"#,
            r#"tic-fallback}}""#
        ),
    ];
    for pattern_name in ["hardcoded-tf-secrets", "rust-hardcoded-secret"] {
        let definition: aegis_core::PatternDefinition = definitions
            .iter()
            .find(|pattern| pattern.name == pattern_name)
            .cloned()
            .map(Into::into)
            .expect("the tested secret rule must exist");
        let pattern =
            aegis_core::Pattern::new(definition).expect("the tested secret rule must compile");
        for assignment in assignments.iter().copied() {
            let matches = pattern.find_matches(assignment);
            assert_eq!(
                matches.len(),
                1,
                "{pattern_name} must match the assignment before exclusion"
            );
            assert!(
                !pattern.is_excluded(matches[0].matched_text),
                "{pattern_name} must report a literal fallback in {assignment:?}"
            );
        }
    }

    let shell = concat!(
        r#"api_key"#,
        r#"="${"#,
        r#"AMORTYX_API_KEY:-st4"#,
        r#"tic-fallback}""#,
    );
    let fs = findings(&scanner, shell, "scripts/verify_amortyx_batch.sh");
    let actual: Vec<(&str, usize)> = fs
        .iter()
        .map(|finding| (finding.pattern.as_str(), finding.location.line))
        .collect();
    let expected: Vec<(&str, usize)> = vec![
        ("env-credential-assignment", 1),
        ("hardcoded-tf-secrets", 1),
        ("rust-hardcoded-secret", 1),
    ];
    assert_eq!(
        actual, expected,
        "each matching assignment rule must report the literal fallback, and nothing else may fire"
    );
}

/// Literal payloads inside command substitution or backticks are committed
/// credentials, not runtime lookups: every assignment-shaped secret rule
/// that matches the line must report it, and an argument-free single
/// command word stays suppressed. All five rules that match these shapes
/// (`hardcoded-password`, `hardcoded-credential`, `password-field`,
/// `hardcoded-tf-secrets`, `rust-hardcoded-secret`) share the dynamic
/// exclusion, so one line gets one verdict. The final assertion pins the
/// COMPLETE finding set for the fixture — a rule that starts or stops
/// firing here fails loudly instead of hiding behind a filtered subset.
/// Payload lines are assembled with `concat!` (as in `examples.rs`) so the
/// test source never carries a complete quoted credential assignment.
#[test]
fn substitution_literals_get_one_verdict_from_every_assignment_rule() {
    let scanner = scanner();
    let fixture = [
        // Dynamic variable reference: suppressed by every aligned rule.
        concat!(r#"password"#, r#"="${"#, r#"DB_PASSWORD}""#),
        // Committed literal inside a substitution/backtick: reported.
        concat!(r#"api_key"#, r#"="$("#, r#"cat<<<st4"#, r#"tic-literal)""#),
        concat!(r#"api_key"#, r#"=""#, r#"`cat<<<st4"#, r#"tic-literal`""#),
        concat!(r#"password"#, r#"="$("#, r#"cat<<<st4"#, r#"tic-literal)""#),
        // Argument-free single command word: suppressed.
        r#"api_key="$(read_router_key)""#,
        r#"api_key="`read_router_key`""#,
    ]
    .join("\n");
    let fs = findings(&scanner, &fixture, "scripts/verify_amortyx_batch.sh");

    let actual: Vec<(&str, usize)> = fs
        .iter()
        .map(|finding| (finding.pattern.as_str(), finding.location.line))
        .collect();
    let expected: Vec<(&str, usize)> = vec![
        ("hardcoded-credential", 4),
        ("hardcoded-password", 4),
        ("hardcoded-tf-secrets", 2),
        ("hardcoded-tf-secrets", 3),
        ("hardcoded-tf-secrets", 4),
        ("password-field", 4),
        ("rust-hardcoded-secret", 2),
        ("rust-hardcoded-secret", 3),
        ("rust-hardcoded-secret", 4),
    ];
    assert_eq!(
        actual, expected,
        "finding set must be exactly the committed substitution literals"
    );
}

/// Correct API-integration usage must never be flagged. The original
/// api-integration pack fired on `Authorization: Bearer` headers and
/// try/catch around fetch, labeling good code as leaked secrets.
#[test]
fn correct_api_usage_is_clean() {
    let scanner = scanner();
    let good = "const client = axios.create({ baseURL: api, timeout: 5000 });\n\
                fetch('/api/items', { headers: { Authorization: `Bearer ${token}` } });\n\
                const res = await fetch(url);\n\
                if (!res.ok) throw new Error('bad status');\n\
                const data = await res.json();\n\
                app.post('/github/webhook', express.raw({type: 'application/json'}), verifySignature, handler);\n";
    let fs = findings(&scanner, good, "fixtures/client.ts");
    let api: Vec<_> = fs
        .iter()
        .filter(|f| f.category == "api-integration")
        .map(|f| f.pattern.as_str())
        .collect();
    assert!(api.is_empty(), "correct API usage must be clean: {api:?}");
}

/// Genuine API-integration mistakes must be caught by the intended rules.
#[test]
fn api_integration_mistakes_are_caught() {
    let scanner = scanner();
    let bad = "const d = await (await fetch(url)).json();\n\
               const c2 = axios.create({ baseURL: 'http://localhost:3000' });\n\
               console.log('auth header was', authorization);\n\
               const agent = new https.Agent({ rejectUnauthorized: false });\n\
               app.post('/stripe/webhook', handler);\n";
    let fs = findings(&scanner, bad, "fixtures/bad_client.ts");
    let names = pattern_names(&fs);

    for rule in [
        "api-response-status-unchecked",
        "bearer-token-logged",
        "ssl-verification-disabled",
        "webhook-signature-unchecked",
    ] {
        assert!(
            names.contains(&rule),
            "rule {rule} did not fire on its violation; findings: {names:?}"
        );
    }
}

/// CSS hexadecimal colors are not magic numbers, while numeric timeouts still are.
#[test]
fn magic_number_rule_ignores_hex_colors_and_keeps_numeric_controls() {
    let scanner = scanner();
    let colors = "const palette = ['#0067c0', '#202124', '#1234', '#12345678'];\n\
                  :root { --accent: #0067c0; color: #202124; }\n";
    let color_findings = findings(&scanner, colors, "fixtures/themes.js");
    let magic_colors: Vec<_> = color_findings
        .iter()
        .filter(|finding| finding.pattern == "magic-number")
        .collect();
    assert!(
        magic_colors.is_empty(),
        "CSS hex colors must not be treated as magic numbers: {magic_colors:?}"
    );

    let numeric = findings(
        &scanner,
        "const timeoutMs = 15000;\n",
        "fixtures/timeout.js",
    );
    let magic_numbers: Vec<_> = numeric
        .iter()
        .filter(|finding| finding.pattern == "magic-number")
        .collect();
    assert_eq!(
        magic_numbers.len(),
        1,
        "real numeric constants must remain detectable: {magic_numbers:?}"
    );
    assert_eq!(magic_numbers[0].matched_content, "15000");
}
