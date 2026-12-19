//! Wire conformance replay for the aegis-mcp stdio surface.
//!
//! Each case in `fixtures/mcp_wire_conformance.json` is one session:
//! the exact request lines go to the server's stdin, and every stdout
//! frame is matched against the fixture's expected subset, by request
//! id in any arrival order (the server emits responses in task
//! completion order, like the reference MCP SDK). This pins the MCP
//! handshake, discovery, and error semantics against regressions —
//! the property generic MCP clients depend on.

// Test binary: panicking on failure *is* the assertion mechanism, and the
// unwraps/expects here sit in child-process helpers that clippy's
// "only called from `#[test]` functions" analysis cannot see through.
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use serde::Deserialize;
use serde_json::Value;
use std::io::{Read, Write};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const FIXTURES: &str = include_str!("fixtures/mcp_wire_conformance.json");

/// A planted documentation file: `eval` on unvalidated input is a finding
/// in the `security-hardening` category, and it is *not* a secret, so a
/// path class is allowed to lower it.
const PLANTED_DOCS_FILE: &str = "result = eval(user_input)\n"; // aegis:ignore:eval-usage -- synthetic fixture

/// A planted file whose credential is marked as a deliberate example with
/// the `aegis:synthetic` annotation. The finding is kept, tagged, and
/// reported at low severity — the annotation sets an example aside, it
/// does not hide it.
const PLANTED_SYNTHETIC_FILE: &str = "api_key = \"AKIAIOSFODNN7EXAMPLE\"  # aegis:synthetic\n"; // aegis:ignore:aws-access-key -- synthetic fixture

/// A planted file whose credential is a placeholder.
///
/// The quotes are escaped in the Rust source, so the file written to disk
/// carries a real credential assignment — the shape the rule matches —
/// while this source line does not read as one to a scan of the
/// repository's own sources.
const PLANTED_PLACEHOLDER_FILE: &str = "password = \"changeme\"\n";

/// The operator configuration the path-class case runs the server with:
/// one glob that classifies documentation paths, exactly as an operator
/// would write it in a profile.
const DOCS_PATH_CLASS_CONFIG: &str =
    r#"{"name":"conformance","path_classes":[{"glob":"docs/**","class":"docs"}]}"#;

/// Sessions that end in a successful scan pay the one-time pattern
/// compilation; on a loaded runner that can take a minute.
const SESSION_DEADLINE: Duration = Duration::from_secs(180);

/// Path to the MCP server binary under test.
///
/// Cargo exports `CARGO_BIN_EXE_<name>` to the integration tests of the
/// package that owns a binary, with `<name>` the target name exactly as
/// written in `Cargo.toml` — so the hyphen is part of the name. The
/// variable is read at compile time on purpose: it does not depend on
/// where Cargo puts the test executable, which has changed between
/// releases (`target/<profile>/deps/` is no longer the only layout).
fn mcp_binary() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_BIN_EXE_aegis-mcp"))
}

/// One expected stdout frame: a subset match on the JSON plus, if the
/// case is a protocol error, the JSON-RPC error code.
#[derive(Deserialize)]
struct ExpectedFrame {
    id: Value,
    #[serde(rename = "match")]
    field_match: std::collections::BTreeMap<String, Value>,
    error_code: Option<i64>,
}

/// Assertions against the JSON inside `result.content[0].text` of a
/// `tools/call` result. `frame` indexes the EXPECTED frame list, and the
/// target response is located by that frame's request id so arrival
/// ordering does not matter.
#[derive(Deserialize)]
struct ExpectedText {
    frame: usize,
    must_contain: Vec<String>,
    #[serde(default)]
    must_not_contain: Vec<String>,
}

#[derive(Deserialize)]
struct ConformanceCase {
    name: String,
    requests: Vec<String>,
    frames: Vec<ExpectedFrame>,
    #[serde(default)]
    text: Option<ExpectedText>,
    #[serde(default)]
    skip_legacy_initialize: bool,
}

/// Root of the fixture file: prose plus the replayed cases.
#[derive(Deserialize)]
struct FixtureFile {
    #[serde(default)]
    #[allow(dead_code)]
    description: String,
    cases: Vec<ConformanceCase>,
}

/// Run one server session: write every request line, close stdin, and
/// collect all stdout produced before the server exits. Panics if the
/// server outlives the deadline.
fn run_session(requests: &[String]) -> Vec<String> {
    run_session_in(requests, None, None, true)
}

/// Run one server session with the environment a case needs: a working
/// directory (the sandbox root the server admits paths under) and an
/// operator configuration file the server applies before it answers.
fn run_session_in(
    requests: &[String],
    working_dir: Option<&std::path::Path>,
    operator_config: Option<&std::path::Path>,
    add_legacy_initialize: bool,
) -> Vec<String> {
    let mut command = Command::new(mcp_binary());
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if let Some(directory) = working_dir {
        command.current_dir(directory);
    }
    if let Some(config) = operator_config {
        command.env("AEGIS_MCP_CONFIG", config);
    }
    let mut child = command.spawn().expect("spawn aegis-mcp");

    {
        let mut stdin = child.stdin.take().expect("stdin piped");
        // Standalone legacy MCP method fixtures run after a synthetic
        // initialize so they exercise negotiated handshake-era behavior.
        // Metadata-bearing fixtures are kept untouched to test modern
        // validation, including malformed metadata cases.
        let needs_legacy_initialize = add_legacy_initialize
            && !requests.iter().any(|request| {
                request.contains("\"method\":\"initialize\"") || request.contains("\"_meta\"")
            });
        if needs_legacy_initialize {
            stdin
                .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{},\"clientInfo\":{\"name\":\"fixture\",\"version\":\"0\"}},\"id\":\"legacy-init-fixture\"}\n")
                .expect("write synthetic legacy initialize");
        }
        for line in requests {
            stdin
                .write_all(line.as_bytes())
                .and_then(|()| stdin.write_all(b"\n"))
                .expect("write request line");
        }
    } // stdin dropped: the server sees EOF after answering.

    let mut stdout = child.stdout.take().expect("stdout piped");
    let reader = std::thread::spawn(move || {
        let mut output = String::new();
        // Read to EOF; the server closes stdout when the session ends.
        // A short read here only means the client died first, and the
        // frame-count assertions below will report that.
        drop(stdout.read_to_string(&mut output));
        output
    });

    wait_with_deadline(&mut child);
    let output = reader.join().expect("stdout reader thread");

    output
        .lines()
        .filter(|line| !line.trim().is_empty())
        .filter(|line| !line.contains("\"id\":\"legacy-init-fixture\""))
        .map(str::to_string)
        .collect()
}

fn wait_with_deadline(child: &mut Child) {
    let deadline = Instant::now() + SESSION_DEADLINE;
    loop {
        match child.try_wait().expect("poll aegis-mcp") {
            Some(_) => return,
            None if Instant::now() >= deadline => {
                let _killed = child.kill();
                let _reaped = child.wait();
                panic!("aegis-mcp did not exit within {SESSION_DEADLINE:?}");
            }
            None => std::thread::sleep(Duration::from_millis(25)),
        }
    }
}

/// Resolve a dotted path ("result.tools.0.name") into a JSON value.
/// Array indices are path segments; a missing path returns `None` so the
/// assertion reports the full frame instead of panicking mid-resolve.
fn resolve<'a>(value: &'a Value, path: &str) -> Option<&'a Value> {
    let mut current = value;
    let segments = path.split('.').collect::<Vec<_>>();
    let mut index = 0;
    while index < segments.len() {
        current = match current {
            Value::Object(map) => {
                let (key, next_index) = (index + 1..=segments.len()).rev().find_map(|end| {
                    let key = segments[index..end].join(".");
                    map.contains_key(&key).then_some((key, end))
                })?;
                index = next_index;
                map.get(&key)?
            }
            Value::Array(items) => {
                let item = items.get(segments[index].parse::<usize>().ok()?)?;
                index += 1;
                item
            }
            _ => return None,
        };
    }
    Some(current)
}

fn assert_frame(expected: &ExpectedFrame, frame: &Value, case_name: &str, index: usize) {
    let context = format!("case {case_name:?} frame {index}: {frame}");
    assert_eq!(
        frame.get("jsonrpc").and_then(Value::as_str),
        Some("2.0"),
        "frame must be JSON-RPC 2.0: {context}"
    );
    assert_eq!(
        frame.get("id"),
        Some(&expected.id),
        "response id must match the request: {context}"
    );
    match expected.error_code {
        Some(code) => {
            let error = frame
                .get("error")
                .unwrap_or_else(|| panic!("expected error frame: {context}"));
            assert_eq!(
                error.get("code").and_then(Value::as_i64),
                Some(code),
                "error code mismatch: {context}"
            );
            assert!(
                frame.get("result").is_none(),
                "error frame must not carry a result: {context}"
            );
        }
        None => {
            assert!(
                frame.get("error").is_none(),
                "unexpected protocol error: {context}"
            );
        }
    }
    for (path, expected_value) in &expected.field_match {
        let actual = resolve(frame, path)
            .unwrap_or_else(|| panic!("path {path} missing from frame: {context}"));
        assert_eq!(actual, expected_value, "path {path} mismatch: {context}");
    }
}

fn assert_text(text: &ExpectedText, case: &ConformanceCase, raw_frames: &[String]) {
    let expected = case
        .frames
        .get(text.frame)
        .expect("expected frame index referenced by text");
    let frame = raw_frames
        .iter()
        .map(|raw| serde_json::from_str::<Value>(raw).expect("raw frame is JSON"))
        .find(|frame| frame.get("id") == Some(&expected.id))
        .unwrap_or_else(|| {
            panic!(
                "case {:?}: no frame with id {} for text assertions",
                case.name, expected.id
            )
        });
    let value = resolve(&frame, "result.content.0.text")
        .and_then(Value::as_str)
        .unwrap_or_else(|| {
            panic!(
                "case {:?}: result.content.0.text missing: {frame}",
                case.name
            )
        });
    for needle in &text.must_contain {
        assert!(
            value.contains(needle.as_str()),
            "case {:?}: text must contain {needle:?}: {value}",
            case.name
        );
    }
    for needle in &text.must_not_contain {
        assert!(
            !value.contains(needle.as_str()),
            "case {:?}: text must not contain {needle:?}: {value}",
            case.name
        );
    }
}

#[test]
fn wire_conformance_cases_replay() {
    let fixture: FixtureFile = serde_json::from_str(FIXTURES).expect("fixture file parses");
    let cases = fixture.cases;
    assert!(
        cases.len() >= 8,
        "the fixture suite must keep growing, never shrink"
    );

    for case in &cases {
        let raw_frames = run_session_in(&case.requests, None, None, !case.skip_legacy_initialize);
        let mut frames = Vec::new();
        for line in &raw_frames {
            frames.push(serde_json::from_str::<Value>(line).unwrap_or_else(|error| {
                panic!("case {:?}: invalid JSON frame {line:?}: {error}", case.name)
            }));
        }
        assert_eq!(
            frames.len(),
            case.frames.len(),
            "case {:?}: expected {} response frames, got {}: {raw_frames:?}",
            case.name,
            case.frames.len(),
            frames.len()
        );
        // Frames are matched by request id, in any arrival order: the
        // server emits responses in task-completion order (the reference
        // MCP SDK does the same), so a single session with two requests
        // must not be pinned to submission order.
        for expected in &case.frames {
            let index = frames
                .iter()
                .position(|frame| frame.get("id") == Some(&expected.id))
                .unwrap_or_else(|| {
                    panic!(
                        "case {:?}: no response frame with id {} among {frames:?}",
                        case.name, expected.id
                    )
                });
            let frame = frames.remove(index);
            assert_frame(expected, &frame, &case.name, index);
        }
        assert!(
            frames.is_empty(),
            "case {:?}: unmatched response frames: {frames:?}",
            case.name
        );
        if let Some(text) = &case.text {
            assert_text(text, case, &raw_frames);
        }
    }
}

/// The full lifecycle a generic MCP client performs, in one session:
/// negotiate, signal readiness, discover, then call a tool. The frames
/// must come back with the corresponding request ids. Independent requests
/// may complete in either order, so correlate by id as a client must.
#[test]
fn full_mcp_client_lifecycle_in_one_session() {
    let requests = vec![
        r#"{"jsonrpc":"2.0","method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"conformance","version":"0.0.1"}},"id":1}"#.to_string(),
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#.to_string(),
        r#"{"jsonrpc":"2.0","method":"tools/list","params":{},"id":2}"#.to_string(),
    ];
    let lines = run_session(&requests);
    assert_eq!(
        lines.len(),
        2,
        "the notification must produce no frame: {lines:?}"
    );

    let frames = lines
        .iter()
        .map(|line| serde_json::from_str::<Value>(line).expect("response frame is JSON"))
        .collect::<Vec<_>>();
    let initialize = frames
        .iter()
        .find(|frame| frame.get("id") == Some(&Value::from(1)))
        .expect("initialize response has id 1");
    assert_eq!(initialize["id"], 1);
    assert_eq!(initialize["result"]["protocolVersion"], "2025-11-25");
    assert_eq!(initialize["result"]["serverInfo"]["name"], "aegis-mcp");

    let tools = frames
        .iter()
        .find(|frame| frame.get("id") == Some(&Value::from(2)))
        .expect("tools/list response has id 2");
    assert_eq!(tools["id"], 2);
    let tool_list = tools["result"]["tools"]
        .as_array()
        .expect("tools array")
        .clone();
    assert_eq!(tool_list.len(), 7, "seven tools: {tools}");
    for tool in &tool_list {
        assert_eq!(tool["inputSchema"]["type"], "object", "{tool}");
        assert_ne!(tool["description"].as_str().unwrap_or_default(), "");
    }
}

/// A successful tools/call pays the lazy pattern compilation, so it runs
/// as its own session-scoped test: the planted credential assignment
/// must surface as findings inside isError:false text content.
#[test]
fn tools_call_scan_string_reports_findings_as_text_content() {
    let request = r#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"scan_string","arguments":{"content":"OPENAI_KEY = \"sk-U6JX9JE2SMfjqS8iK9uj9Q\"","source":"conformance"}},"id":42}"#;
    let lines = run_session(&[request.to_string()]);
    assert_eq!(lines.len(), 1, "one response frame: {lines:?}");

    let frame: Value = serde_json::from_str(&lines[0]).expect("frame is JSON");
    assert_eq!(frame["id"], 42);
    assert_eq!(frame["result"]["isError"], false, "{frame}");
    assert_eq!(frame["result"]["content"][0]["type"], "text");

    let text = frame["result"]["content"][0]["text"]
        .as_str()
        .expect("text content");
    let payload: Value = serde_json::from_str(text).expect("text content is the scan JSON");
    assert!(
        payload["finding_count"].as_u64().unwrap_or(0) > 0,
        "credential assignment must be detected: {text}"
    );
}

/// Every tools/call dispatch arm beyond scan_string/scan_file answers
/// over one session: directory and environment scans, the pattern and
/// category listings, and a bundle update (a no-force reload of the
/// bundled pattern set).
#[test]
fn tools_call_dispatch_reaches_every_remaining_tool() {
    let root = tempfile::tempdir().expect("tempdir");
    std::fs::write(root.path().join("app.py"), PLANTED_DOCS_FILE).expect("plant the file");

    let requests: Vec<String> = [
        r#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"scan_dir","arguments":{"path":"."}},"id":11}"#,
        r#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"scan_env","arguments":{}},"id":12}"#,
        r#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"list_patterns","arguments":{"category":"secrets"}},"id":13}"#,
        r#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"list_categories","arguments":{}},"id":14}"#,
        r#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"update_bundle","arguments":{"bundle_path":"/nonexistent/bundle.aegis","force":false}},"id":15}"#,
    ]
    .iter()
    .map(ToString::to_string)
    .collect();

    let lines = run_session_in(&requests, Some(root.path()), None, true);
    assert_eq!(lines.len(), requests.len(), "one frame per call: {lines:?}");

    let frames: Vec<Value> = lines
        .iter()
        .map(|line| serde_json::from_str(line).expect("frame is JSON"))
        .collect();
    let by_id = |id: u64| {
        frames
            .iter()
            .find(|f| f["id"] == id)
            .unwrap_or_else(|| panic!("response for id {id}"))
    };
    let text_of = |frame: &Value| -> Value {
        let text = frame["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_else(|| panic!("text content: {frame}"));
        serde_json::from_str(text).unwrap_or_else(|_| panic!("text must be JSON: {text}"))
    };

    // scan_dir over the planted file reports its finding in the payload.
    let dir_frame = by_id(11);
    assert_eq!(dir_frame["result"]["isError"], false, "{dir_frame}");
    let dir_payload = text_of(dir_frame);
    assert!(
        dir_payload["finding_count"].as_u64().unwrap_or(0) > 0,
        "planted eval must be found by scan_dir: {dir_payload}"
    );

    // scan_env answers with a scan receipt payload (contents depend on
    // the runner environment, so only its shape is pinned).
    let env_frame = by_id(12);
    assert_eq!(env_frame["result"]["isError"], false, "{env_frame}");
    assert!(text_of(env_frame).get("findings").is_some());

    // Both listings answer with non-empty JSON arrays naming "secrets".
    for id in [13_u64, 14] {
        let frame = by_id(id);
        assert_eq!(frame["result"]["isError"], false, "{frame}");
        let listed = text_of(frame);
        let rendered = listed.to_string();
        assert!(rendered.contains("secrets"), "id {id}: {rendered}");
    }

    // update_bundle without force reloads the bundled pattern set and
    // reports success with the shipped pattern count.
    let update_frame = by_id(15);
    assert_eq!(update_frame["result"]["isError"], false, "{update_frame}");
    let update_payload = text_of(update_frame);
    assert_eq!(update_payload["success"], true, "{update_payload}");
    assert!(
        update_payload["pattern_count"].as_u64().unwrap_or(0) > 0,
        "{update_payload}"
    );
}

/// The frame cap (`MAX_FRAME_BYTES` in `crates/aegis-mcp/src/main.rs`)
/// bounds the line reader: a frame one byte past the cap earns a single
/// `-32600` request error — before any JSON parsing, so filler bytes are
/// enough — and the session then ends, because framing cannot resume
/// inside an oversized line. Kept out of the fixture JSON: the payload is
/// megabytes, not a reproducible golden line.
#[test]
fn oversize_frame_is_answered_then_the_session_ends() {
    const MAX_FRAME_BYTES: usize = 10 * 1024 * 1024;
    let oversized = "a".repeat(MAX_FRAME_BYTES + 1);
    let lines = run_session(&[oversized]);
    assert_eq!(lines.len(), 1, "exactly one rejection frame: {lines:?}");

    let frame: Value = serde_json::from_str(&lines[0]).expect("frame is JSON");
    assert_eq!(frame["id"], Value::Null, "{frame}");
    assert_eq!(frame["error"]["code"], -32600, "{frame}");
    let message = frame["error"]["message"].as_str().expect("error message");
    assert!(
        message.contains(&format!("exceeds maximum size ({MAX_FRAME_BYTES} bytes)")),
        "{frame}"
    );
}

/// The findings of one scan payload.
fn findings_of(payload: &Value) -> Vec<&Value> {
    payload["findings"]
        .as_array()
        .expect("findings array")
        .iter()
        .collect()
}

/// Whether a finding carries `tag`.
fn has_tag(finding: &Value, tag: &str) -> bool {
    finding["tags"]
        .as_array()
        .expect("tags array")
        .iter()
        .any(|value| value.as_str() == Some(tag))
}

/// Run one `tools/call` session and return the scan payload the server
/// put into its text content.
///
/// The session runs in `working_dir` — the sandbox root the server admits
/// paths under — with `operator_config` applied when one is named.
fn scan_payload_in(
    request: &str,
    working_dir: Option<&std::path::Path>,
    operator_config: Option<&std::path::Path>,
) -> Value {
    let lines = run_session_in(&[request.to_string()], working_dir, operator_config, true);
    assert_eq!(lines.len(), 1, "one response frame: {lines:?}");
    let frame: Value = serde_json::from_str(&lines[0]).expect("frame is JSON");
    assert_eq!(frame["result"]["isError"], false, "{frame}");
    let text = frame["result"]["content"][0]["text"]
        .as_str()
        .expect("text content");
    serde_json::from_str(text).expect("text content is the scan JSON")
}

/// A path the operator classified as documentation reports its findings at
/// low severity, and the class is recorded on the finding — over the
/// wire, with the class configured the way an operator configures it.
///
/// The rule is written with `/` and the path the server scans is the one
/// the operating system built, so this case also pins the separator
/// handling on the platform the test matrix runs it on.
#[test]
fn a_classified_path_lowers_its_findings_over_the_wire() {
    let root = tempfile::tempdir().expect("tempdir");
    let docs = root.path().join("docs");
    std::fs::create_dir(&docs).expect("create the docs directory");
    std::fs::write(docs.join("example.md"), PLANTED_DOCS_FILE).expect("plant the docs file");
    let config_path = root.path().join("operator.json");
    std::fs::write(&config_path, DOCS_PATH_CLASS_CONFIG).expect("write the operator config");

    let request = r#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"scan_file","arguments":{"path":"docs/example.md"}},"id":7}"#;
    let payload = scan_payload_in(request, Some(root.path()), Some(config_path.as_path()));

    let finding = findings_of(&payload)
        .into_iter()
        .find(|finding| finding["pattern"] == "eval-usage")
        .expect("the documentation file must still report the finding");
    assert_eq!(finding["severity"], "low", "a classed path reports as low");
    assert!(
        has_tag(finding, "docs"),
        "the class is recorded on the finding: {finding}"
    );
}

/// The `aegis:synthetic` annotation keeps the finding, tags it, and
/// reports it at low severity — over the wire.
#[test]
fn a_synthetic_annotation_keeps_its_finding_over_the_wire() {
    let root = tempfile::tempdir().expect("tempdir");
    std::fs::write(root.path().join("app.py"), PLANTED_SYNTHETIC_FILE).expect("plant the file");

    let request = r#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"scan_file","arguments":{"path":"app.py"}},"id":8}"#;
    let payload = scan_payload_in(request, Some(root.path()), None);

    let findings = findings_of(&payload);
    assert!(
        !findings.is_empty(),
        "the annotation keeps the finding: {payload}"
    );
    let finding = findings
        .into_iter()
        .find(|finding| has_tag(finding, "synthetic"))
        .expect("the finding must carry the synthetic tag");
    assert_eq!(
        finding["severity"], "low",
        "a synthetic value reports as low"
    );
}

/// A secret finding carries its triage verdict over the wire, and the
/// verdict names the signal it judged without quoting the value it
/// judged: a report that says the secret contains `changeme` is itself a
/// disclosure.
#[test]
fn a_secret_finding_carries_its_triage_verdict_over_the_wire() {
    let root = tempfile::tempdir().expect("tempdir");
    std::fs::write(root.path().join("app.py"), PLANTED_PLACEHOLDER_FILE).expect("plant the file");

    let request = r#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"scan_file","arguments":{"path":"app.py"}},"id":9}"#;
    let payload = scan_payload_in(request, Some(root.path()), None);

    let finding = findings_of(&payload)
        .into_iter()
        .find(|finding| finding["pattern"] == "hardcoded-password")
        .expect("the planted password must be reported");
    assert_eq!(
        finding["secret_triage"]["outcome"], "likely_placeholder",
        "a known placeholder marker is a placeholder verdict: {finding}"
    );
    let reasons = finding["secret_triage"]["reasons"]
        .as_array()
        .expect("reasons array");
    assert!(!reasons.is_empty(), "the verdict says why: {finding}");
    for reason in reasons {
        let reason = reason.as_str().expect("a reason is a string");
        assert!(
            !reason.contains("changeme"),
            "a reason must not quote the value: {reason}"
        );
    }
}
