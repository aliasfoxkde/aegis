//! Model Context Protocol (MCP) lifecycle and discovery layer.
//!
//! The server's scanning surface is the custom method set registered in
//! [`crate::main`] (`scan_string`, `scan_file`, …). This module adds the
//! standard MCP methods a generic client needs before it can use any of
//! that: the `initialize` handshake, `notifications/initialized`,
//! `tools/list` discovery, `tools/call` dispatch, and `ping`.
//!
//! The stdio transport supports handshake-era revisions through 2025-11-25
//! and the stateless 2026-07-28 per-request protocol.
//!
//! Tool failures are reported inside the `tools/call` result with
//! `isError: true` (sandbox rejections, unreadable files, unknown tools),
//! not as JSON-RPC protocol errors — that distinction is what lets an MCP
//! client show the failure to the model instead of treating it as a
//! broken transport.

use crate::AegisRpcImpl;
use jsonrpc_core::{IoHandler, Params, Result, Value};
use serde::Deserialize;
use serde_json::json;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// Handshake-era protocol versions this server can speak, newest last.
pub const SUPPORTED_PROTOCOL_VERSIONS: [&str; 4] =
    ["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"];

/// The handshake version answered when the client requests nothing we support.
pub const LATEST_PROTOCOL_VERSION: &str = "2025-11-25";

/// The modern stateless protocol revision supported per request.
pub const STATELESS_PROTOCOL_VERSION: &str = "2026-07-28";

/// Per-request wall-clock guard, in milliseconds, applied when the client
/// does not configure one. Chosen below any plausible hang threshold yet
/// high enough for pathological directory scans; `0` (or a direct
/// `AEGIS_MCP_TOOL_TIMEOUT_MS=0`) disables the guard.
pub const DEFAULT_TOOL_TIMEOUT_MS: u64 = 600_000;

/// Environment knob for [`tool_timeout`]; a value of `0` disables the
/// per-request guard entirely.
pub const TOOL_TIMEOUT_ENV: &str = "AEGIS_MCP_TOOL_TIMEOUT_MS";

/// Per-request wall-clock guard. Returns `None` when the guard is
/// disabled via [`TOOL_TIMEOUT_ENV`] = `0`.
#[must_use]
pub fn tool_timeout() -> Option<std::time::Duration> {
    let millis = std::env::var(TOOL_TIMEOUT_ENV)
        .ok()
        .and_then(|raw| raw.trim().parse::<u64>().ok())
        .unwrap_or(DEFAULT_TOOL_TIMEOUT_MS);
    (millis > 0).then(|| std::time::Duration::from_millis(millis))
}

/// Wake-up handle for one in-flight request. When an MCP client sends
/// `notifications/cancelled`, the transport wakes the response waiter.
/// Blocking work already underway may continue until it finishes.
#[derive(Default)]
pub struct CancelState {
    notify: tokio::sync::Notify,
}

impl CancelState {
    /// Resolve when the owning client has cancelled the request this
    /// handle was tracked for.
    pub async fn cancelled(&self) {
        self.notify.notified().await;
    }
}

/// Registry of in-flight request wake-ups, keyed by the serialized
/// JSON-RPC request id (`serde_json` text, so `"1"` for `id: 1` and
/// `"\"1\""` for `id: "1"`, both sides identical).
pub type CancelRegistry = Arc<Mutex<HashMap<String, Arc<CancelState>>>>;

/// Create an empty cancellation registry for one server session.
#[must_use]
pub fn new_cancellation_registry() -> CancelRegistry {
    Arc::new(Mutex::new(HashMap::new()))
}

/// Begin tracking a request so a later cancellation notification can
/// reach it. The returned handle must be polled by the request task via
/// [`CancelState::cancelled`].
pub fn track_request(registry: &CancelRegistry, request_id: &Value) -> Arc<CancelState> {
    let state = Arc::new(CancelState::default());
    if let Ok(mut entries) = registry.lock() {
        entries.insert(request_id.to_string(), state.clone());
    }
    state
}

/// Stop tracking a request whose task has ended; later cancellation
/// notifications for it are then ignored, per the MCP cancellation rules.
pub fn untrack_request(registry: &CancelRegistry, request_id: &Value) {
    if let Ok(mut entries) = registry.lock() {
        entries.remove(&request_id.to_string());
    }
}

/// `notifications/cancelled` parameters. The `reason` field is optional
/// per the spec and unused here beyond the deserializer ignoring it.
#[derive(Debug, Deserialize)]
pub struct CancelledParams {
    #[serde(rename = "requestId")]
    pub request_id: Value,
}

/// Wake a tracked request, if it is still in flight; unknown or
/// already-completed ids are ignored, as the MCP spec directs.
fn wake_cancelled(registry: &CancelRegistry, request_id: &Value) {
    if let Ok(entries) = registry.lock() {
        if let Some(state) = entries.get(&request_id.to_string()) {
            state.notify.notify_one();
        }
    }
}

/// `initialize` request parameters, parsed liberally: unknown fields are
/// ignored and missing optional fields fall back to descriptive
/// placeholders, because the server must stay usable with clients across
/// MCP revisions.
#[derive(Debug, Deserialize)]
pub struct InitializeParams {
    #[serde(default, rename = "protocolVersion")]
    pub protocol_version: Option<String>,
    /// Client capability set. Parsed and ignored: this server only
    /// advertises `tools`, and no client capability changes our answers.
    #[serde(default)]
    #[allow(dead_code)]
    // aegis-allow: client capabilities are parsed for wire compatibility; this server advertises only tools | expires=2027-12-31 | approver=maintainers
    pub capabilities: Value,
    // `clientInfo` is deliberately not captured — serde ignores unknown
    // fields, and the server never needs the client's identity.
}

/// Negotiate the protocol version: echo the client's request when we
/// support it, otherwise answer with our latest.
#[must_use]
pub fn negotiate_protocol_version(requested: Option<&str>) -> &'static str {
    requested
        .and_then(|version| {
            SUPPORTED_PROTOCOL_VERSIONS
                .iter()
                .copied()
                .find(|supported| *supported == version)
        })
        .unwrap_or(LATEST_PROTOCOL_VERSION)
}

/// The `initialize` result: negotiated version, the `tools` capability,
/// server identity, and the sandbox rule every caller needs to know.
#[must_use]
pub fn initialize_result(params: &InitializeParams) -> Value {
    let version = negotiate_protocol_version(params.protocol_version.as_deref());
    json!({
        "protocolVersion": version,
        "capabilities": {
            "tools": { "listChanged": false },
        },
        "serverInfo": {
            "name": env!("CARGO_PKG_NAME"),
            "version": env!("CARGO_PKG_VERSION"),
        },
        "instructions": format!(
            "Aegis security scanner. {} Scan paths must stay under the server's working directory; \
             anything else is rejected as a sandbox violation.",
            server_description()
        ),
    })
}

fn server_description() -> &'static str {
    "Every scan returns findings (with the matched secret text redacted), a risk score, coverage stats, and a receipt."
}

/// One entry of `tools/list`: the name an MCP client selects, the
/// description the model reads, and the JSON Schema its arguments must
/// satisfy.
#[must_use]
pub fn tool_definitions() -> Vec<Value> {
    vec![
        tool(
            "scan_string",
            "Scan in-memory source text for security issues (secrets, PII, injection, and more).",
            json!({
                "type": "object",
                "properties": {
                    "content": { "type": "string", "description": "Text to scan" },
                    "source": { "type": "string", "description": "Label recorded in the scan receipt" },
                    "options": scan_options_schema(),
                },
                "required": ["content"],
                "additionalProperties": false,
            }),
        ),
        tool(
            "scan_file",
            "Scan one file under the server's working directory.",
            path_with_options_schema("File to scan; must stay under the server's working directory"),
        ),
        tool(
            "scan_dir",
            "Scan a directory recursively, honouring .gitignore and .aegisignore.",
            path_with_options_schema("Directory to scan; must stay under the server's working directory"),
        ),
        tool(
            "scan_env",
            "Scan the server process's environment variables for leaked credentials.",
            json!({ "type": "object", "properties": {}, "additionalProperties": false }),
        ),
        tool(
            "list_patterns",
            "List detection rules, optionally filtered by category.",
            json!({
                "type": "object",
                "properties": {
                    "category": { "type": "string", "description": "Only return rules in this category" },
                },
                "additionalProperties": false,
            }),
        ),
        tool(
            "list_categories",
            "List the detection rule categories the server can report.",
            json!({ "type": "object", "properties": {}, "additionalProperties": false }),
        ),
        tool(
            "update_bundle",
            "Replace the detection rule set. Without arguments, reinstalls the rules compiled into the server.",
            json!({
                "type": "object",
                "properties": {
                    "bundlePath": { "type": "string", "description": "Path to a signed bundle; omitted means the built-in rules" },
                    "force": { "type": "boolean", "description": "Reserved for compatibility; has no effect" },
                },
                "additionalProperties": false,
            }),
        ),
    ]
}

fn tool(name: &str, description: &str, input_schema: Value) -> Value {
    // scan/list tools only read; `update_bundle` replaces the rule set.
    let read_only = name != "update_bundle";
    let mut tool = json!({
        "name": name,
        "description": description,
        "annotations": { "readOnlyHint": read_only, "openWorldHint": false },
    });
    tool["inputSchema"] = input_schema;
    tool
}

/// The per-scan options object shared by the scan tools. Fields the
/// operator owns (sandbox root, path classes, baseline) are deliberately
/// absent: a client can narrow a scan, never widen what the operator set.
fn scan_options_schema() -> Value {
    json!({
        "type": "object",
        "description": "Optional per-scan overrides; absent fields fall back to the operator configuration",
        "properties": {
            "severityThreshold": { "type": "string", "description": "Lowest severity to report (critical|high|medium|low|info); can only narrow the operator threshold" },
            "categories": { "type": "array", "items": { "type": "string" }, "description": "Only report these categories; intersects with operator categories when configured" },
            "maxFileSize": { "type": "integer", "description": "Skip files larger than this many bytes; the lower operator or request limit applies" },
            "scanBinary": { "type": "boolean", "description": "Include binary files only if the operator also permits it" },
            "useGitignore": { "type": "boolean", "description": "Honor .gitignore when either the operator or request enables it" },
            "useAegisignore": { "type": "boolean", "description": "Honor .aegisignore when either the operator or request enables it" },
            "detectClones": { "type": "boolean", "description": "Detect copy-paste code clones if either the operator or request enables it" },
        },
        "additionalProperties": false,
    })
}

fn path_with_options_schema(description: &str) -> Value {
    json!({
        "type": "object",
        "properties": {
            "path": { "type": "string", "description": description },
            "options": scan_options_schema(),
        },
        "required": ["path"],
        "additionalProperties": false,
    })
}

/// Per-scan option overrides a client may pass with a scan call.
///
/// Every field is optional; a field that is absent falls through to the
/// operator configuration in force (or the built-in default when no
/// operator profile was applied). Fields the operator owns are not
/// present at all: the sandbox root, the path classes, and the baseline
/// are content the scan reads or rules the operator set, and a client
/// that could loosen them could weaken the scan it asked for.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScanOverrides {
    /// Lowest severity to report (`critical`, `high`, `medium`, `low`,
    /// `info`). The stricter of the override and the operator threshold
    /// wins when both are set, so a client can narrow but never widen.
    #[serde(default)]
    pub severity_threshold: Option<String>,
    /// Only report findings in these categories; intersects with the
    /// operator category list when it is constrained.
    #[serde(default)]
    pub categories: Option<Vec<String>>,
    /// Skip files larger than this many bytes; the lower limit applies.
    #[serde(default)]
    pub max_file_size: Option<u64>,
    /// Include binary files only when the operator also permits it.
    #[serde(default)]
    pub scan_binary: Option<bool>,
    /// Honor `.gitignore` when either the operator or request enables it.
    #[serde(default)]
    pub use_gitignore: Option<bool>,
    /// Honor `.aegisignore` when either the operator or request enables it.
    #[serde(default)]
    pub use_aegisignore: Option<bool>,
    /// Detect copy-paste code clones when either the operator or request
    /// enables it; pairs land in the scan statistics.
    #[serde(default)]
    pub detect_clones: Option<bool>,
}

/// `tools/call` parameters. `arguments` is optional because the schema of
/// several tools allows `{}`; a missing `name` is a protocol-level
/// invalid-params error.
#[derive(Debug, Deserialize)]
pub struct CallToolParams {
    pub name: String,
    #[serde(default)]
    pub arguments: Option<Value>,
}

/// The `tools/call` result envelope demanded by the MCP spec: tool output
/// is text content, and tool failures are flagged with `isError` instead
/// of failing the JSON-RPC call.
#[must_use]
pub fn call_tool_result(text: &str, is_error: bool) -> Value {
    json!({
        "content": [ { "type": "text", "text": text } ],
        "isError": is_error,
    })
}

/// Compact JSON serialization for embedding a scan/list result as the
/// text content of a `tools/call` response.
fn to_text<T: serde::Serialize>(value: &T) -> String {
    serde_json::to_string(value)
        .unwrap_or_else(|error| format!("{{\"serialization_error\":\"{error}\"}}"))
}

/// Tool execution as the shared internal implementations see it: either a
/// serialized result, or a message that becomes `isError: true` content.
type ToolOutcome = std::result::Result<String, String>;

/// Dispatch one `tools/call` to the matching internal implementation.
///
/// The argument shapes mirror the legacy custom methods (which stay
/// registered), so both surfaces stay behaviourally identical.
async fn dispatch_tool(rpc: &AegisRpcImpl, name: &str, arguments: Option<Value>) -> ToolOutcome {
    #[derive(Deserialize)]
    struct PathArgs {
        path: String,
        #[serde(default)]
        options: Option<ScanOverrides>,
    }
    #[derive(Deserialize)]
    struct ScanStringArgsWithOverrides {
        content: String,
        #[serde(default)]
        source: Option<String>,
        #[serde(default)]
        options: Option<ScanOverrides>,
    }
    #[derive(Deserialize)]
    struct CategoryArgs {
        #[serde(default)]
        category: Option<String>,
    }
    #[derive(Deserialize)]
    struct UpdateBundleArgs {
        #[serde(default, rename = "bundlePath")]
        bundle_path: Option<String>,
        #[serde(default)]
        force: Option<bool>,
    }

    fn parse_args<T: serde::de::DeserializeOwned>(
        arguments: Option<Value>,
        tool_name: &str,
    ) -> std::result::Result<T, String> {
        let arguments = arguments.unwrap_or(Value::Null);
        serde_json::from_value(arguments)
            .map_err(|error| format!("invalid arguments for tool {tool_name}: {error}"))
    }

    let error_to_message = |error: jsonrpc_core::Error| error.message;

    match name {
        "scan_string" => {
            let args: ScanStringArgsWithOverrides = parse_args(arguments, name)?;
            let source = args.source.unwrap_or_else(|| String::from("<input>"));
            rpc.scan_string_with_options(args.content, source, args.options)
                .await
                .map(|response| to_text(&response))
                .map_err(error_to_message)
        }
        "scan_file" => {
            let args: PathArgs = parse_args(arguments, name)?;
            rpc.scan_file_with_options(args.path, args.options)
                .await
                .map(|response| to_text(&response))
                .map_err(error_to_message)
        }
        "scan_dir" => {
            let args: PathArgs = parse_args(arguments, name)?;
            rpc.scan_dir_with_options(args.path, args.options)
                .await
                .map(|response| to_text(&response))
                .map_err(error_to_message)
        }
        "scan_env" => rpc
            .scan_env()
            .await
            .map(|response| to_text(&response))
            .map_err(error_to_message),
        "list_patterns" => {
            let args: CategoryArgs = parse_args(arguments, name)?;
            rpc.list_patterns(args.category)
                .await
                .map(|response| to_text(&response))
                .map_err(error_to_message)
        }
        "list_categories" => rpc
            .list_categories()
            .await
            .map(|categories| to_text(&categories))
            .map_err(error_to_message),
        "update_bundle" => {
            let args: UpdateBundleArgs = parse_args(arguments, name)?;
            rpc.update_bundle(args.bundle_path, args.force.unwrap_or(false))
                .await
                .map(|response| to_text(&response))
                .map_err(error_to_message)
        }
        other => Err(format!("unknown tool: {other}")),
    }
}

/// Register the MCP lifecycle and discovery methods on `io`.
///
/// The custom method set stays registered separately (legacy surface);
/// the two share the same [`AegisRpcImpl`], so results never diverge.
///
/// `registry` is the in-flight cancellation registry the transport
/// tracks requests with; the `notifications/cancelled` handler wakes
/// through it.
pub fn register(io: &mut IoHandler, rpc: Arc<AegisRpcImpl>, registry: CancelRegistry) {
    io.add_method("server/discover", |_params: Params| {
        Box::pin(async move {
            Ok(json!({
                "resultType": "complete",
                "supportedVersions": [STATELESS_PROTOCOL_VERSION],
                "capabilities": { "tools": { "listChanged": false } },
                "_meta": { "io.modelcontextprotocol/serverInfo": {
                    "name": env!("CARGO_PKG_NAME"),
                    "version": env!("CARGO_PKG_VERSION")
                } },
                "instructions": format!(
                    "Aegis security scanner. {} Scan paths must stay under the server's working directory; anything else is rejected as a sandbox violation.",
                    server_description()
                ),
                "ttlMs": 300_000,
                "cacheScope": "public"
            }))
        })
    });
    io.add_method("initialize", |params: Params| {
        Box::pin(async move {
            let params: InitializeParams = parse_params(params)?;
            Ok(initialize_result(&params))
        })
    });

    // The client's "I know who you are" notification: nothing to do and
    // nothing to answer — jsonrpc-core runs notification handlers to
    // completion synchronously and emits no response frame.
    io.add_notification("notifications/initialized", |_params: Params| {});

    // Cancellation (MCP utilities/cancellation): wake the tracked
    // request; unknown, malformed, or already-completed cancellations
    // are silently ignored, and the cancelled request emits no response.
    // jsonrpc-core runs notification handlers synchronously, which is
    // exactly right for a wake-up that stores no per-entry state beyond
    // the notify permit.
    io.add_notification("notifications/cancelled", move |params: Params| {
        if let Ok(params) = params.parse::<CancelledParams>() {
            wake_cancelled(&registry, &params.request_id);
        }
    });

    io.add_method("tools/list", |_params: Params| {
        Box::pin(async move { Ok(json!({ "tools": tool_definitions() })) })
    });

    io.add_method("tools/call", move |params: Params| {
        let handler = rpc.clone();
        Box::pin(async move {
            let params: CallToolParams = parse_params(params)?;
            match dispatch_tool(&handler, &params.name, params.arguments).await {
                Ok(text) => Ok(call_tool_result(&text, false)),
                Err(message) => Ok(call_tool_result(&message, true)),
            }
        })
    });

    io.add_method("ping", |_params: Params| {
        Box::pin(async move { Ok(json!({})) })
    });

    io.add_method("prompts/list", |_params: Params| {
        Box::pin(async move { Ok(json!({ "prompts": [] })) })
    });

    io.add_method("resources/list", |_params: Params| {
        Box::pin(async move { Ok(json!({ "resources": [] })) })
    });

    // Clients may probe resource templates even without a `resources`
    // capability; an empty list keeps them from misreporting the server
    // as broken (had they received a bare `-32601`).
    io.add_method("resources/templates/list", |_params: Params| {
        Box::pin(async move { Ok(json!({ "resourceTemplates": [] })) })
    });
}

/// Dispatch one stdio request with modern per-request negotiation when its
/// metadata identifies the stateless protocol. Legacy requests retain the
/// existing JSON-RPC behavior.
pub async fn handle_request(
    io: &IoHandler,
    line: &str,
    legacy_initialized: bool,
) -> Option<String> {
    let Ok(mut request) = serde_json::from_str::<Value>(line) else {
        return io.handle_request(line).await;
    };
    let Some(method) = request.get("method").and_then(Value::as_str) else {
        return io.handle_request(line).await;
    };
    let id = request.get("id").cloned();
    let params = request.get("params");
    let meta = params.and_then(|value| value.get("_meta"));
    let Some(metadata) = meta else {
        let requires_protocol_metadata = matches!(
            method,
            "server/discover"
                | "tools/list"
                | "tools/call"
                | "ping"
                | "prompts/list"
                | "resources/list"
                | "resources/templates/list"
        );
        if legacy_initialized || !requires_protocol_metadata {
            return io.handle_request(line).await;
        }
        return id.map(|id| {
            serde_json::json!({
            "jsonrpc": "2.0", "id": id,
            "error": { "code": -32602, "message": "Request is missing required protocol metadata" }
        }).to_string()
        });
    };
    let Some(version) = metadata
        .get("io.modelcontextprotocol/protocolVersion")
        .and_then(Value::as_str)
    else {
        return id.map(|id| serde_json::json!({
            "jsonrpc": "2.0", "id": id,
            "error": { "code": -32602, "message": "Modern requests require protocolVersion metadata" }
        }).to_string());
    };

    if version != STATELESS_PROTOCOL_VERSION {
        return id.map(|id| {
            serde_json::json!({
                "jsonrpc": "2.0", "id": id,
                "error": {
                    "code": -32022,
                    "message": "Unsupported protocol version",
                    "data": { "supported": [STATELESS_PROTOCOL_VERSION], "requested": version }
                }
            })
            .to_string()
        });
    }

    if !metadata
        .get("io.modelcontextprotocol/clientCapabilities")
        .is_some_and(Value::is_object)
    {
        return id.map(|id| serde_json::json!({
            "jsonrpc": "2.0", "id": id,
            "error": { "code": -32602, "message": "Modern requests require clientCapabilities metadata" }
        }).to_string());
    }
    if method == "server/discover" {
        if let Some(params) = request.get_mut("params").and_then(Value::as_object_mut) {
            params.clear();
        }
    }
    let response = io.handle_request(&request.to_string()).await?;
    let mut response: Value = serde_json::from_str(&response).ok()?;
    if let Some(result) = response.get_mut("result").and_then(Value::as_object_mut) {
        result
            .entry("resultType")
            .or_insert_with(|| Value::String("complete".into()));
        result.entry("_meta").or_insert_with(|| {
            serde_json::json!({
                "io.modelcontextprotocol/serverInfo": {
                    "name": env!("CARGO_PKG_NAME"), "version": env!("CARGO_PKG_VERSION")
                }
            })
        });
    }
    Some(response.to_string())
}

fn parse_params<T: serde::de::DeserializeOwned>(params: Params) -> Result<T> {
    params.parse().map_err(|error| jsonrpc_core::Error {
        code: jsonrpc_core::ErrorCode::InvalidParams,
        message: error.to_string(),
        data: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timeout_environment_uses_default_valid_values_and_disable_switch() {
        let previous = std::env::var_os(TOOL_TIMEOUT_ENV);
        std::env::remove_var(TOOL_TIMEOUT_ENV);
        assert_eq!(
            tool_timeout(),
            Some(std::time::Duration::from_millis(DEFAULT_TOOL_TIMEOUT_MS))
        );

        std::env::set_var(TOOL_TIMEOUT_ENV, "25");
        assert_eq!(tool_timeout(), Some(std::time::Duration::from_millis(25)));
        std::env::set_var(TOOL_TIMEOUT_ENV, "0");
        assert_eq!(tool_timeout(), None);
        std::env::set_var(TOOL_TIMEOUT_ENV, "not-a-number");
        assert_eq!(
            tool_timeout(),
            Some(std::time::Duration::from_millis(DEFAULT_TOOL_TIMEOUT_MS))
        );

        if let Some(value) = previous {
            std::env::set_var(TOOL_TIMEOUT_ENV, value);
        } else {
            std::env::remove_var(TOOL_TIMEOUT_ENV);
        }
    }

    #[tokio::test]
    async fn cancellation_notification_wakes_the_tracked_request() {
        let registry = new_cancellation_registry();
        let request_id = json!(37);
        let state = track_request(&registry, &request_id);
        let rpc = AegisRpcImpl::new(Arc::new(crate::ServerState::new()));
        let mut io = IoHandler::new();
        register(&mut io, Arc::new(rpc), registry.clone());

        let response = io
            .handle_request(
                r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":37}}"#,
            )
            .await;
        assert!(response.is_none(), "notifications do not receive responses");
        tokio::time::timeout(std::time::Duration::from_secs(1), state.cancelled())
            .await
            .expect("tracked cancellation wakes its waiter");

        untrack_request(&registry, &request_id);
        wake_cancelled(&registry, &request_id); // An already-finished request is ignored.
    }

    fn params_from(value: Value) -> InitializeParams {
        serde_json::from_value(value).expect("initialize params parse")
    }

    #[test]
    fn initialize_negotiates_supported_client_version() {
        for version in SUPPORTED_PROTOCOL_VERSIONS {
            let params = params_from(json!({
                "protocolVersion": version,
                "capabilities": {},
                "clientInfo": { "name": "test-client", "version": "1.0" },
            }));
            let result = initialize_result(&params);
            assert_eq!(result["protocolVersion"], version);
        }
    }

    #[test]
    fn initialize_falls_back_to_latest_for_unknown_version() {
        let params = params_from(json!({
            "protocolVersion": "1999-01-01",
            "capabilities": {},
            "clientInfo": { "name": "test-client", "version": "1.0" },
        }));
        let result = initialize_result(&params);
        assert_eq!(result["protocolVersion"], LATEST_PROTOCOL_VERSION);
    }

    #[test]
    fn initialize_survives_missing_optional_fields() {
        let params = params_from(json!({}));
        let result = initialize_result(&params);
        assert_eq!(result["protocolVersion"], LATEST_PROTOCOL_VERSION);
        assert_eq!(result["serverInfo"]["name"], "aegis-mcp");
        assert!(result["capabilities"]["tools"].is_object());
        assert!(result["instructions"]
            .as_str()
            .unwrap_or_default()
            .contains("working directory"));
    }

    #[test]
    fn tools_list_has_input_schemas_for_every_tool() {
        let tools = tool_definitions();
        assert_eq!(tools.len(), 7);
        for tool in &tools {
            assert!(tool["name"].is_string(), "tool needs a name: {tool}");
            assert!(
                !tool["description"].as_str().unwrap_or_default().is_empty(),
                "tool needs a description: {tool}"
            );
            assert_eq!(
                tool["inputSchema"]["type"], "object",
                "inputSchema must be an object schema: {tool}"
            );
        }
        let names: Vec<_> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
        for expected in [
            "scan_string",
            "scan_file",
            "scan_dir",
            "scan_env",
            "list_patterns",
            "list_categories",
            "update_bundle",
        ] {
            assert!(
                names.contains(&expected),
                "missing tool {expected}: {names:?}"
            );
        }
    }

    #[test]
    fn scan_string_schema_requires_content_only() {
        let tools = tool_definitions();
        let scan_string = tools
            .iter()
            .find(|t| t["name"] == "scan_string")
            .expect("scan_string tool exists");
        let required: Vec<_> = scan_string["inputSchema"]["required"]
            .as_array()
            .expect("required array")
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(required, vec!["content"]);
        for name in ["scan_string", "scan_file", "scan_dir"] {
            assert!(
                tools
                    .iter()
                    .find(|tool| tool["name"] == name)
                    .is_some_and(|tool| {
                        tool["inputSchema"]["properties"]["options"]["type"] == "object"
                    }),
                "{name} must expose per-scan options"
            );
        }
    }

    #[test]
    fn call_tool_result_marks_errors_without_protocol_errors() {
        let ok = call_tool_result("{}", false);
        assert_eq!(ok["isError"], false);
        assert_eq!(ok["content"][0]["type"], "text");
        let failed = call_tool_result("path outside sandbox", true);
        assert_eq!(failed["isError"], true);
    }

    #[tokio::test]
    async fn dispatch_unknown_tool_is_an_error_message() {
        let state = Arc::new(crate::ServerState::new());
        let rpc = AegisRpcImpl::new(state);
        let outcome = dispatch_tool(&rpc, "no_such_tool", None).await;
        let message = outcome.expect_err("unknown tool must fail");
        assert!(message.contains("unknown tool"), "{message}");
    }

    #[tokio::test]
    async fn dispatch_scan_string_rejects_missing_content() {
        let state = Arc::new(crate::ServerState::new());
        let rpc = AegisRpcImpl::new(state);
        let outcome = dispatch_tool(&rpc, "scan_string", Some(json!({}))).await;
        let message = outcome.expect_err("missing content must fail");
        assert!(message.contains("invalid arguments"), "{message}");
    }

    #[tokio::test]
    async fn dispatch_scan_string_reports_findings() {
        let state = Arc::new(crate::ServerState::new());
        let rpc = AegisRpcImpl::new(state);
        // Credential-assignment form: the bare token alone does not clear
        // the string-mode entropy/assignment gates (verified e2e).
        let outcome = dispatch_tool(
            &rpc,
            "scan_string",
            Some(json!({
                "content": "OPENAI_KEY = \"sk-U6JX9JE2SMfjqS8iK9uj9Q\"",
                "source": "fixture",
                "options": { "categories": ["secrets"] },
            })),
        )
        .await;
        let text = outcome.expect("scan_string must succeed");
        let value: Value = serde_json::from_str(&text).expect("text is JSON");
        assert!(
            value["finding_count"].as_u64().unwrap_or(0) > 0,
            "secret fixture must produce findings: {text}"
        );
    }
}
