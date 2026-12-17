# MCP Server (`aegis-mcp`)

<!-- currency: current 2026-12-12 -->

Aegis ships a JSON-RPC 2.0 server over stdio for integration with AI
tools and scripts.

**Protocol surface (since 0.6.3):** the server speaks the Model Context
Protocol lifecycle and discovery methods — `initialize`,
`notifications/initialized`, `tools/list`, `tools/call`, and `ping` —
across handshake-era protocol revisions `2024-11-05`, `2025-03-26`,
`2025-06-18`, and `2025-11-25` (the client-requested version is echoed
when supported, otherwise the server answers with `2025-11-25`). It also
supports the stateless `2026-07-28` lifecycle: every modern request carries
protocol version, client identity, and client capabilities in `_meta`, and
`server/discover` reports the modern version and server identity. Modern
results include `resultType: "complete"` and server identity metadata;
unsupported modern versions receive `-32022` with the supported-version
list, while missing required metadata receives `-32602`. See the MCP
[versioning rules](https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning)
and [discovery contract](https://modelcontextprotocol.io/specification/2026-07-28/server/discover).
Only the `tools`
capability is advertised: `resources/list`, `resources/templates/list`, and
`prompts/list` answer with empty lists so clients that probe them do
not misreport the server as broken; everything else unadvertised
stays `-32601 Method not found`. The seven scanning tools are
also reachable directly through their original custom JSON-RPC method
names, with positional parameters (documented below); both surfaces
dispatch to the same implementations.

| Protocol revision | Lifecycle | Aegis status |
| --- | --- | --- |
| `2024-11-05` | `initialize` handshake | Supported |
| `2025-03-26` | `initialize` handshake | Supported |
| `2025-06-18` | `initialize` handshake | Supported |
| `2025-11-25` | `initialize` handshake | Supported |
| `2026-07-28` | Stateless, per-request metadata and `server/discover` | Supported |

Wire behaviour is pinned by a conformance suite
(`crates/aegis-mcp/tests/fixtures/mcp_wire_conformance.json`, replayed
in CI), so request/response shapes documented here are tested
contract, not prose.

**Frame size:** one request frame (a JSON line) may be at most
10 MiB. A longer line is answered with a JSON-RPC `-32600` error
(`request frame exceeds maximum size`) and the session ends — framing
cannot resume inside an oversized line. `scan_string` is for snippets;
use `scan_file`/`scan_dir` for anything on disk.

**Concurrency, cancellation, and timeouts (since 0.6.5):** requests are
processed concurrently and responses are written as each task
completes — the same delivery model as the reference MCP server SDK,
so a long directory scan never delays a `ping` (clients match
responses by request id; the 2025-11-25 stdio transport imposes no
ordering requirement). The server admits at most 32 concurrent request
handlers and bounds its response queue; excess requests receive JSON-RPC
`-32001` and can be retried. Clients may cancel an in-flight request with
`notifications/cancelled`; the server stops waiting for its response and
emits no frame for it. A blocking scan already underway continues in the
background and holds its admission slot until it finishes, so cancellation
does not interrupt filesystem or regex work. Unknown or already-finished
cancellations are ignored. Every request is also walled by a server-side
tool timeout — `AEGIS_MCP_TOOL_TIMEOUT_MS`, default 600000, `0`
disables — which answers a late request with JSON-RPC `-32000` instead
of hanging. The binary takes no arguments (any argument other than
`--version` is an error) to avoid accidentally-run REPLs.

## Starting the Server

The server communicates over stdio (standard input/output); diagnostics
go to stderr so stdout carries only JSON responses:

```bash
# Start the server (listens on stdin/stdout)
aegis-mcp
```

**Operator configuration:** `AEGIS_MCP_CONFIG` names a JSON profile document
— the same format the CLI reads with `aegis --config <file>` — that the
server applies at startup. Its `enabled_categories`, `severity_threshold`,
`anomaly_detectors`, and `path_classes` fields decide what the server scans
for. A configuration that cannot be applied stops the server instead of
leaving it serving scans it was not configured for. The configuration is not
reachable over the protocol: no tool changes it, so changing it means editing
the file and restarting the server. See
[Configuration](CONFIGURATION.md#operator-configuration-for-the-daemon-and-the-mcp-server).

## Available Tools

The server accepts JSON-RPC requests over stdin and responds on stdout.
`scan_string`, `scan_file`, and `scan_dir` accept an optional `options`
object on the MCP `tools/call` surface. It can set `severityThreshold`,
`categories`, `maxFileSize`, `scanBinary`, `useGitignore`,
`useAegisignore`, and `detectClones` for that call. Unspecified fields
inherit the operator profile. These settings can only narrow the scan:
severity uses the stricter threshold, categories intersect the operator's
list, file size uses the lower limit, binary scanning cannot be enabled
against operator settings, ignore files remain enabled if either side
requires them, and clone detection remains enabled if either side requires
it. A category request disjoint from the operator list is rejected. Caller
options cannot change the baseline, path classes, enabled-pattern state,
or filesystem sandbox.
The original custom JSON-RPC methods retain their positional parameters
and operator defaults.

`AEGIS_MCP_BUNDLE` loads an operator-supplied bundle at startup in place of
the embedded pattern corpus. Invalid or unreadable bundles produce a
diagnostic and fall back to the embedded corpus. The integration test suite
uses this setting with a temporary, build-specific bundle to avoid compiling
the pattern corpus in every spawned server process.

### scan_string

Scan in-memory content for security issues.

```json
{
  "jsonrpc": "2.0",
  "method": "scan_string",
  "params": ["const apiKey = 'AKIAIOSFODNN7EXAMPLE';", "config.js"],
  "id": 1
}
```

### scan_file

Scan a single file.

```json
{
  "jsonrpc": "2.0",
  "method": "scan_file",
  "params": ["/path/to/config.json"],
  "id": 2
}
```

### scan_dir

Scan a directory recursively.

```json
{
  "jsonrpc": "2.0",
  "method": "scan_dir",
  "params": ["/path/to/project"],
  "id": 3
}
```

### scan_env

Scan environment variables.

```json
{
  "jsonrpc": "2.0",
  "method": "scan_env",
  "params": [],
  "id": 4
}
```

### list_patterns

List available patterns.

```json
{
  "jsonrpc": "2.0",
  "method": "list_patterns",
  "params": ["secrets"],
  "id": 5
}
```

### list_categories

List all pattern categories.

```json
{
  "jsonrpc": "2.0",
  "method": "list_categories",
  "params": [],
  "id": 6
}
```

### update_bundle

Update pattern bundle. Takes a two-element array: an optional bundle path
(`null` for the default) and a `force` flag.

```json
{
  "jsonrpc": "2.0",
  "method": "update_bundle",
  "params": [null, false],
  "id": 7
}
```

## Parameter Shapes

| Method | `params` |
|--------|----------|
| `scan_string` | `["<content>", "<source label>"]` — two strings |
| `scan_file` | `["/path/to/file"]` — exactly one string |
| `scan_dir` | `["/path/to/dir"]` — exactly one string |
| `scan_env` | `[]` or omitted |
| `list_patterns` | `[]` or `["<category>"]` |
| `list_categories` | `[]` or omitted |
| `update_bundle` | `[<path or null>, <bool>]` |

`scan_file` and `scan_dir` are sandboxed to the server's working
directory: a path that escapes it is rejected.

## Model Context Protocol Surface

The standard MCP flow, one JSON-RPC frame per line:

```json
{"jsonrpc":"2.0","method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"my-client","version":"1.0"}},"id":1}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","method":"tools/list","params":{},"id":2}
{"jsonrpc":"2.0","method":"tools/call","params":{"name":"scan_string","arguments":{"content":"TOKEN = \"...\"","source":"clip"}},"id":3}
```

`initialize` answers with the negotiated `protocolVersion`,
`serverInfo` (`aegis-mcp` / crate version), a `tools` capability, and
`instructions` describing the sandbox. `notifications/initialized`
produces no response. `tools/call` names a tool and takes an
`arguments` object matching that tool's schema (`content`/`source`,
`path`, `category`, `bundlePath`/`force` — the same parameters as the
positional custom methods). `ping` answers `{}`.

## Client Integration

### Claude Desktop / MCP clients

The server passes standard MCP discovery. Point an MCP client at the
binary:

```json
{
  "mcpServers": {
    "aegis": {
      "command": "aegis-mcp",
      "args": []
    }
  }
}
```

Discovery exposes the seven tools (`scan_string`, `scan_file`,
`scan_dir`, `scan_env`, `list_patterns`, `list_categories`,
`update_bundle`) with JSON-Schema `inputSchema` objects. Tool results
arrive as one text block containing the same JSON payload the custom
methods return. Tool failures — including sandbox rejections — come
back as `isError: true` results (so the client can show them to the
model), while malformed `tools/call` parameters are JSON-RPC `-32602`.

The sandbox rule applies on every surface: `scan_file`, `scan_dir`, and
`update_bundle` paths must stay under the server process's working
directory. Configure the client's working directory accordingly, or the
tools will refuse paths outside it.

### Scripts and AI IDE terminals

Any process-spawning environment that can write a line and read a line
can drive the server; examples in this guide are copy-pasteable with
`echo ... | aegis-mcp`.

## Response Format

Responses are JSON-RPC 2.0. Scan results carry `finding_count`,
`findings`, `risk_level`, `risk_score`, `stats`, and a `receipt`:

```json
{
  "jsonrpc": "2.0",
  "result": {
    "finding_count": 1,
    "findings": [
      {
        "pattern": "aws-access-key",
        "category": "pii",
        "kind": "pattern",
        "severity": "critical",
        "confidence": "high",
        "location": {
          "file": "config.js",
          "line": 1,
          "column": 18
        },
        "description": "AWS Access Key ID detected",
        "reference": "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html",
        "tags": [],
        "id": "000000000000000018d31755598f11f4",
        "fingerprint": "aws-access-key:config.js:1:1a5d44a2…",
        "stable_id": "aegis-84f7dbec95cecf248f…"
      }
    ],
    "risk_level": "critical",
    "risk_score": 215,
    "stats": {"files_scanned": 1},
    "receipt": {"receipt_id": "aegis-receipt-…"}
  },
  "id": 1
}
```

Finding `kind` may also be `structural` for repository-configuration checks
that combine fields from a workflow; the first such check is in the existing
`devops` category and appears in full file/directory scan results.

`list_patterns` returns `{"patterns": [...], "total": N}`;
`list_categories` returns a plain array of category names;
`update_bundle` returns `{"success": true, "message": "...", "pattern_count": N}`
where `N` is the number of rules in the installed bundle (680 for the
default embedded set).

## Error Responses

```json
{
  "jsonrpc": "2.0",
  "error": {
    "code": -32602,
    "message": "Path is outside allowed directory"
  },
  "id": 2
}
```

Malformed parameters also return `-32602`, e.g. calling `scan_file` with
the wrong number of arguments yields
`Invalid params: expected exactly one string parameter: ["/path/to/scan/target"]`.

## Troubleshooting

### `-32601 Method not found` storms from a real MCP client

A `Method not found` for standard methods (`initialize`, `tools/list`,
`ping`) almost always means the client launched a **stale binary**: an
older `aegis-mcp` installed earlier on `PATH` that predates the MCP
lifecycle layer. Check the running build:

```bash
aegis-mcp --version   # prints e.g. "aegis-mcp 0.6.4"
```

Compare against the workspace version in the root `Cargo.toml`; if it
differs, rebuild and reinstall:

```bash
# One-liner (from repo root):
cargo build --release --package aegis-mcp && cp target/release/aegis-mcp ~/.local/bin/aegis-mcp

# Or use the install helper (builds + installs + prints version):
./scripts/install-mcp.sh
```

### Request seems to hang

The server processes requests concurrently and answers `ping`
immediately even during long scans. A slow `tools/call` that never
returns is either a genuinely large `scan_dir` (watch stderr, and
 honour `.gitignore`) or a stuck client; send
`notifications/cancelled` with the request id — the request produces no
response and the session keeps working. The scan itself continues until it
finishes, with its concurrency slot held in the meantime. At most 32
handlers run at once; excess requests receive `-32001`. To bound request
time independently of client behaviour, set
`AEGIS_MCP_TOOL_TIMEOUT_MS=<milliseconds>` (default 600000, `0`
disables); a timed-out request is answered with JSON-RPC `-32000` and
the session stays alive.
