# MCP Integration

pyveil protects Model Context Protocol (MCP) boundaries with either a
one-command local proxy (`pyveil proxy`) or direct Python helpers when you own
the MCP server code.

## One-Command MCP Proxy (`pyveil proxy`)

Place `pyveil proxy` between an MCP client and any stdio or Streamable HTTP/SSE
MCP server to inspect `tools/call` arguments and redact tool outputs, MCP
resources, and prompt payloads locally before they enter model context.

`pyveil proxy` uses only the Python standard library, requires an explicit HMAC
secret via `PYVEIL_SECRET` (or `--secret` / `--secret-env`), and fails closed if
no secret is provided.

### Stdio Drop-In Wrapper

Wrap any stdio MCP server by placing `pyveil proxy --` in front of its launch
command. Stdio framing (`Content-Length` headers and newline-delimited JSON /
NDJSON) is auto-detected.

```bash
export PYVEIL_SECRET="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
python3 -m pyveil proxy -- npx -y @modelcontextprotocol/server-filesystem .
```

Enable the optional Korean PII rulepack, structured raw-free JSONL audit
logging, and upstream `stderr` redaction:

```bash
python3 -m pyveil proxy \
  --rulepack kr \
  --audit-log pyveil-audit.jsonl \
  --redact-stderr \
  -- npx -y @modelcontextprotocol/server-filesystem .
```

### Streamable HTTP / SSE Local Reverse Proxy

For remote or local HTTP/SSE MCP servers, run `pyveil proxy` in `--transport
http` mode and point your MCP client at the local listener:

```bash
export PYVEIL_SECRET="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
python3 -m pyveil proxy \
  --transport http \
  --listen 127.0.0.1:8787 \
  --upstream http://127.0.0.1:9000/mcp \
  --rulepack kr \
  --audit-log pyveil-audit.jsonl
```

In HTTP mode, `pyveil proxy` inspects JSON-RPC `POST` request bodies, redacts
JSON responses, and incrementally redacts `text/event-stream` SSE `data:` JSON
frames without buffering the entire stream. If the upstream server is
unreachable, the proxy returns HTTP `502` with JSON-RPC error code `-32002`.

### Proxy Options

| Option | Default | Behavior |
| --- | --- | --- |
| `--transport stdio\|http` | `stdio` | Stdio subprocess wrapper or Streamable HTTP/SSE reverse proxy |
| `--listen HOST:PORT` | `127.0.0.1:8787` | Local bind address for `--transport http` |
| `--upstream URL` | None | Upstream `http://` or `https://` MCP base URL (required for HTTP mode) |
| `--on-block error\|redact` | `error` | `error` fails closed with JSON-RPC `-32001`; `redact` replaces blocked credentials with placeholders instead of rejecting |
| `--level high\|low` | `high` | `HIGH` HMAC placeholders (recommended) or `LOW` shape-preserving preview |
| `--scope NAME` | `PYVEIL_SCOPE` or `mcp-proxy` | Scope string mixed into HMAC placeholder derivation |
| `--rulepack NAME` | None | Repeatable optional rulepack (for example `--rulepack kr`) |
| `--audit-log PATH\|stderr` | None | Write raw-free JSONL audit events (`event`, `channel`, `action`, `finding_count`, `entity_counts`, `rule_ids`, `latency_ms`, `scope`) |
| `--redact-stderr` | Off | Redact upstream subprocess `stderr` lines under `log.record` (stdio mode) |
| `--no-redact-requests` / `--no-redact-responses` | Off | Disable request or response direction redaction |
| `--timeout SECONDS` | `30.0` | Upstream HTTP timeout and stdio shutdown wait timeout |

### JSON-RPC Channel Mapping and Fail-Closed Blocking

| MCP message | Direction | pyveil channel | Default behavior |
| --- | --- | --- | --- |
| `initialize`, `notifications/initialized`, `ping` | Client -> upstream | Passthrough | Forwarded unmodified |
| `tools/call` (`params.arguments`) | Client -> upstream | `tool.call.arguments` | Blocks credentials (`API_KEY`, `AUTH_HEADER`, `JWT`, `PRIVATE_KEY`, `KV_SECRET`, `URL_QUERY_SECRET`) with `-32001`; redacts PII |
| Other requests (`resources/read`, `prompts/get`, `sampling/createMessage`, etc.) | Client -> upstream | `prompt.input` | Redacts supported findings |
| `tools/call` response (`result` / `error`) | Upstream -> client | `tool.call.result` | Redacts supported findings |
| `resources/read` response (`result` / `error`) | Upstream -> client | `mcp.resource.content` | Redacts supported findings |
| `prompts/get`, `sampling/createMessage` response | Upstream -> client | `prompt.output` | Redacts supported findings |
| Upstream subprocess `stderr` (with `--redact-stderr`) | Upstream -> client | `log.record` | Redacts supported findings |

When `--on-block error` (the default) blocks a `tools/call` request, the proxy
never forwards the blocked call upstream and returns a raw-free JSON-RPC 2.0
error directly to the client:

```json
{
  "jsonrpc": "2.0",
  "id": 7,
  "error": {
    "code": -32001,
    "message": "Blocked sensitive data on channel 'tool.call.arguments' (API_KEY=1)",
    "data": {
      "channel": "tool.call.arguments",
      "entity_counts": {"API_KEY": 1},
      "rule_ids": ["openai_key"]
    }
  }
}
```

### Client Configuration Snippets

Never commit real `PYVEIL_SECRET` values into shared configuration files. Set
`PYVEIL_SECRET` in your shell environment or secret manager and pass it to the
MCP host process.

#### Claude Desktop (`claude_desktop_config.json`)

```json
{
  "mcpServers": {
    "filesystem-redacted": {
      "command": "python3",
      "args": [
        "-m",
        "pyveil",
        "proxy",
        "--rulepack",
        "kr",
        "--audit-log",
        "pyveil-audit.jsonl",
        "--",
        "npx",
        "-y",
        "@modelcontextprotocol/server-filesystem",
        "."
      ],
      "env": {
        "PYVEIL_SECRET": "${PYVEIL_SECRET}"
      }
    }
  }
}
```

#### Claude Code (`.mcp.json` or `~/.claude.json`)

```json
{
  "mcpServers": {
    "filesystem-redacted": {
      "command": "python3",
      "args": [
        "-m",
        "pyveil",
        "proxy",
        "--audit-log",
        "pyveil-audit.jsonl",
        "--",
        "npx",
        "-y",
        "@modelcontextprotocol/server-filesystem",
        "."
      ],
      "env": {
        "PYVEIL_SECRET": "${PYVEIL_SECRET}"
      }
    }
  }
}
```

#### Codex (`.codex/config.toml` or `~/.codex/config.toml`)

Codex supports forwarding shell variables by name with `env_vars` so no secret
is stored in TOML (also available in `hooks/codex/config.toml` or via
`python3 -m pyveil hook print-config --target codex`):

```toml
[mcp_servers.filesystem_redacted]
command = "python3"
args = ["-m", "pyveil", "proxy", "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "."]
env_vars = ["PYVEIL_SECRET"]
```

For coding-agent `PreToolUse` and `PostToolUse` hooks that complement the MCP
proxy, see [agent-hooks.md](agent-hooks.md).

## Python Helpers (In-Process MCP Servers)

When you control the MCP server implementation in Python, redact tool results
and resources directly before returning them to the MCP runtime.

### Tool Results

```python
from pyveil import Veil
from pyveil.integrations import redact_tool_result

veil = Veil.high(secret=b"tenant-secret", scope="tenant/session")

async def get_customer(customer_id: str):
    raw = await crm.fetch_customer(customer_id)
    return redact_tool_result(raw, veil=veil)
```

### Resources

```python
from pyveil import Veil
from pyveil.integrations import redact_resource

veil = Veil.high(secret=b"tenant-secret")

async def read_customer_resource(uri: str):
    raw_resource = await crm_resource(uri)
    return redact_resource(raw_resource, veil=veil)
```

### Policy

Use `HIGH` for MCP content by default. MCP resources may include files, logs, database records, API responses, and other sensitive context.

```python
safe = veil.redact_data(raw_resource, channel="mcp.resource.content")
```

Do not expose a reversible unmasking tool to the model.

