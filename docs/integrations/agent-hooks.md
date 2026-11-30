# Coding-Agent Hooks Integration

`pyveil hook` guards `PreToolUse` and `PostToolUse` tool boundaries in
Claude Code, GitHub Copilot CLI, and Codex using local, deterministic redaction
and zero core runtime dependencies.

## Prerequisites

Export a local HMAC secret in your shell environment before launching your
coding agent. Never commit or hardcode real secrets in hook configuration files;
`pyveil hook` fails closed (exit code `2`) if `PYVEIL_SECRET` is unset.

```bash
export PYVEIL_SECRET="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
```

## CLI Subcommands

### `pyveil hook pre-tool-use`

Reads a hook JSON object from `stdin`, inspects tool arguments on channel
`tool.call.arguments`, and prints a client-specific JSON decision to `stdout`.

```bash
python3 -m pyveil hook pre-tool-use --client auto
```

Supported `--mode` values for `pre-tool-use`:

| Mode | Behavior |
| --- | --- |
| `block` (default) | Denies tool calls containing default-blocked credentials (`API_KEY`, `AUTH_HEADER`, `JWT`, `PRIVATE_KEY`, `KV_SECRET`, `URL_QUERY_SECRET`) or heuristic sensitive file-path references. Emits a raw-free denial reason. |
| `redact` | Rewrites detected PII and credentials in tool arguments with placeholders (`updatedInput` / `updatedToolArgs` / `updatedArguments`) and allows the call. |
| `audit` | Inspects arguments and writes metadata-only audit events without blocking or mutating arguments. |

### `pyveil hook post-tool-use`

Reads a hook JSON object from `stdin` and redacts tool outputs on channel
`tool.call.result`. `post-tool-use` is always non-blocking: when sensitive
values are detected, it emits redacted output plus a raw-free
`additionalContext` notice reminding the model not to repeat raw secrets.

```bash
python3 -m pyveil hook post-tool-use --client auto
```

### `pyveil hook print-config`

Prints ready-to-paste client configuration templates (optionally baking in
`--rulepack` and `--audit-log` flags):

```bash
python3 -m pyveil hook print-config --target claude-code
python3 -m pyveil hook print-config --target copilot-cli
python3 -m pyveil hook print-config --target codex

# Include optional Korean PII rulepack and raw-free JSONL audit logging
python3 -m pyveil hook print-config \
  --target claude-code \
  --rulepack kr \
  --audit-log pyveil-audit.jsonl
```

### Common Hook Flags

| Option | Default | Behavior |
| --- | --- | --- |
| `--client auto\|claude-code\|copilot-cli\|codex` | `auto` | Envelope dialect; `auto` infers the client from JSON keys |
| `--mode block\|redact\|audit` | `block` (`pre-tool-use`), `redact` (`post-tool-use`) | Policy enforcement mode |
| `--level high\|low` | `high` | `HIGH` HMAC placeholders (recommended) or `LOW` shape-preserving preview |
| `--scope NAME` | `PYVEIL_SCOPE` or `agent-hook` | Scope mixed into HMAC placeholder digests |
| `--secret` / `--secret-env` | `PYVEIL_SECRET` | Secret value or environment variable name |
| `--rulepack NAME` | None | Repeatable optional rulepack (for example `--rulepack kr`) |
| `--audit-log PATH\|stderr` | None | Append metadata-only JSONL audit events |
| `--no-protect-env-paths` | Off | Disable heuristic sensitive file-path blocking on `pre-tool-use` |

## Client Envelope Formats

| Client | Input keys read | `pre-tool-use` block output | `pre-tool-use` redact output | `post-tool-use` redact output |
| --- | --- | --- | --- | --- |
| `claude-code` | `tool_input` / `tool_response` | `hookSpecificOutput.permissionDecision: "deny"` | `hookSpecificOutput.updatedInput` | `hookSpecificOutput.additionalContext` + `updatedMCPToolOutput` |
| `copilot-cli` | `toolArgs` (object or JSON string) / `toolResult` | `permissionDecision: "deny"` | `permissionDecision: "allow"` + `updatedToolArgs` | `additionalContext` + `redactedResult` |
| `codex` | `arguments` / `output` | `decision: "block"` + `reason` | `decision: "redact"` + `updatedArguments` | `decision: "redact"` + `additionalContext` + `redactedOutput` |

When no findings require blocking or redaction, `pyveil hook` prints `{}` and
exits `0`. Invalid JSON or missing secrets exit `2` with a raw-free error on
`stderr`.

## Repository Templates (`hooks/`)

Ready-to-use configuration files and per-client READMEs live under `hooks/`:

- **Claude Code**: [`hooks/claude-code/settings.json`](../../hooks/claude-code/settings.json)
  (merge into `.claude/settings.json` or `~/.claude/settings.json`; guide in
  [`hooks/claude-code/README.md`](../../hooks/claude-code/README.md))
- **GitHub Copilot CLI**: [`hooks/copilot-cli/hooks.json`](../../hooks/copilot-cli/hooks.json)
  (copy to `.github/hooks/hooks.json`; guide in
  [`hooks/copilot-cli/README.md`](../../hooks/copilot-cli/README.md))
- **Codex**: [`hooks/codex/config.toml`](../../hooks/codex/config.toml)
  (merge into `.codex/config.toml` or `~/.codex/config.toml` — includes both
  `[mcp_servers.example]` using `pyveil proxy` with `env_vars = ["PYVEIL_SECRET"]`
  and `[hooks.PreToolUse]` / `[hooks.PostToolUse]`; guide in
  [`hooks/codex/README.md`](../../hooks/codex/README.md))

## Portable Agent Skill (`skills/pyveil/SKILL.md`)

[`skills/pyveil/SKILL.md`](../../skills/pyveil/SKILL.md) packages concise,
agent-readable instructions for `pyveil proxy`, `pyveil hook`, `pyveil redact`,
`pyveil scan`, `--rulepack kr`, and `--audit-log` so Claude Code, Codex, and
GitHub Copilot CLI agents can apply pyveil consistently across repositories.

## Optional Korean PII Rulepack (`--rulepack kr`)

Append `--rulepack kr` to any `pyveil hook` command (or `print-config`) to
detect Korean resident/foreigner registration numbers (`KR_RRN`), Korean
business registration numbers (`KR_BRN`), context-anchored Korean bank accounts
(`KR_BANK_ACCOUNT`), and context-anchored contiguous Korean mobile numbers
(`PHONE`) alongside the built-in global PII and credential detectors:

```bash
python3 -m pyveil hook pre-tool-use --client claude-code --rulepack kr --audit-log pyveil-audit.jsonl
python3 -m pyveil hook post-tool-use --client claude-code --rulepack kr --audit-log pyveil-audit.jsonl
```

## Raw-Free JSONL Audit Log Schema (`--audit-log`)

Passing `--audit-log <file|stderr>` writes one JSON object per line using
`pyveil.AuditLogger` (`AUDIT_SCHEMA_VERSION = 1`). Audit records intentionally
omit raw sensitive values, payload bodies, secrets, raw file paths, and
placeholder tokens.

| Field | Type | Description |
| --- | --- | --- |
| `schema_version` | `int` | Audit schema version (`1`) |
| `timestamp` | `str` | UTC ISO-8601 timestamp with millisecond precision |
| `event` | `str` | Event name (for example `hook.pre_tool_use`, `hook.post_tool_use`, `proxy.request`, `proxy.response`, `cli.redact`) |
| `direction` | `str` | Boundary direction (`local`, `client_to_upstream`, `upstream_to_client`) |
| `channel` | `str` | pyveil channel name (for example `tool.call.arguments`, `tool.call.result`) |
| `action` | `str` | Outcome: `pass`, `redacted`, or `blocked` |
| `finding_count` | `int` | Total number of findings |
| `entity_counts` | `object` | Sorted map of entity type to count (for example `{"API_KEY":1,"SENSITIVE_PATH":1}`) |
| `rule_ids` | `array[str]` | Sorted distinct detector/rule IDs (for example `["dotenv_file","openai_key"]`) |
| `latency_ms` | `float` | Local processing latency in milliseconds (rounded to 3 decimal places) |
| `scope` | `str` | Configured placeholder scope |
| `method` | `str` (optional) | JSON-RPC method name (proxy events only) |
| `tool_name` | `str` (optional) | Invoked tool name when present in the envelope |
| `request_id` | `str \| int` (optional) | Envelope `tool_use_id` / `call_id` / `request_id` or JSON-RPC `id` |
| `reason` | `str` (optional) | Raw-free block/audit reason string when applicable |

Example JSONL record:

```json
{"schema_version":1,"timestamp":"2026-11-30T05:52:35.000Z","event":"hook.pre_tool_use","direction":"local","channel":"tool.call.arguments","action":"blocked","finding_count":1,"entity_counts":{"SENSITIVE_PATH":1},"rule_ids":["dotenv_file"],"latency_ms":0.214,"scope":"agent-hook","tool_name":"Read","reason":"pyveil blocked tool call: sensitive file path reference (dotenv_file)"}
```

## Security Disclosure: Heuristic Path Guard Limits

On `pre-tool-use`, pyveil inspects tool argument strings for sensitive secret
file references (`.env`, `.env.*` excluding safe templates `.env.example`,
`.env.sample`, `.env.template`, `.env.dist`, `.env.defaults`; `*.pem`; `*.key`;
`id_rsa`, `id_ed25519`, `id_ecdsa`, `id_dsa`; `.aws/credentials`; `.netrc`) and
emits canonical category labels (`dotenv_file`, `private_key_file`,
`cloud_credentials_file`, `netrc_file`) without logging raw paths.

Be clear about what this is and is not:

- **It is a filename heuristic guard** complementing content redaction to catch
  accidental reads of common local secret files.
- **It is not an OS sandbox or filesystem access control layer**: symlinks,
  indirect shell expansion, renamed secret files, or out-of-band processes can
  bypass string-level filename checks. Use OS permissions, container isolation,
  and least-privilege credentials for enforcement.
- **It is not a prompt-injection firewall, DLP suite, or compliance guarantee**:
  combine `pyveil hook` with `pyveil proxy` (see [mcp.md](mcp.md)) and
  client-native permissions for defense in depth.
