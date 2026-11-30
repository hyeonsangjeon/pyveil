# Codex Configuration for pyveil

Use `config.toml` in this directory to wrap stdio MCP servers with
`pyveil proxy` and guard Codex `PreToolUse` and `PostToolUse` tool boundaries.

## Setup

1. Export a local HMAC secret in your shell before launching Codex (never store
   raw secrets in `config.toml`; `env_vars = ["PYVEIL_SECRET"]` forwards the
   shell variable without embedding it, and pyveil fails closed if unset):

   ```bash
   export PYVEIL_SECRET="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
   ```

2. Merge [`config.toml`](config.toml) into `.codex/config.toml` (project scope)
   or `~/.codex/config.toml` (user scope), replacing `[mcp_servers.example]`
   and the target MCP server command after `--` with your real MCP server.

## Optional Flags

- **Korean PII rulepack**: add `--rulepack kr` before `--` in `pyveil proxy`
  and on the `pyveil hook` commands to detect Korean RRN, BRN, and bank account
  patterns.
- **Structured raw-free audit log**: add `--audit-log pyveil-audit.jsonl` to
  record metadata-only JSONL boundary events (zero raw values or paths).
- **PreToolUse mode**: default is `--mode block` (returns
  `{"decision": "block", "reason": ...}`). Use `--mode redact` to emit
  `updatedArguments` or `--mode audit` to log without blocking.

Example hook command with optional flags:

```bash
python3 -m pyveil hook pre-tool-use --client codex --rulepack kr --audit-log pyveil-audit.jsonl
```

## Limitations

- The sensitive file path guard (`.env`, `.env.*` excluding safe templates like
  `.env.example`/`.env.sample`/`.env.template`, `*.pem`, `*.key`, `id_rsa`,
  `id_ed25519`, `.aws/credentials`, `.netrc`) is a heuristic string check on
  tool arguments. It is **not** an OS sandbox or filesystem permission control.
- `pyveil proxy` redacts stdio JSON-RPC traffic locally; it does not inspect
  out-of-band network requests or guarantee compliance or prompt-injection
  prevention.
