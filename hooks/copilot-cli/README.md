# GitHub Copilot CLI Hooks for pyveil

Use `hooks.json` in this directory to guard GitHub Copilot CLI `preToolUse` and
`postToolUse` boundaries with local pyveil PII and secret redaction.

## Setup

1. Export a local HMAC secret in your shell before running Copilot CLI (never
   hardcode secrets in `hooks.json`; pyveil fails closed when `PYVEIL_SECRET` is
   unset):

   ```bash
   export PYVEIL_SECRET="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
   ```

2. Copy [`hooks.json`](hooks.json) into `.github/hooks/hooks.json` in your
   repository (or merge the `preToolUse` and `postToolUse` entries into your
   existing hook configuration).

## Optional Flags

- **Korean PII rulepack**: append `--rulepack kr` to both commands to enable
  Korean RRN, BRN, and bank account detection.
- **Structured raw-free audit log**: append `--audit-log pyveil-audit.jsonl` to
  record metadata-only JSONL boundary events.
- **PreToolUse mode**: default is `--mode block` (returns
  `permissionDecision: "deny"` with a raw-free reason). Use `--mode redact` to
  return `updatedToolArgs` or `--mode audit` to audit without blocking.

Example command with optional flags:

```bash
python3 -m pyveil hook pre-tool-use --client copilot-cli --rulepack kr --audit-log pyveil-audit.jsonl
```

Copilot CLI payloads passing `toolArgs` as either a JSON-encoded string or a
JSON object are supported automatically.

## Limitations

- The sensitive file path guard (`.env`, `.env.*` excluding safe templates like
  `.env.example`/`.env.sample`/`.env.template`, `*.pem`, `*.key`, `id_rsa`,
  `id_ed25519`, `.aws/credentials`, `.netrc`) is a heuristic check on tool
  arguments, **not** an OS sandbox or filesystem access control layer.
- pyveil does not guarantee full PII recall, regulatory compliance, secret
  scanning coverage, or prompt-injection defense.
