# Claude Code Hooks for pyveil

Use `settings.json` in this directory to guard Claude Code `PreToolUse` and
`PostToolUse` boundaries with local pyveil PII and secret redaction.

## Setup

1. Export a local HMAC secret before launching Claude Code (do not commit or
   hardcode secrets in `settings.json`; pyveil fails closed if `PYVEIL_SECRET`
   is missing):

   ```bash
   export PYVEIL_SECRET="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
   ```

2. Copy or merge [`settings.json`](settings.json) into `.claude/settings.json`
   (project scope) or `~/.claude/settings.json` (user scope).

## Optional Flags

- **Korean PII rulepack**: append `--rulepack kr` to both hook commands to
  detect Korean RRN, BRN, and bank account patterns.
- **Structured raw-free audit log**: append `--audit-log pyveil-audit.jsonl` to
  emit metadata-only JSONL events (no raw values, secrets, or paths).
- **PreToolUse mode**: default is `--mode block` (denies credentials and
  sensitive file paths). Use `--mode redact` to rewrite arguments with
  placeholders (`updatedInput`) or `--mode audit` to log without blocking.

Example command with optional flags:

```bash
python3 -m pyveil hook pre-tool-use --client claude-code --rulepack kr --audit-log pyveil-audit.jsonl
```

## Limitations

- The sensitive file path guard (`.env`, `.env.*` excluding safe templates like
  `.env.example`/`.env.sample`/`.env.template`, `*.pem`, `*.key`, `id_rsa`,
  `id_ed25519`, `.aws/credentials`, `.netrc`) is a heuristic string check on
  tool arguments. It is **not** an OS sandbox, container boundary, or
  filesystem access control mechanism.
- pyveil is deterministic, pattern-based local redaction. It does not guarantee
  full PII recall, regulatory compliance, or prompt-injection defense.
