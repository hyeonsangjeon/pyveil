"""Coding-agent hook middleware for Claude Code, Copilot CLI, and Codex."""

from __future__ import annotations

import json
import re
import shlex
import time
from dataclasses import dataclass
from typing import Any, Iterator, Sequence

from .audit import AuditLogger, build_audit_event
from .constants import Channel, ChannelLike, EntityLike
from .core import Veil
from .exceptions import BlockedSensitiveData
from .findings import Finding
from .levels import Action, Level
from .placeholders import Secret, normalize_secret
from .policy import Policy
from .utils import looks_like_json, stats_counts

HOOK_EVENTS: tuple[str, ...] = ("pre-tool-use", "post-tool-use")
HOOK_CLIENTS: tuple[str, ...] = ("auto", "claude-code", "copilot-cli", "codex")
HOOK_RENDER_TARGETS: tuple[str, ...] = ("claude-code", "copilot-cli", "codex")
HOOK_MODES: tuple[str, ...] = ("block", "redact", "audit")

SAFE_DOTENV_SUFFIXES: frozenset[str] = frozenset(
    {"example", "sample", "template", "dist", "defaults"}
)

_LEAD_BOUNDARY = r"(?:^|[\s/\\`'\"=:<(\[{,;~])"
_TRAIL_BOUNDARY = r"(?=$|[\s`'\"\)\]},;|&>:#?])"

_DOTENV_RE = re.compile(
    _LEAD_BOUNDARY + r"(\.env(?:\.[A-Za-z0-9_-]+)*)" + _TRAIL_BOUNDARY,
    re.IGNORECASE,
)
_KEY_OR_PEM_RE = re.compile(
    _LEAD_BOUNDARY + r"([A-Za-z0-9._-]+\.(?:pem|key))" + _TRAIL_BOUNDARY,
    re.IGNORECASE,
)
_SSH_PRIVATE_KEY_RE = re.compile(
    _LEAD_BOUNDARY + r"(id_(?:rsa|ed25519|ecdsa|dsa))" + _TRAIL_BOUNDARY,
    re.IGNORECASE,
)
_AWS_CREDENTIALS_RE = re.compile(
    _LEAD_BOUNDARY + r"(\.aws[/\\]credentials)" + _TRAIL_BOUNDARY,
    re.IGNORECASE,
)
_NETRC_RE = re.compile(
    _LEAD_BOUNDARY + r"(\.netrc)" + _TRAIL_BOUNDARY,
    re.IGNORECASE,
)


@dataclass(frozen=True)
class HookConfig:
    """Configuration for a coding-agent hook invocation."""

    event: str = "pre-tool-use"
    client: str = "auto"
    mode: str = "block"
    level: Level = Level.HIGH
    scope: str = "agent-hook"
    rulepacks: tuple[str, ...] = ()
    protect_env_paths: bool = True
    audit_log: str | None = None

    def __post_init__(self) -> None:
        if self.event not in HOOK_EVENTS:
            supported = ", ".join(HOOK_EVENTS)
            raise ValueError(f"unsupported hook event; choose from: {supported}")
        if self.client not in HOOK_CLIENTS:
            supported = ", ".join(HOOK_CLIENTS)
            raise ValueError(f"unsupported hook client; choose from: {supported}")
        if self.mode not in HOOK_MODES:
            supported = ", ".join(HOOK_MODES)
            raise ValueError(f"unsupported hook mode; choose from: {supported}")
        if not isinstance(self.level, Level):
            raise TypeError("level must be a Level instance")
        if not isinstance(self.scope, str) or not self.scope.strip():
            raise ValueError("scope must be a non-empty string")
        object.__setattr__(self, "rulepacks", tuple(self.rulepacks))


def find_sensitive_path_matches(data: Any) -> tuple[str, ...]:
    """Heuristically detect references to sensitive secret files in tool inputs.

    Returns only canonical safe category labels (for example ``dotenv_file``,
    ``private_key_file``, ``cloud_credentials_file``, ``netrc_file``). Raw file
    paths and user home directories are never returned.
    """

    categories: set[str] = set()
    for text in _iter_strings(data):
        for match in _DOTENV_RE.finditer(text):
            token = match.group(1).lower()
            parts = token.split(".")
            # parts is ["", "env"] or ["", "env", <suffix>, ...]
            if len(parts) > 2 and parts[-1] in SAFE_DOTENV_SUFFIXES:
                continue
            categories.add("dotenv_file")
            break

        if "private_key_file" not in categories:
            for match in _KEY_OR_PEM_RE.finditer(text):
                token = match.group(1)
                stem = token[:-4]
                if any(ch.isalnum() for ch in stem):
                    categories.add("private_key_file")
                    break

        if "private_key_file" not in categories and _SSH_PRIVATE_KEY_RE.search(text):
            categories.add("private_key_file")

        if "cloud_credentials_file" not in categories and _AWS_CREDENTIALS_RE.search(text):
            categories.add("cloud_credentials_file")

        if "netrc_file" not in categories and _NETRC_RE.search(text):
            categories.add("netrc_file")

    return tuple(sorted(categories))


def detect_hook_client(payload: dict[str, Any]) -> str:
    """Detect the coding-agent client envelope format from payload keys."""

    if not isinstance(payload, dict):
        return "claude-code"
    if "hook_event_name" in payload or (
        "tool_name" in payload and ("tool_input" in payload or "tool_response" in payload)
    ):
        return "claude-code"
    if "toolName" in payload or "toolArgs" in payload or "toolResult" in payload:
        return "copilot-cli"
    if (
        "codex_session_id" in payload
        or "tool" in payload
        or "arguments" in payload
        or "output" in payload
    ):
        return "codex"
    return "claude-code"


def process_hook_payload(
    payload: dict[str, Any],
    config: HookConfig,
    *,
    veil: Veil,
    audit_logger: AuditLogger | None = None,
) -> tuple[dict[str, Any], int]:
    """Process one hook event payload and return ``(response_dict, exit_code)``."""

    started = time.perf_counter()
    resolved_client = detect_hook_client(payload) if config.client == "auto" else config.client
    tool_name = _extract_tool_name(payload)
    request_id = _extract_request_id(payload)

    if config.event == "pre-tool-use":
        return _process_pre_tool_use(
            payload=payload,
            config=config,
            client=resolved_client,
            tool_name=tool_name,
            request_id=request_id,
            veil=veil,
            audit_logger=audit_logger,
            started=started,
        )

    return _process_post_tool_use(
        payload=payload,
        config=config,
        client=resolved_client,
        tool_name=tool_name,
        request_id=request_id,
        veil=veil,
        audit_logger=audit_logger,
        started=started,
    )


def render_hook_config(
    target: str,
    *,
    rulepacks: Sequence[str] = (),
    audit_log: str | None = None,
) -> str:
    """Render ready-to-paste JSON or TOML hook configuration for a target client."""

    normalized = str(target).strip().lower()
    if normalized not in HOOK_RENDER_TARGETS:
        supported = ", ".join(HOOK_RENDER_TARGETS)
        raise ValueError(f"unsupported hook target; choose from: {supported}")

    validated_packs = _normalize_rulepacks(rulepacks)
    pre_cmd = _build_hook_command(
        "pre-tool-use", normalized, rulepacks=validated_packs, audit_log=audit_log
    )
    post_cmd = _build_hook_command(
        "post-tool-use", normalized, rulepacks=validated_packs, audit_log=audit_log
    )

    if normalized == "claude-code":
        config_obj: dict[str, Any] = {
            "hooks": {
                "PreToolUse": [
                    {
                        "matcher": ".*",
                        "hooks": [
                            {
                                "type": "command",
                                "command": pre_cmd,
                            }
                        ],
                    }
                ],
                "PostToolUse": [
                    {
                        "matcher": ".*",
                        "hooks": [
                            {
                                "type": "command",
                                "command": post_cmd,
                            }
                        ],
                    }
                ],
            }
        }
        return json.dumps(config_obj, indent=2, ensure_ascii=False)

    if normalized == "copilot-cli":
        copilot_obj: dict[str, Any] = {
            "version": 1,
            "hooks": {
                "preToolUse": [
                    {
                        "type": "command",
                        "bash": pre_cmd,
                        "timeoutSec": 10,
                    }
                ],
                "postToolUse": [
                    {
                        "type": "command",
                        "bash": post_cmd,
                        "timeoutSec": 10,
                    }
                ],
            },
        }
        return json.dumps(copilot_obj, indent=2, ensure_ascii=False)

    proxy_args: list[str] = ["-m", "pyveil", "proxy"]
    for pack in validated_packs:
        proxy_args.extend(["--rulepack", pack])
    if audit_log is not None:
        proxy_args.extend(["--audit-log", audit_log])
    proxy_args.extend(
        ["--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "."]
    )
    rendered_args = ", ".join(_toml_string(item) for item in proxy_args)
    lines = [
        "# Codex configuration for local pyveil PII and secret redaction.",
        "# Export PYVEIL_SECRET in your shell environment before launching Codex.",
        "",
        "[mcp_servers.example]",
        'command = "python3"',
        f"args = [{rendered_args}]",
        'env_vars = ["PYVEIL_SECRET"]',
        "",
        "[hooks.PreToolUse]",
        f"command = {_toml_string(pre_cmd)}",
        "",
        "[hooks.PostToolUse]",
        f"command = {_toml_string(post_cmd)}",
    ]
    return "\n".join(lines)


def run_hook_stdin(
    config: HookConfig,
    *,
    secret: Secret,
    stdin_text: str,
) -> tuple[str, int]:
    """Parse stdin hook JSON, execute the configured hook, and return ``(json_str, exit_code)``."""

    normalize_secret(secret)

    try:
        parsed = json.loads(stdin_text)
    except (json.JSONDecodeError, TypeError):
        return (
            json.dumps({"error": "invalid hook payload JSON"}, separators=(",", ":")),
            2,
        )

    if not isinstance(parsed, dict):
        return (
            json.dumps({"error": "hook payload must be a JSON object"}, separators=(",", ":")),
            2,
        )

    veil = Veil(
        secret=secret,
        level=config.level,
        scope=config.scope,
        rulepacks=config.rulepacks,
    )

    if config.audit_log is not None:
        with AuditLogger(config.audit_log) as audit_logger:
            response, exit_code = process_hook_payload(
                parsed, config, veil=veil, audit_logger=audit_logger
            )
    else:
        response, exit_code = process_hook_payload(
            parsed, config, veil=veil, audit_logger=None
        )

    return json.dumps(response, ensure_ascii=False, separators=(",", ":")), exit_code


def _process_pre_tool_use(
    *,
    payload: dict[str, Any],
    config: HookConfig,
    client: str,
    tool_name: str | None,
    request_id: str | int | None,
    veil: Veil,
    audit_logger: AuditLogger | None,
    started: float,
) -> tuple[dict[str, Any], int]:
    tool_args = _extract_tool_args(payload, client)
    path_matches = find_sensitive_path_matches(tool_args) if config.protect_env_paths else ()
    path_findings = tuple(
        Finding(
            type="SENSITIVE_PATH",
            detector="path_guard",
            rule_id=category,
            confidence=1.0,
        )
        for category in path_matches
    )

    if config.mode == "block":
        blocked_findings: tuple[Finding, ...] = ()
        redacted_findings: tuple[Finding, ...] = ()
        try:
            result = veil.redact_data(tool_args, channel=Channel.TOOL_CALL_ARGUMENTS)
            redacted_findings = result.findings
        except BlockedSensitiveData as exc:
            blocked_findings = exc.findings

        if path_matches or blocked_findings:
            all_findings = path_findings + blocked_findings
            reason = _format_block_reason(path_matches, blocked_findings)
            _emit_audit(
                audit_logger,
                event="hook.pre_tool_use",
                channel=Channel.TOOL_CALL_ARGUMENTS.value,
                action="blocked",
                findings=all_findings,
                started=started,
                scope=veil.scope,
                tool_name=tool_name,
                request_id=request_id,
                reason=reason,
            )
            return _format_pre_block_response(client, reason), 0

        _emit_audit(
            audit_logger,
            event="hook.pre_tool_use",
            channel=Channel.TOOL_CALL_ARGUMENTS.value,
            action="redacted" if redacted_findings else "pass",
            findings=redacted_findings,
            started=started,
            scope=veil.scope,
            tool_name=tool_name,
            request_id=request_id,
            reason=None,
        )
        return {}, 0

    scan_veil = _non_blocking_veil(veil)
    result = scan_veil.redact_data(tool_args, channel=Channel.TOOL_CALL_ARGUMENTS)
    all_findings = path_findings + result.findings

    if config.mode == "redact" and result.findings:
        redact_reason: str | None = (
            f"sensitive_path:{','.join(path_matches)}" if path_matches else None
        )
        _emit_audit(
            audit_logger,
            event="hook.pre_tool_use",
            channel=Channel.TOOL_CALL_ARGUMENTS.value,
            action="redacted",
            findings=all_findings,
            started=started,
            scope=veil.scope,
            tool_name=tool_name,
            request_id=request_id,
            reason=redact_reason,
        )
        return _format_pre_redact_response(client, result.data), 0

    audit_reason: str | None = None
    if config.mode == "audit":
        if path_matches:
            audit_reason = f"audit_only:sensitive_path:{','.join(path_matches)}"
        elif result.findings:
            audit_reason = "audit_only"
    elif path_matches:
        audit_reason = f"sensitive_path:{','.join(path_matches)}"

    _emit_audit(
        audit_logger,
        event="hook.pre_tool_use",
        channel=Channel.TOOL_CALL_ARGUMENTS.value,
        action="redacted" if all_findings else "pass",
        findings=all_findings,
        started=started,
        scope=veil.scope,
        tool_name=tool_name,
        request_id=request_id,
        reason=audit_reason,
    )
    return {}, 0


def _process_post_tool_use(
    *,
    payload: dict[str, Any],
    config: HookConfig,
    client: str,
    tool_name: str | None,
    request_id: str | int | None,
    veil: Veil,
    audit_logger: AuditLogger | None,
    started: float,
) -> tuple[dict[str, Any], int]:
    response_data = _extract_tool_response(payload, client)
    scan_veil = _non_blocking_veil(veil)
    result = scan_veil.redact_data(response_data, channel=Channel.TOOL_CALL_RESULT)

    audit_reason: str | None = (
        "audit_only" if config.mode == "audit" and result.findings else None
    )
    _emit_audit(
        audit_logger,
        event="hook.post_tool_use",
        channel=Channel.TOOL_CALL_RESULT.value,
        action="redacted" if result.findings else "pass",
        findings=result.findings,
        started=started,
        scope=veil.scope,
        tool_name=tool_name,
        request_id=request_id,
        reason=audit_reason,
    )

    if config.mode == "audit" or not result.findings:
        return {}, 0

    context = _format_post_context(result.findings)
    return _format_post_redact_response(client, context, result.data), 0


def _non_blocking_veil(veil: Veil) -> Veil:
    channel_actions: dict[tuple[ChannelLike, EntityLike], Action] = {
        key: (Action.REDACT if action == Action.BLOCK else action)
        for key, action in (veil.policy.channel_actions or {}).items()
    }
    policy = Policy(
        default_level=veil.policy.default_level,
        channel_levels=dict(veil.policy.channel_levels) if veil.policy.channel_levels else None,
        blocked=frozenset(),
        channel_actions=channel_actions or None,
    )
    return Veil(
        secret=veil.secret,
        scope=veil.scope,
        policy=policy,
        placeholder_length=veil.placeholder_length,
        max_input_chars=veil.max_input_chars,
        rules=veil.rules,
    )


def _extract_tool_name(payload: dict[str, Any]) -> str | None:
    for key in ("tool_name", "toolName", "tool"):
        value = payload.get(key)
        if isinstance(value, str) and value:
            return value
    return None


def _extract_request_id(payload: dict[str, Any]) -> str | int | None:
    for key in ("tool_use_id", "call_id", "request_id"):
        value = payload.get(key)
        if isinstance(value, (str, int)) and not isinstance(value, bool):
            return value
    return None


def _extract_tool_args(payload: dict[str, Any], client: str) -> Any:
    if client == "copilot-cli":
        order = ("toolArgs", "tool_input", "arguments")
    elif client == "codex":
        order = ("arguments", "tool_input", "toolArgs")
    else:
        order = ("tool_input", "toolArgs", "arguments")

    for key in order:
        if key in payload:
            return _parse_json_if_string(payload[key])
    return None


def _extract_tool_response(payload: dict[str, Any], client: str) -> Any:
    if client == "copilot-cli":
        order = ("toolResult", "tool_response", "output", "result")
    elif client == "codex":
        order = ("output", "tool_response", "toolResult", "result")
    else:
        order = ("tool_response", "toolResult", "output", "result")

    for key in order:
        if key in payload:
            return payload[key]
    return None


def _parse_json_if_string(value: Any) -> Any:
    if isinstance(value, str) and looks_like_json(value):
        try:
            return json.loads(value)
        except json.JSONDecodeError:
            return value
    return value


def _iter_strings(data: Any) -> Iterator[str]:
    stack: list[Any] = [data]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            yield current
        elif isinstance(current, dict):
            stack.extend(current.values())
        elif isinstance(current, (list, tuple)):
            stack.extend(current)


def _summarize_finding_types(findings: Sequence[Finding]) -> str:
    counts = stats_counts(finding.type for finding in findings)
    return ", ".join(f"{entity}={count}" for entity, count in sorted(counts.items()))


def _format_block_reason(
    path_matches: tuple[str, ...],
    blocked_findings: tuple[Finding, ...],
) -> str:
    parts: list[str] = []
    if path_matches:
        parts.append(f"sensitive file path reference ({', '.join(path_matches)})")
    if blocked_findings:
        parts.append(f"sensitive tool arguments ({_summarize_finding_types(blocked_findings)})")
    detail = " and ".join(parts) if parts else "sensitive data policy"
    return f"pyveil blocked tool call: {detail}"


def _format_post_context(findings: Sequence[Finding]) -> str:
    summary = _summarize_finding_types(findings)
    return (
        f"pyveil redacted {len(findings)} sensitive value(s) from tool output "
        f"({summary}). Use the redacted output and do not repeat raw secrets."
    )


def _format_pre_block_response(client: str, reason: str) -> dict[str, Any]:
    if client == "copilot-cli":
        return {
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    if client == "codex":
        return {
            "decision": "block",
            "reason": reason,
        }
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    }


def _format_pre_redact_response(client: str, safe_data: Any) -> dict[str, Any]:
    if client == "copilot-cli":
        return {
            "permissionDecision": "allow",
            "updatedToolArgs": safe_data,
        }
    if client == "codex":
        return {
            "decision": "redact",
            "updatedArguments": safe_data,
        }
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "allow",
            "updatedInput": safe_data,
        }
    }


def _format_post_redact_response(
    client: str, additional_context: str, safe_data: Any
) -> dict[str, Any]:
    if client == "copilot-cli":
        return {
            "additionalContext": additional_context,
            "redactedResult": safe_data,
        }
    if client == "codex":
        return {
            "decision": "redact",
            "additionalContext": additional_context,
            "redactedOutput": safe_data,
        }
    return {
        "hookSpecificOutput": {
            "hookEventName": "PostToolUse",
            "additionalContext": additional_context,
            "updatedMCPToolOutput": safe_data,
        }
    }


def _emit_audit(
    audit_logger: AuditLogger | None,
    *,
    event: str,
    channel: str,
    action: str,
    findings: Sequence[Finding],
    started: float,
    scope: str,
    tool_name: str | None,
    request_id: str | int | None,
    reason: str | None,
) -> None:
    if audit_logger is None:
        return
    elapsed_ms = (time.perf_counter() - started) * 1000.0
    record = build_audit_event(
        event=event,
        direction="local",
        channel=channel,
        action=action,
        findings=findings,
        latency_ms=elapsed_ms,
        scope=scope,
        tool_name=tool_name,
        request_id=request_id,
        reason=reason,
    )
    audit_logger.emit(record)


def _normalize_rulepacks(rulepacks: Sequence[str]) -> tuple[str, ...]:
    cleaned: list[str] = []
    for pack in rulepacks:
        value = str(pack).strip()
        if not value:
            raise ValueError("rulepack name must not be empty")
        cleaned.append(value)
    return tuple(cleaned)


def _build_hook_command(
    event: str,
    client: str,
    *,
    rulepacks: Sequence[str] = (),
    audit_log: str | None = None,
) -> str:
    parts = ["python3", "-m", "pyveil", "hook", event, "--client", client]
    for pack in rulepacks:
        parts.extend(["--rulepack", shlex.quote(pack)])
    if audit_log is not None:
        parts.extend(["--audit-log", shlex.quote(audit_log)])
    return " ".join(parts)


def _toml_string(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


__all__ = [
    "HOOK_CLIENTS",
    "HOOK_EVENTS",
    "HOOK_MODES",
    "HookConfig",
    "detect_hook_client",
    "find_sensitive_path_matches",
    "process_hook_payload",
    "render_hook_config",
    "run_hook_stdin",
]
