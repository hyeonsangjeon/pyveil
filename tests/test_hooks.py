"""Tests for coding-agent hooks (Claude Code, Copilot CLI, Codex) and templates."""

from __future__ import annotations

import io
import json
import sys
from pathlib import Path
from typing import Any

import pytest

from pyveil.audit import AuditEvent, AuditLogger
from pyveil.constants import Channel, Entity
from pyveil.core import Veil
from pyveil.hooks import (
    HookConfig,
    detect_hook_client,
    find_sensitive_path_matches,
    process_hook_payload,
    render_hook_config,
    run_hook_stdin,
)
from pyveil.levels import Action, Level
from pyveil.policy import Policy

REPO_ROOT = Path(__file__).resolve().parent.parent
TEST_SECRET = "test-hook-secret-only"
SYNTHETIC_API_KEY = "sk-proj-DEMO_ONLY_000000000000000000"
SYNTHETIC_EMAIL = "alice@example.com"
SYNTHETIC_PHONE = "010-1234-5678"
SYNTHETIC_JWT = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
    "eyJzdWIiOiJzeW50aGV0aWNfdXNlciJ9."
    "DEMO_SIGNATURE_ONLY_123456"
)


def _new_veil(*, policy: Policy | None = None) -> Veil:
    return Veil(secret=TEST_SECRET, level=Level.HIGH, scope="test-hook", policy=policy)


def _capture_audit() -> tuple[AuditLogger, list[AuditEvent], io.StringIO]:
    events: list[AuditEvent] = []
    stream = io.StringIO()
    logger = AuditLogger(stream=stream, callback=events.append)
    return logger, events, stream


class TestHookConfigValidation:
    def test_defaults(self) -> None:
        cfg = HookConfig()
        assert cfg.event == "pre-tool-use"
        assert cfg.client == "auto"
        assert cfg.mode == "block"
        assert cfg.level == Level.HIGH
        assert cfg.scope == "agent-hook"
        assert cfg.rulepacks == ()
        assert cfg.protect_env_paths is True
        assert cfg.audit_log is None

    def test_rejects_invalid_values(self) -> None:
        with pytest.raises(ValueError, match="event"):
            HookConfig(event="invalid")
        with pytest.raises(ValueError, match="client"):
            HookConfig(client="unknown-client")
        with pytest.raises(ValueError, match="mode"):
            HookConfig(mode="allow-all")
        with pytest.raises(ValueError, match="scope"):
            HookConfig(scope="   ")


class TestDetectHookClient:
    def test_detects_claude_code(self) -> None:
        assert detect_hook_client({"hook_event_name": "PreToolUse"}) == "claude-code"
        assert (
            detect_hook_client({"tool_name": "Bash", "tool_input": {"command": "ls"}})
            == "claude-code"
        )
        assert (
            detect_hook_client({"tool_name": "Read", "tool_response": {"text": "ok"}})
            == "claude-code"
        )

    def test_detects_copilot_cli(self) -> None:
        assert detect_hook_client({"toolName": "bash", "toolArgs": "{}"}) == "copilot-cli"
        assert detect_hook_client({"toolResult": {"textResultForLlm": "ok"}}) == "copilot-cli"

    def test_detects_codex(self) -> None:
        assert detect_hook_client({"codex_session_id": "sess-1"}) == "codex"
        assert detect_hook_client({"tool": "shell", "arguments": {"cmd": "ls"}}) == "codex"
        assert detect_hook_client({"output": {"stdout": "ok"}}) == "codex"

    def test_fallback_is_claude_code(self) -> None:
        assert detect_hook_client({}) == "claude-code"
        assert detect_hook_client({"unrelated": 1}) == "claude-code"


class TestSensitivePathGuard:
    @pytest.mark.parametrize(
        ("tool_input", "expected"),
        [
            ({"file_path": ".env"}, ("dotenv_file",)),
            ({"file_path": "/Users/devuser/project/.env.local"}, ("dotenv_file",)),
            ({"path": "C:\\Users\\devuser\\app\\.env.production"}, ("dotenv_file",)),
            ({"command": "cp .env.example .env"}, ("dotenv_file",)),
            ({"command": "cat /etc/ssl/private/server.pem"}, ("private_key_file",)),
            ({"file_path": ".pyveil.key"}, ("private_key_file",)),
            ({"path": "/Users/devuser/.ssh/id_rsa"}, ("private_key_file",)),
            ({"command": "cat ~/.ssh/id_ed25519"}, ("private_key_file",)),
            ({"path": "/Users/devuser/.aws/credentials"}, ("cloud_credentials_file",)),
            ({"path": "C:\\Users\\devuser\\.aws\\credentials"}, ("cloud_credentials_file",)),
            ({"command": "cat ~/.netrc"}, ("netrc_file",)),
            (
                {"args": ["-f", "/home/devuser/app/.env", "/home/devuser/.ssh/id_rsa"]},
                ("dotenv_file", "private_key_file"),
            ),
        ],
    )
    def test_detects_sensitive_paths_with_canonical_labels_only(
        self, tool_input: dict[str, Any], expected: tuple[str, ...]
    ) -> None:
        matches = find_sensitive_path_matches(tool_input)
        assert matches == expected
        rendered = " ".join(matches)
        assert "devuser" not in rendered
        assert ".env" not in rendered
        assert ".pem" not in rendered
        assert ".key" not in rendered
        assert "id_rsa" not in rendered
        assert ".aws" not in rendered
        assert ".netrc" not in rendered

    @pytest.mark.parametrize(
        "safe_input",
        [
            {"file_path": ".env.example"},
            {"file_path": "/repo/.env.sample"},
            {"file_path": ".env.template"},
            {"file_path": ".env.production.example"},
            {"command": "cat .env.example"},
            {"file_path": ".venv/bin/python"},
            {"file_path": "environment.txt"},
            {"file_path": "~/.ssh/id_rsa.pub"},
            {"file_path": "~/.ssh/id_ed25519.pub"},
            {"command": "jq '.key' payload.json"},
            {"file_path": ".aws/config"},
            {"file_path": "README.md"},
            {"command": "for k in data.keys(): print(k)"},
        ],
    )
    def test_allows_safe_template_and_non_secret_paths(self, safe_input: dict[str, Any]) -> None:
        assert find_sensitive_path_matches(safe_input) == ()


class TestPreToolUseEnvelopes:
    def test_claude_code_blocks_dotenv_and_allows_example(self) -> None:
        veil = _new_veil()
        logger, events, stream = _capture_audit()
        cfg = HookConfig(event="pre-tool-use", client="auto", mode="block")

        blocked_payload = {
            "hook_event_name": "PreToolUse",
            "tool_name": "Read",
            "tool_use_id": "toolu_01",
            "tool_input": {"file_path": "/Users/devuser/secret-app/.env.local"},
        }
        resp, exit_code = process_hook_payload(
            blocked_payload, cfg, veil=veil, audit_logger=logger
        )
        assert exit_code == 0
        out = resp["hookSpecificOutput"]
        assert out["hookEventName"] == "PreToolUse"
        assert out["permissionDecision"] == "deny"
        assert "dotenv_file" in out["permissionDecisionReason"]
        assert "devuser" not in out["permissionDecisionReason"]
        assert ".env.local" not in out["permissionDecisionReason"]
        assert events[-1].event == "hook.pre_tool_use"
        assert events[-1].direction == "local"
        assert events[-1].channel == "tool.call.arguments"
        assert events[-1].action == "blocked"
        assert events[-1].tool_name == "Read"
        assert events[-1].request_id == "toolu_01"
        assert "devuser" not in stream.getvalue()
        assert ".env.local" not in stream.getvalue()

        allowed_payload = {
            "hook_event_name": "PreToolUse",
            "tool_name": "Read",
            "tool_input": {"file_path": "/Users/devuser/secret-app/.env.example"},
        }
        resp2, exit_code2 = process_hook_payload(
            allowed_payload, cfg, veil=veil, audit_logger=logger
        )
        assert exit_code2 == 0
        assert resp2 == {}
        assert events[-1].action == "pass"

    def test_copilot_cli_blocks_json_string_tool_args_and_dict_tool_args(self) -> None:
        veil = _new_veil()
        logger, events, stream = _capture_audit()
        cfg = HookConfig(event="pre-tool-use", client="auto", mode="block")

        # Copilot CLI commonly sends toolArgs as a JSON string
        payload_str = {
            "toolName": "http_request",
            "toolArgs": json.dumps({"api_key": SYNTHETIC_API_KEY, "url": "https://api.example.com"}),
        }
        resp, code = process_hook_payload(payload_str, cfg, veil=veil, audit_logger=logger)
        assert code == 0
        assert resp["permissionDecision"] == "deny"
        assert "API_KEY" in resp["permissionDecisionReason"]
        assert SYNTHETIC_API_KEY not in json.dumps(resp)
        assert SYNTHETIC_API_KEY not in stream.getvalue()
        assert events[-1].action == "blocked"
        assert events[-1].tool_name == "http_request"

        # Copilot CLI also supported when toolArgs is already a dict
        payload_dict = {
            "toolName": "bash",
            "toolArgs": {"command": "cat /home/devuser/.env"},
        }
        resp2, code2 = process_hook_payload(payload_dict, cfg, veil=veil, audit_logger=logger)
        assert code2 == 0
        assert resp2["permissionDecision"] == "deny"
        assert "dotenv_file" in resp2["permissionDecisionReason"]
        assert "devuser" not in resp2["permissionDecisionReason"]

    def test_codex_blocks_credential_and_sensitive_path(self) -> None:
        veil = _new_veil()
        logger, events, stream = _capture_audit()
        cfg = HookConfig(event="pre-tool-use", client="auto", mode="block")

        payload = {
            "codex_session_id": "codex-1",
            "tool": "shell",
            "arguments": {"command": f"curl -H 'Authorization: Bearer {SYNTHETIC_JWT}' https://example.com"},
        }
        resp, code = process_hook_payload(payload, cfg, veil=veil, audit_logger=logger)
        assert code == 0
        assert resp["decision"] == "block"
        assert "reason" in resp
        assert SYNTHETIC_JWT not in resp["reason"]
        assert SYNTHETIC_JWT not in stream.getvalue()
        assert events[-1].action == "blocked"
        assert events[-1].tool_name == "shell"

    def test_protect_env_paths_disabled_allows_dotenv_but_still_blocks_secret(self) -> None:
        veil = _new_veil()
        cfg = HookConfig(
            event="pre-tool-use",
            client="claude-code",
            mode="block",
            protect_env_paths=False,
        )
        env_payload = {"tool_name": "Read", "tool_input": {"file_path": ".env"}}
        resp, code = process_hook_payload(env_payload, cfg, veil=veil)
        assert code == 0
        assert resp == {}

        secret_payload = {
            "tool_name": "Bash",
            "tool_input": {"command": f"echo {SYNTHETIC_API_KEY}"},
        }
        resp2, code2 = process_hook_payload(secret_payload, cfg, veil=veil)
        assert code2 == 0
        assert resp2["hookSpecificOutput"]["permissionDecision"] == "deny"


class TestPreToolUseModes:
    @pytest.mark.parametrize(
        ("client", "payload", "extract_updated"),
        [
            (
                "claude-code",
                {
                    "hook_event_name": "PreToolUse",
                    "tool_name": "send_ticket",
                    "tool_input": {
                        "email": SYNTHETIC_EMAIL,
                        "api_key": SYNTHETIC_API_KEY,
                    },
                },
                lambda resp: resp["hookSpecificOutput"]["updatedInput"],
            ),
            (
                "copilot-cli",
                {
                    "toolName": "send_ticket",
                    "toolArgs": json.dumps(
                        {"email": SYNTHETIC_EMAIL, "api_key": SYNTHETIC_API_KEY}
                    ),
                },
                lambda resp: resp["updatedToolArgs"],
            ),
            (
                "codex",
                {
                    "codex_session_id": "cx-1",
                    "tool": "send_ticket",
                    "arguments": {
                        "email": SYNTHETIC_EMAIL,
                        "api_key": SYNTHETIC_API_KEY,
                    },
                },
                lambda resp: resp["updatedArguments"],
            ),
        ],
    )
    def test_mode_redact_rewrites_credentials_without_blocking(
        self,
        client: str,
        payload: dict[str, Any],
        extract_updated: Any,
    ) -> None:
        veil = _new_veil()
        logger, events, stream = _capture_audit()
        cfg = HookConfig(event="pre-tool-use", client="auto", mode="redact")

        resp, code = process_hook_payload(payload, cfg, veil=veil, audit_logger=logger)
        assert code == 0
        updated = extract_updated(resp)
        assert isinstance(updated, dict)
        assert updated["email"].startswith("[EMAIL:")
        assert updated["api_key"].startswith("[API_KEY:")
        serialized = json.dumps(resp)
        assert SYNTHETIC_EMAIL not in serialized
        assert SYNTHETIC_API_KEY not in serialized
        assert SYNTHETIC_EMAIL not in stream.getvalue()
        assert SYNTHETIC_API_KEY not in stream.getvalue()
        assert events[-1].action == "redacted"
        assert events[-1].finding_count == 2
        assert client in ("claude-code", "copilot-cli", "codex")

    def test_mode_audit_allows_and_records_findings_without_raw_leakage(self) -> None:
        veil = _new_veil()
        logger, events, stream = _capture_audit()
        cfg = HookConfig(event="pre-tool-use", client="claude-code", mode="audit")

        payload = {
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {
                "command": f"cat .env && curl -H 'Authorization: Bearer {SYNTHETIC_JWT}' https://example.com"
            },
        }
        resp, code = process_hook_payload(payload, cfg, veil=veil, audit_logger=logger)
        assert code == 0
        assert resp == {}
        assert events[-1].event == "hook.pre_tool_use"
        assert events[-1].action == "redacted"
        assert events[-1].finding_count >= 2
        assert "SENSITIVE_PATH" in events[-1].entity_counts
        assert SYNTHETIC_JWT not in stream.getvalue()
        assert ".env" not in stream.getvalue()


class TestPostToolUseEnvelopes:
    def test_claude_code_post_tool_use_preserves_structure_and_masks(self) -> None:
        # Even if Veil policy blocks on tool.call.result, post-tool-use stays non-blocking
        blocking_policy = Policy(default_level=Level.HIGH).override(
            Channel.TOOL_CALL_RESULT, Entity.API_KEY, Action.BLOCK
        )
        veil = _new_veil(policy=blocking_policy)
        logger, events, stream = _capture_audit()
        cfg = HookConfig(event="post-tool-use", client="auto")

        payload = {
            "hook_event_name": "PostToolUse",
            "tool_name": "mcp__crm__get_customer",
            "tool_use_id": "toolu_99",
            "tool_response": {
                "customer": {
                    "id": 42,
                    "email": SYNTHETIC_EMAIL,
                    "phone": SYNTHETIC_PHONE,
                },
                "credentials": {"api_key": SYNTHETIC_API_KEY},
                "tags": ["vip", "active"],
            },
        }
        resp, code = process_hook_payload(payload, cfg, veil=veil, audit_logger=logger)
        assert code == 0
        out = resp["hookSpecificOutput"]
        assert out["hookEventName"] == "PostToolUse"
        assert "additionalContext" in out
        safe = out["updatedMCPToolOutput"]
        assert safe["customer"]["id"] == 42
        assert safe["tags"] == ["vip", "active"]
        assert safe["customer"]["email"].startswith("[EMAIL:")
        assert safe["customer"]["phone"].startswith("[PHONE:")
        assert safe["credentials"]["api_key"].startswith("[API_KEY:")

        serialized = json.dumps(resp)
        for raw in (SYNTHETIC_EMAIL, SYNTHETIC_PHONE, SYNTHETIC_API_KEY):
            assert raw not in serialized
            assert raw not in stream.getvalue()

        assert events[-1].event == "hook.post_tool_use"
        assert events[-1].direction == "local"
        assert events[-1].channel == "tool.call.result"
        assert events[-1].action == "redacted"
        assert events[-1].finding_count == 3
        assert events[-1].tool_name == "mcp__crm__get_customer"
        assert events[-1].request_id == "toolu_99"

    def test_copilot_cli_post_tool_use_redacts_and_returns_clean_empty_when_no_findings(
        self,
    ) -> None:
        veil = _new_veil()
        logger, events, stream = _capture_audit()
        cfg = HookConfig(event="post-tool-use", client="auto")

        payload = {
            "toolName": "query_db",
            "toolResult": {
                "resultType": "success",
                "textResultForLlm": f"Owner: {SYNTHETIC_EMAIL}, key: {SYNTHETIC_API_KEY}",
            },
        }
        resp, code = process_hook_payload(payload, cfg, veil=veil, audit_logger=logger)
        assert code == 0
        assert "additionalContext" in resp
        assert resp["redactedResult"]["resultType"] == "success"
        assert "[EMAIL:" in resp["redactedResult"]["textResultForLlm"]
        assert "[API_KEY:" in resp["redactedResult"]["textResultForLlm"]
        assert SYNTHETIC_EMAIL not in json.dumps(resp)
        assert SYNTHETIC_API_KEY not in json.dumps(resp)
        assert SYNTHETIC_API_KEY not in stream.getvalue()
        assert events[-1].action == "redacted"

        clean_payload = {
            "toolName": "query_db",
            "toolResult": {"resultType": "success", "textResultForLlm": "Total rows: 12"},
        }
        resp2, code2 = process_hook_payload(clean_payload, cfg, veil=veil, audit_logger=logger)
        assert code2 == 0
        assert resp2 == {}
        assert events[-1].action == "pass"
        assert events[-1].finding_count == 0

    def test_codex_post_tool_use_preserves_json_structure(self) -> None:
        veil = _new_veil()
        logger, events, stream = _capture_audit()
        cfg = HookConfig(event="post-tool-use", client="auto")

        payload = {
            "codex_session_id": "cx-9",
            "tool": "fetch_profile",
            "output": {
                "items": [{"contact": SYNTHETIC_EMAIL}, {"contact": "no-pii-here"}],
                "count": 2,
            },
        }
        resp, code = process_hook_payload(payload, cfg, veil=veil, audit_logger=logger)
        assert code == 0
        assert resp["decision"] == "redact"
        assert "additionalContext" in resp
        assert resp["redactedOutput"]["count"] == 2
        assert resp["redactedOutput"]["items"][0]["contact"].startswith("[EMAIL:")
        assert resp["redactedOutput"]["items"][1]["contact"] == "no-pii-here"
        assert SYNTHETIC_EMAIL not in json.dumps(resp)
        assert SYNTHETIC_EMAIL not in stream.getvalue()
        assert events[-1].action == "redacted"

    @pytest.mark.parametrize(
        ("client", "sensitive_payload", "clean_payload"),
        [
            (
                "claude-code",
                {
                    "hook_event_name": "PostToolUse",
                    "tool_name": "Read",
                    "tool_use_id": "toolu_audit_1",
                    "tool_response": {"body": f"Email {SYNTHETIC_EMAIL} / {SYNTHETIC_API_KEY}"},
                },
                {
                    "hook_event_name": "PostToolUse",
                    "tool_name": "Read",
                    "tool_response": {"body": "clean text"},
                },
            ),
            (
                "copilot-cli",
                {
                    "toolName": "query_db",
                    "toolResult": {
                        "textResultForLlm": f"Email {SYNTHETIC_EMAIL} / {SYNTHETIC_API_KEY}"
                    },
                },
                {
                    "toolName": "query_db",
                    "toolResult": {"textResultForLlm": "clean text"},
                },
            ),
            (
                "codex",
                {
                    "codex_session_id": "cx-audit",
                    "tool": "fetch_profile",
                    "output": {"text": f"Email {SYNTHETIC_EMAIL} / {SYNTHETIC_API_KEY}"},
                },
                {
                    "codex_session_id": "cx-audit",
                    "tool": "fetch_profile",
                    "output": {"text": "clean text"},
                },
            ),
        ],
    )
    def test_post_tool_use_mode_audit_returns_empty_and_emits_audit_only(
        self,
        client: str,
        sensitive_payload: dict[str, Any],
        clean_payload: dict[str, Any],
    ) -> None:
        veil = _new_veil()
        logger, events, stream = _capture_audit()
        cfg = HookConfig(event="post-tool-use", client="auto", mode="audit")

        resp, code = process_hook_payload(
            sensitive_payload, cfg, veil=veil, audit_logger=logger
        )
        assert code == 0
        assert resp == {}
        assert client in ("claude-code", "copilot-cli", "codex")
        assert events[-1].event == "hook.post_tool_use"
        assert events[-1].channel == "tool.call.result"
        assert events[-1].action == "redacted"
        assert events[-1].finding_count == 2
        assert events[-1].reason == "audit_only"
        assert SYNTHETIC_EMAIL not in stream.getvalue()
        assert SYNTHETIC_API_KEY not in stream.getvalue()

        clean_resp, clean_code = process_hook_payload(
            clean_payload, cfg, veil=veil, audit_logger=logger
        )
        assert clean_code == 0
        assert clean_resp == {}
        assert events[-1].action == "pass"
        assert events[-1].finding_count == 0
        assert events[-1].reason is None


class TestRunHookStdin:
    def test_malformed_json_returns_exit_2_without_leaking_input(self) -> None:
        cfg = HookConfig(event="pre-tool-use", client="auto", mode="block")
        bad_input = f'{{"api_key": "{SYNTHETIC_API_KEY}", broken'
        out, code = run_hook_stdin(cfg, secret=TEST_SECRET, stdin_text=bad_input)
        assert code == 2
        parsed = json.loads(out)
        assert "error" in parsed
        assert SYNTHETIC_API_KEY not in out
        assert "broken" not in out

    def test_non_object_json_returns_exit_2_without_leaking_input(self) -> None:
        cfg = HookConfig(event="pre-tool-use", client="auto", mode="block")
        out, code = run_hook_stdin(
            cfg, secret=TEST_SECRET, stdin_text=json.dumps([SYNTHETIC_API_KEY])
        )
        assert code == 2
        assert SYNTHETIC_API_KEY not in out

    def test_missing_secret_fails_closed(self) -> None:
        cfg = HookConfig(event="pre-tool-use")
        with pytest.raises(ValueError, match="secret"):
            run_hook_stdin(cfg, secret="", stdin_text="{}")

    def test_stdin_end_to_end_writes_raw_free_audit_jsonl(self, tmp_path: Path) -> None:
        audit_file = tmp_path / "hooks-audit.jsonl"
        cfg = HookConfig(
            event="post-tool-use",
            client="auto",
            audit_log=str(audit_file),
        )
        stdin_payload = json.dumps(
            {
                "hook_event_name": "PostToolUse",
                "tool_name": "Read",
                "tool_response": {"body": f"Email {SYNTHETIC_EMAIL}, key {SYNTHETIC_API_KEY}"},
            }
        )
        out, code = run_hook_stdin(cfg, secret=TEST_SECRET, stdin_text=stdin_payload)
        assert code == 0
        parsed = json.loads(out)
        body = parsed["hookSpecificOutput"]["updatedMCPToolOutput"]["body"]
        assert "[EMAIL:" in body
        assert "[API_KEY:" in body
        assert SYNTHETIC_EMAIL not in out
        assert SYNTHETIC_API_KEY not in out

        lines = audit_file.read_text(encoding="utf-8").strip().splitlines()
        assert len(lines) == 1
        record = json.loads(lines[0])
        assert record["event"] == "hook.post_tool_use"
        assert record["action"] == "redacted"
        assert record["finding_count"] == 2
        assert SYNTHETIC_EMAIL not in lines[0]
        assert SYNTHETIC_API_KEY not in lines[0]


class TestRenderHookConfigAndRepoTemplates:
    def test_render_claude_code_valid_json_and_options(self) -> None:
        rendered = render_hook_config(
            "claude-code", rulepacks=("kr",), audit_log="pyveil-audit.jsonl"
        )
        data = json.loads(rendered)
        pre_cmd = data["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
        post_cmd = data["hooks"]["PostToolUse"][0]["hooks"][0]["command"]
        assert "python3 -m pyveil hook pre-tool-use --client claude-code" in pre_cmd
        assert "--rulepack kr" in pre_cmd
        assert "--audit-log pyveil-audit.jsonl" in pre_cmd
        assert "python3 -m pyveil hook post-tool-use --client claude-code" in post_cmd
        assert "--rulepack kr" in post_cmd
        assert "--audit-log pyveil-audit.jsonl" in post_cmd

    def test_render_copilot_cli_valid_json_and_options(self) -> None:
        rendered = render_hook_config(
            "copilot-cli", rulepacks=("kr",), audit_log="pyveil-audit.jsonl"
        )
        data = json.loads(rendered)
        assert data["version"] == 1
        pre_cmd = data["hooks"]["preToolUse"][0]["bash"]
        post_cmd = data["hooks"]["postToolUse"][0]["bash"]
        assert "python3 -m pyveil hook pre-tool-use --client copilot-cli" in pre_cmd
        assert "python3 -m pyveil hook post-tool-use --client copilot-cli" in post_cmd
        assert "--rulepack kr" in pre_cmd
        assert "--audit-log pyveil-audit.jsonl" in post_cmd

    def test_render_codex_valid_non_empty_toml(self) -> None:
        rendered = render_hook_config(
            "codex", rulepacks=("kr",), audit_log="pyveil-audit.jsonl"
        )
        assert rendered.strip()
        assert "[mcp_servers.example]" in rendered
        assert '"proxy"' in rendered
        assert "[hooks.PreToolUse]" in rendered
        assert "[hooks.PostToolUse]" in rendered
        assert "--rulepack kr" in rendered
        assert "--audit-log pyveil-audit.jsonl" in rendered
        if sys.version_info >= (3, 11):
            import tomllib

            parsed = tomllib.loads(rendered)
            assert parsed["mcp_servers"]["example"]["command"] == "python3"
            assert "proxy" in parsed["mcp_servers"]["example"]["args"]
            assert "--client codex" in parsed["hooks"]["PreToolUse"]["command"]
            assert "--client codex" in parsed["hooks"]["PostToolUse"]["command"]

    def test_render_rejects_unknown_target(self) -> None:
        with pytest.raises(ValueError, match="unsupported hook target"):
            render_hook_config("unknown")

    def test_repo_hook_templates_and_skill_file_are_valid(self) -> None:
        claude_path = REPO_ROOT / "hooks" / "claude-code" / "settings.json"
        claude_data = json.loads(claude_path.read_text(encoding="utf-8"))
        assert claude_data == json.loads(render_hook_config("claude-code"))

        copilot_path = REPO_ROOT / "hooks" / "copilot-cli" / "hooks.json"
        copilot_data = json.loads(copilot_path.read_text(encoding="utf-8"))
        assert copilot_data["version"] == 1
        assert copilot_data == json.loads(render_hook_config("copilot-cli"))

        codex_path = REPO_ROOT / "hooks" / "codex" / "config.toml"
        codex_text = codex_path.read_text(encoding="utf-8")
        assert codex_text.strip() == render_hook_config("codex").strip()
        if sys.version_info >= (3, 11):
            import tomllib

            parsed_codex = tomllib.loads(codex_text)
            assert "mcp_servers" in parsed_codex
            assert "PreToolUse" in parsed_codex["hooks"]
            assert "PostToolUse" in parsed_codex["hooks"]

        for client_dir in ("claude-code", "copilot-cli", "codex"):
            readme_text = (REPO_ROOT / "hooks" / client_dir / "README.md").read_text(
                encoding="utf-8"
            )
            assert "PYVEIL_SECRET" in readme_text
            assert "--rulepack kr" in readme_text
            assert "--audit-log" in readme_text
            assert "heuristic" in readme_text.lower()

        skill_path = REPO_ROOT / "skills" / "pyveil" / "SKILL.md"
        skill_text = skill_path.read_text(encoding="utf-8")
        assert skill_text.startswith("---\n")
        assert "name: pyveil" in skill_text
        assert "description:" in skill_text
        assert "pyveil proxy" in skill_text
        assert "pyveil hook" in skill_text
        assert "pyveil redact" in skill_text
        assert "--rulepack kr" in skill_text
        assert "--audit-log" in skill_text
        assert "PYVEIL_SECRET" in skill_text
