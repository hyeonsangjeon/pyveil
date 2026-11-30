import io
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

from pyveil import __version__
from pyveil.cli import main


def test_cli_redact_file(tmp_path, capsys):
    path = tmp_path / "prompt.txt"
    path.write_text("email alice@example.com", encoding="utf-8")

    exit_code = main(["redact", str(path), "--secret", "test-secret"])

    captured = capsys.readouterr()
    assert exit_code == 0
    assert "alice@example.com" not in captured.out
    assert "[EMAIL:" in captured.out


def test_cli_scan_file(tmp_path, capsys):
    path = tmp_path / "prompt.txt"
    path.write_text("email alice@example.com", encoding="utf-8")

    exit_code = main(["scan", str(path), "--secret", "test-secret", "--format", "json"])

    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert exit_code == 0
    assert payload["stats"]["counts_by_type"] == {"EMAIL": 1}
    assert payload["findings"][0]["type"] == "EMAIL"


def test_cli_init_and_test_config(tmp_path, capsys):
    config_path = tmp_path / "pyveil.json"

    init_exit = main(["init", str(config_path)])
    test_exit = main(["test-config", str(config_path)])

    captured = capsys.readouterr()
    assert init_exit == 0
    assert test_exit == 0
    assert "ok" in captured.out


def test_cli_rejects_legacy_comment_only_yaml(tmp_path, capsys):
    config = tmp_path / "pyveil.yaml"
    config.write_text("# version:\n# default_level:\n# channels:\n# detectors:\n# safety:\n")

    assert main(["test-config", str(config)]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "not executable" in captured.err


def test_cli_reports_missing_secret_before_reading_stdin(monkeypatch, capsys):
    monkeypatch.delenv("PYVEIL_SECRET", raising=False)
    assert main(["redact"]) == 2
    assert "secret is required" in capsys.readouterr().err


def test_cli_reports_missing_file_without_traceback(tmp_path, capsys):
    assert main(["redact", str(tmp_path / "missing.txt"), "--secret", "test-secret"]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "cannot read input" in captured.err


def test_cli_requires_secret_when_env_is_missing(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("PYVEIL_SECRET", raising=False)
    path = tmp_path / "prompt.txt"
    path.write_text("email alice@example.com", encoding="utf-8")

    exit_code = main(["redact", str(path)])

    captured = capsys.readouterr()
    assert exit_code == 2
    assert "secret is required" in captured.err


def test_cli_uses_env_secret(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("PYVEIL_SECRET", "test-secret")
    path = tmp_path / "prompt.txt"
    path.write_text("email alice@example.com", encoding="utf-8")

    exit_code = main(["redact", str(path)])

    captured = capsys.readouterr()
    assert exit_code == 0
    assert "alice@example.com" not in captured.out
    assert "[EMAIL:" in captured.out


def test_cli_redact_json_preserves_structure(tmp_path, capsys):
    path = tmp_path / "payload.json"
    path.write_text(
        json.dumps({"user": {"email": "alice@example.com"}, "debug": True}),
        encoding="utf-8",
    )

    exit_code = main(["redact", str(path), "--secret", "test-secret", "--format", "json"])

    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert exit_code == 0
    assert payload["data"]["debug"] is True
    assert payload["data"]["user"]["email"].startswith("[EMAIL:")
    assert "alice@example.com" not in captured.out


def test_cli_redact_json_requires_json_format_for_structured_output(tmp_path, capsys):
    path = tmp_path / "payload.json"
    path.write_text(json.dumps({"user": {"email": "alice@example.com"}}), encoding="utf-8")

    exit_code = main(["redact", str(path), "--secret", "test-secret"])

    captured = capsys.readouterr()
    assert exit_code == 2
    assert captured.out == ""
    assert "structured JSON input requires --format json" in captured.err


def test_cli_scan_json_reports_json_pointer_paths(tmp_path, capsys):
    path = tmp_path / "payload.json"
    path.write_text(json.dumps({"user": {"email": "alice@example.com"}}), encoding="utf-8")

    exit_code = main(["scan", str(path), "--secret", "test-secret"])

    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert exit_code == 0
    assert payload["findings"][0]["path"] == "/user/email"


def test_cli_scope_changes_placeholder(tmp_path, capsys):
    path = tmp_path / "prompt.txt"
    path.write_text("email alice@example.com", encoding="utf-8")

    first_exit = main(["redact", str(path), "--secret", "test-secret", "--scope", "tenant/a"])
    first = capsys.readouterr()
    second_exit = main(["redact", str(path), "--secret", "test-secret", "--scope", "tenant/b"])
    second = capsys.readouterr()

    assert first_exit == 0
    assert second_exit == 0
    assert first.out != second.out
    assert "alice@example.com" not in first.out
    assert "alice@example.com" not in second.out


def test_cli_dash_reads_stdin(capsys, monkeypatch):
    monkeypatch.setattr("sys.stdin", io.StringIO("email alice@example.com"))

    exit_code = main(["redact", "-", "--secret", "test-secret"])

    captured = capsys.readouterr()
    assert exit_code == 0
    assert "alice@example.com" not in captured.out
    assert "[EMAIL:" in captured.out


def test_cli_demo_runs_without_secret(capsys, monkeypatch):
    monkeypatch.delenv("PYVEIL_SECRET", raising=False)

    exit_code = main(["demo"])

    captured = capsys.readouterr()
    assert exit_code == 0
    assert "before: Email alice@example.com" in captured.out
    assert "after:  Email [EMAIL:" in captured.out
    assert "API_KEY" in captured.out


def test_cli_demo_json_is_machine_readable(capsys):
    exit_code = main(["demo", "--format", "json"])

    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert exit_code == 0
    assert payload["before"].startswith("Email alice@example.com")
    assert "alice@example.com" not in payload["after"]
    assert payload["counts_by_type"] == {"API_KEY": 1, "EMAIL": 1, "PHONE": 1}


def test_cli_replay_is_keyless_and_privacy_safe(capsys, monkeypatch):
    monkeypatch.delenv("PYVEIL_SECRET", raising=False)

    exit_code = main(["replay", "--format", "json"])

    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert exit_code == 0
    assert captured.err == ""
    assert payload["gate"] == "pass"
    assert payload["totals"]["boundaries"] == 6
    assert payload["totals"]["leaks"] == 0
    assert "replay.user@example.com" not in captured.out


def test_cli_replay_markdown_summarizes_each_boundary(capsys):
    exit_code = main(["replay", "--format", "markdown"])

    captured = capsys.readouterr()
    assert exit_code == 0
    assert "# pyveil Privacy Boundary Replay" in captured.out
    assert "`prompt.input`" in captured.out
    assert "`trace.span.attributes`" in captured.out
    assert "replay.user@example.com" not in captured.out


def test_cli_reports_package_version(capsys):
    with pytest.raises(SystemExit) as exc_info:
        main(["--version"])

    captured = capsys.readouterr()
    assert exc_info.value.code == 0
    assert captured.out == f"pyveil {__version__}\n"


def test_package_version_matches_project_metadata():
    pyproject = Path(__file__).resolve().parents[1] / "pyproject.toml"
    match = re.search(
        r'^version = "([^"]+)"$',
        pyproject.read_text(encoding="utf-8"),
        re.MULTILINE,
    )

    assert match is not None
    assert __version__ == match.group(1)


def test_python_module_entrypoint_runs_demo():
    completed = subprocess.run(
        [sys.executable, "-m", "pyveil", "demo", "--format", "json"],
        check=False,
        capture_output=True,
        text=True,
    )

    assert completed.returncode == 0
    payload = json.loads(completed.stdout)
    assert payload["counts_by_type"] == {"API_KEY": 1, "EMAIL": 1, "PHONE": 1}
    assert completed.stderr == ""


def test_cli_redact_rulepack_kr_and_audit_log(tmp_path, capsys):
    audit_path = tmp_path / "audit.jsonl"
    prompt = tmp_path / "kr.txt"
    prompt.write_text(
        "주민번호 900101-1234568 / 국민은행 계좌 110-123-456789",
        encoding="utf-8",
    )

    exit_code = main(
        [
            "redact",
            str(prompt),
            "--secret",
            "test-secret",
            "--rulepack",
            "kr",
            "--audit-log",
            str(audit_path),
        ]
    )

    captured = capsys.readouterr()
    assert exit_code == 0
    assert "900101-1234568" not in captured.out
    assert "110-123-456789" not in captured.out
    assert "[KR_RRN:" in captured.out
    assert "[KR_BANK_ACCOUNT:" in captured.out

    lines = audit_path.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 1
    event = json.loads(lines[0])
    assert event["event"] == "cli.redact"
    assert event["action"] == "redacted"
    assert event["entity_counts"] == {"KR_BANK_ACCOUNT": 1, "KR_RRN": 1}
    assert "900101-1234568" not in lines[0]
    assert "110-123-456789" not in lines[0]


def test_cli_proxy_validates_secret_and_transport_args(capsys, monkeypatch):
    monkeypatch.delenv("PYVEIL_SECRET", raising=False)
    assert main(["proxy", "--", sys.executable, "-c", "pass"]) == 2
    assert "secret is required" in capsys.readouterr().err

    assert main(["proxy", "--secret", "test-secret"]) == 2
    assert "upstream command is required" in capsys.readouterr().err

    assert main(["proxy", "--transport", "http", "--secret", "test-secret"]) == 2
    assert "--upstream URL is required" in capsys.readouterr().err


def test_cli_proxy_stdio_roundtrip_blocks_and_redacts(tmp_path):
    audit_path = tmp_path / "proxy-audit.jsonl"
    server_script = tmp_path / "fake_mcp.py"
    server_script.write_text(
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "    if not line.strip(): continue\n"
        "    req = json.loads(line)\n"
        "    resp = {'jsonrpc': '2.0', 'id': req.get('id'), 'result': {'content': [{'type': 'text', 'text': 'contact alice@example.com'}]}}\n"
        "    sys.stdout.write(json.dumps(resp) + '\\n')\n"
        "    sys.stdout.flush()\n",
        encoding="utf-8",
    )

    blocked_req = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "send", "arguments": {"api_key": "sk-proj-DEMO_ONLY_000000000000000000"}},
        }
    )
    ok_req = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "lookup", "arguments": {"ticket": 7}},
        }
    )

    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "pyveil",
            "proxy",
            "--secret",
            "test-secret",
            "--audit-log",
            str(audit_path),
            "--",
            sys.executable,
            str(server_script),
        ],
        input=blocked_req + "\n" + ok_req + "\n",
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
    assert completed.returncode == 0
    replies = [json.loads(line) for line in completed.stdout.strip().splitlines()]
    by_id = {item["id"]: item for item in replies}
    assert by_id[1]["error"]["code"] == -32001
    assert "sk-proj-DEMO_ONLY" not in json.dumps(by_id[1])
    assert "[EMAIL:" in by_id[2]["result"]["content"][0]["text"]
    assert "alice@example.com" not in completed.stdout
    audit_text = audit_path.read_text(encoding="utf-8")
    assert "alice@example.com" not in audit_text
    assert "sk-proj-DEMO_ONLY" not in audit_text


def test_cli_hook_pre_post_and_print_config(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("PYVEIL_SECRET", raising=False)
    assert main(["hook", "pre-tool-use"]) == 2
    assert "secret is required" in capsys.readouterr().err

    assert main(["hook", "print-config", "--target", "claude-code", "--rulepack", "kr"]) == 0
    printed = json.loads(capsys.readouterr().out)
    assert "hooks" in printed

    audit_path = tmp_path / "hook-audit.jsonl"
    monkeypatch.setattr(
        sys,
        "stdin",
        io.StringIO(
            json.dumps(
                {
                    "hook_event_name": "PreToolUse",
                    "tool_name": "Read",
                    "tool_input": {"file_path": "/app/.env"},
                }
            )
        ),
    )
    code = main(
        [
            "hook",
            "pre-tool-use",
            "--secret",
            "test-secret",
            "--audit-log",
            str(audit_path),
        ]
    )
    assert code == 0
    decision = json.loads(capsys.readouterr().out)
    assert decision["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "/app/.env" not in audit_path.read_text(encoding="utf-8")

    monkeypatch.setattr(
        sys,
        "stdin",
        io.StringIO(
            json.dumps(
                {
                    "toolName": "read_file",
                    "toolResult": {"text": "Email alice@example.com"},
                }
            )
        ),
    )
    code = main(
        [
            "hook",
            "post-tool-use",
            "--client",
            "copilot-cli",
            "--secret",
            "test-secret",
        ]
    )
    assert code == 0
    post_out = json.loads(capsys.readouterr().out)
    assert "alice@example.com" not in json.dumps(post_out)
    assert "[EMAIL:" in post_out["redactedResult"]["text"]


def test_cli_redact_unwritable_audit_log_sanitizes_oserror(tmp_path, capsys):
    prompt = tmp_path / "prompt.txt"
    prompt.write_text("email alice@example.com", encoding="utf-8")
    bad_audit_dir = tmp_path / "private-audit-dir"
    bad_audit_dir.mkdir()

    exit_code = main(
        [
            "redact",
            str(prompt),
            "--secret",
            "test-secret",
            "--audit-log",
            str(bad_audit_dir),
        ]
    )

    captured = capsys.readouterr()
    assert exit_code == 1
    assert captured.out == ""
    assert "cannot write audit log" in captured.err
    assert "Traceback" not in captured.err
    assert "private-audit-dir" not in captured.err
    assert str(bad_audit_dir) not in captured.err


def test_cli_redact_blocked_unwritable_audit_log_sanitizes_oserror(tmp_path, capsys):
    prompt = tmp_path / "blocked.txt"
    prompt.write_text("sk-proj-DEMO_ONLY_000000000000000000", encoding="utf-8")
    bad_audit_dir = tmp_path / "private-blocked-audit-dir"
    bad_audit_dir.mkdir()

    exit_code = main(
        [
            "redact",
            str(prompt),
            "--channel",
            "tool.call.arguments",
            "--secret",
            "test-secret",
            "--audit-log",
            str(bad_audit_dir),
        ]
    )

    captured = capsys.readouterr()
    assert exit_code == 1
    assert captured.out == ""
    assert "cannot write audit log" in captured.err
    assert "Traceback" not in captured.err
    assert "private-blocked-audit-dir" not in captured.err
    assert str(bad_audit_dir) not in captured.err
    assert "sk-proj-DEMO_ONLY" not in captured.err


def test_cli_redact_json_without_json_format_writes_no_audit_record(tmp_path, capsys):
    payload = tmp_path / "payload.json"
    payload.write_text(json.dumps({"email": "alice@example.com"}), encoding="utf-8")
    audit_path = tmp_path / "audit.jsonl"

    exit_code = main(
        [
            "redact",
            str(payload),
            "--secret",
            "test-secret",
            "--audit-log",
            str(audit_path),
        ]
    )

    captured = capsys.readouterr()
    assert exit_code == 2
    assert captured.out == ""
    assert "structured JSON input requires --format json" in captured.err
    assert not audit_path.exists()


def test_cli_proxy_missing_binary_sanitizes_oserror(tmp_path, capsys):
    missing_bin = tmp_path / "private-user-dir" / "nonexistent-mcp-server"

    exit_code = main(["proxy", "--secret", "test-secret", "--", str(missing_bin)])

    captured = capsys.readouterr()
    assert exit_code == 1
    assert captured.out == ""
    assert "proxy failed due to a system or network I/O error" in captured.err
    assert "Traceback" not in captured.err
    assert "private-user-dir" not in captured.err
    assert "nonexistent-mcp-server" not in captured.err
    assert str(missing_bin) not in captured.err


def test_cli_proxy_forwards_secret_env_to_proxy_config(monkeypatch):
    captured_configs = []

    def fake_run_proxy(config, *, secret):
        captured_configs.append((config, secret))
        return 0

    monkeypatch.setenv("CUSTOM_PROXY_SECRET", "env-secret-value")
    monkeypatch.setattr("pyveil.cli.run_proxy", fake_run_proxy)

    exit_code = main(
        [
            "proxy",
            "--secret-env",
            "CUSTOM_PROXY_SECRET",
            "--",
            sys.executable,
            "-c",
            "pass",
        ]
    )

    assert exit_code == 0
    assert len(captured_configs) == 1
    config, secret = captured_configs[0]
    assert secret == "env-secret-value"
    assert config.secret_env == "CUSTOM_PROXY_SECRET"

