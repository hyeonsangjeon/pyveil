"""Command line interface for pyveil."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Iterable

from . import __version__
from .audit import AuditLogger, build_audit_event
from .core import Veil
from .exceptions import BlockedSensitiveData
from .file_run import FileRunError, init_run_config, run_file
from .findings import RedactionResult
from .hooks import (
    HOOK_CLIENTS,
    HOOK_MODES,
    HOOK_RENDER_TARGETS,
    HookConfig,
    render_hook_config,
    run_hook_stdin,
)
from .levels import Level
from .proxy import ProxyConfig, run_proxy
from .run_config import CONFIG_NAME, RunConfigError, load_run_config
from .utils import looks_like_json


def main(argv: Iterable[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="pyveil")
    parser.add_argument("--version", action="version", version="%(prog)s " + __version__)
    subcommands = parser.add_subparsers(dest="command", required=True)

    redact = subcommands.add_parser("redact", help="Redact text from a file or stdin")
    redact.add_argument("path", nargs="?", help="Input file. Use '-' or omit for stdin.")
    redact.add_argument("--channel", default="prompt.input")
    redact.add_argument("--level", choices=["low", "high"], default="high")
    redact.add_argument("--secret", help="HMAC secret. Defaults to PYVEIL_SECRET.")
    redact.add_argument("--secret-env", default="PYVEIL_SECRET", help="Environment variable for secret.")
    redact.add_argument("--format", choices=["text", "json"], default="text")
    redact.add_argument(
        "--scope", default=None, help="Placeholder scope. Defaults to PYVEIL_SCOPE or 'default'."
    )
    redact.add_argument(
        "--rulepack",
        action="append",
        default=[],
        help="Optional detector rulepack to enable (repeatable, e.g. --rulepack kr).",
    )
    redact.add_argument(
        "--audit-log",
        default=None,
        help="Write raw-free JSONL audit events to a file path or 'stderr'.",
    )

    scan = subcommands.add_parser("scan", help="Scan text and emit findings as JSON")
    scan.add_argument("path", nargs="?", help="Input file. Use '-' or omit for stdin.")
    scan.add_argument("--channel", default="prompt.input")
    scan.add_argument("--secret", help="HMAC secret. Defaults to PYVEIL_SECRET.")
    scan.add_argument("--secret-env", default="PYVEIL_SECRET", help="Environment variable for secret.")
    scan.add_argument("--format", choices=["json"], default="json")
    scan.add_argument(
        "--scope", default=None, help="Placeholder scope. Defaults to PYVEIL_SCOPE or 'default'."
    )
    scan.add_argument(
        "--rulepack",
        action="append",
        default=[],
        help="Optional detector rulepack to enable (repeatable, e.g. --rulepack kr).",
    )
    scan.add_argument(
        "--audit-log",
        default=None,
        help="Write raw-free JSONL audit events to a file path or 'stderr'.",
    )

    proxy = subcommands.add_parser(
        "proxy",
        help="Run a local zero-dependency MCP stdio or HTTP/SSE masking proxy",
    )
    proxy.add_argument("--transport", choices=["stdio", "http"], default="stdio")
    proxy.add_argument(
        "--listen",
        default="127.0.0.1:8787",
        help="Listen host:port for HTTP transport (default: 127.0.0.1:8787).",
    )
    proxy.add_argument(
        "--upstream",
        default=None,
        help="Upstream HTTP/HTTPS MCP server base URL (required for --transport http).",
    )
    proxy.add_argument("--level", choices=["low", "high"], default="high")
    proxy.add_argument("--secret", help="HMAC secret. Defaults to PYVEIL_SECRET.")
    proxy.add_argument("--secret-env", default="PYVEIL_SECRET", help="Environment variable for secret.")
    proxy.add_argument(
        "--scope", default=None, help="Placeholder scope. Defaults to PYVEIL_SCOPE or 'mcp-proxy'."
    )
    proxy.add_argument(
        "--rulepack",
        action="append",
        default=[],
        help="Optional detector rulepack to enable (repeatable, e.g. --rulepack kr).",
    )
    proxy.add_argument(
        "--on-block",
        choices=["error", "redact"],
        default="error",
        help="Action when tool.call.arguments blocks credentials (default: error).",
    )
    proxy.add_argument(
        "--no-redact-requests",
        action="store_true",
        help="Disable redaction of client-to-upstream MCP requests.",
    )
    proxy.add_argument(
        "--no-redact-responses",
        action="store_true",
        help="Disable redaction of upstream-to-client MCP responses.",
    )
    proxy.add_argument(
        "--redact-stderr",
        action="store_true",
        help="Redact upstream subprocess stderr lines under log.record (stdio mode).",
    )
    proxy.add_argument(
        "--audit-log",
        default=None,
        help="Write raw-free JSONL audit events to a file path or 'stderr'.",
    )
    proxy.add_argument(
        "--timeout",
        type=float,
        default=30.0,
        help="Upstream HTTP request timeout in seconds (default: 30.0).",
    )
    proxy.add_argument(
        "upstream_command",
        nargs=argparse.REMAINDER,
        help="Upstream MCP server command after '--' (required for stdio mode).",
    )

    hook = subcommands.add_parser(
        "hook",
        help="Run coding-agent PreToolUse/PostToolUse hooks or print client config templates",
    )
    hook.add_argument(
        "action",
        choices=["pre-tool-use", "post-tool-use", "print-config"],
        help="Hook event to process from stdin, or print-config to emit setup templates.",
    )
    hook.add_argument(
        "--client",
        choices=list(HOOK_CLIENTS),
        default="auto",
        help="Coding-agent hook envelope format (default: auto).",
    )
    hook.add_argument(
        "--target",
        choices=list(HOOK_RENDER_TARGETS),
        default=None,
        help="Client template to print for 'print-config'.",
    )
    hook.add_argument(
        "--mode",
        choices=list(HOOK_MODES),
        default=None,
        help="Enforcement mode (default: block for pre-tool-use, redact for post-tool-use).",
    )
    hook.add_argument("--level", choices=["low", "high"], default="high")
    hook.add_argument("--secret", help="HMAC secret. Defaults to PYVEIL_SECRET.")
    hook.add_argument("--secret-env", default="PYVEIL_SECRET", help="Environment variable for secret.")
    hook.add_argument(
        "--scope", default=None, help="Placeholder scope. Defaults to PYVEIL_SCOPE or 'agent-hook'."
    )
    hook.add_argument(
        "--rulepack",
        action="append",
        default=[],
        help="Optional detector rulepack to enable (repeatable, e.g. --rulepack kr).",
    )
    hook.add_argument(
        "--no-protect-env-paths",
        action="store_true",
        help="Disable heuristic sensitive file-path blocking (.env, *.pem, *.key) on pre-tool-use.",
    )
    hook.add_argument(
        "--audit-log",
        default=None,
        help="Write raw-free JSONL audit events to a file path or 'stderr'.",
    )

    init = subcommands.add_parser("init", help="Create an executable pyveil.json without overwriting files")
    init.add_argument("path", nargs="?", default=CONFIG_NAME)
    source = init.add_mutually_exclusive_group()
    source.add_argument("--input", help="Input file, relative to the config directory")
    source.add_argument("--example", action="store_true", help="Create a labeled synthetic input file")
    init.add_argument("--input-format", choices=["text", "json"], help="Default: json for .json, text otherwise")
    init.add_argument("--secret-env", help="Use this environment variable instead of creating a private local key")

    test_config = subcommands.add_parser("test-config", help="Strictly validate pyveil.json; do not run")
    test_config.add_argument("path", nargs="?", default=CONFIG_NAME)

    run = subcommands.add_parser("run", help="Redact the configured input file and persist output plus receipt")
    run.add_argument("path", nargs="?", default=CONFIG_NAME)
    run.add_argument("--format", choices=["text", "json"], default="text", help="Format of output locations, not the redacted payload")

    demo = subcommands.add_parser("demo", help="Run a synthetic before/after redaction demo")
    demo.add_argument("--format", choices=["text", "json"], default="text")

    replay = subcommands.add_parser(
        "replay",
        help="Verify six agent privacy boundaries with synthetic offline cases",
    )
    replay.add_argument("--format", choices=["json", "markdown"], default="json")

    args = parser.parse_args(list(argv) if argv is not None else None)
    if args.command in {"init", "test-config", "run"}:
        return _configured_command(args)
    if args.command == "demo":
        return _demo(args.format)
    if args.command == "replay":
        return _privacy_replay(args.format)
    if args.command == "proxy":
        return _proxy_command(args)
    if args.command == "hook":
        return _hook_command(args)

    secret = _resolve_cli_secret(args.secret, args.secret_env)
    if secret is None:
        print(
            f"secret is required; pass --secret or set {args.secret_env}",
            file=sys.stderr,
        )
        return 2
    scope = _resolve_cli_scope(args.scope)
    started = time.perf_counter()
    try:
        text = _read_text(args.path)
        veil = Veil(
            secret=secret,
            level=Level.HIGH if getattr(args, "level", "high") == "high" else Level.LOW,
            scope=scope,
            rulepacks=tuple(args.rulepack),
        )
        result, structured = _redact_input(veil, text, channel=args.channel)
    except BlockedSensitiveData as exc:
        try:
            _emit_cli_audit(
                args.audit_log,
                event=f"cli.{args.command}",
                channel=exc.channel,
                action="blocked",
                findings=exc.findings,
                started=started,
                scope=scope,
                reason="policy_blocked",
            )
        except OSError:
            print("cannot write audit log; check path and permissions", file=sys.stderr)
            return 1
        print(exc.summary(), file=sys.stderr)
        return 2
    except (OSError, UnicodeError):
        print("cannot read input as UTF-8; check the file and permissions", file=sys.stderr)
        return 1
    except (ValueError, RecursionError) as exc:
        if "unknown rulepack" in str(exc):
            print(str(exc), file=sys.stderr)
        else:
            print("redaction failed; check input size, nesting, and secret settings", file=sys.stderr)
        return 2

    if args.command == "redact" and structured and args.format == "text":
        print("structured JSON input requires --format json", file=sys.stderr)
        return 2

    try:
        _emit_cli_audit(
            args.audit_log,
            event=f"cli.{args.command}",
            channel=args.channel,
            action="redacted" if result.findings else "pass",
            findings=result.findings,
            started=started,
            scope=scope,
        )
    except OSError:
        print("cannot write audit log; check path and permissions", file=sys.stderr)
        return 1

    if args.command == "scan":
        print(_findings_json(result))
        return 0
    if args.format == "json":
        print(_result_json(result))
    else:
        output = _text_output(result, structured=structured)
        print(output, end="" if output.endswith("\n") else "\n")
    return 0


def _proxy_command(args: argparse.Namespace) -> int:
    secret = _resolve_cli_secret(args.secret, args.secret_env)
    if secret is None:
        print(
            f"secret is required; pass --secret or set {args.secret_env}",
            file=sys.stderr,
        )
        return 2
    upstream_cmd = list(args.upstream_command)
    if upstream_cmd and upstream_cmd[0] == "--":
        upstream_cmd = upstream_cmd[1:]
    if args.transport == "stdio" and not upstream_cmd:
        print(
            "upstream command is required for stdio proxy; pass '-- <command> [args...]'",
            file=sys.stderr,
        )
        return 2
    if args.transport == "http" and not args.upstream:
        print("--upstream URL is required for HTTP proxy", file=sys.stderr)
        return 2

    scope = args.scope or os.environ.get("PYVEIL_SCOPE") or "mcp-proxy"
    try:
        config = ProxyConfig(
            transport=args.transport,
            command=tuple(upstream_cmd),
            listen=args.listen,
            upstream=args.upstream,
            level=Level.HIGH if args.level == "high" else Level.LOW,
            scope=scope,
            rulepacks=tuple(args.rulepack),
            on_block=args.on_block,
            redact_requests=not args.no_redact_requests,
            redact_responses=not args.no_redact_responses,
            redact_stderr=args.redact_stderr,
            audit_log=args.audit_log,
            timeout=args.timeout,
            secret_env=args.secret_env,
        )
        return run_proxy(config, secret=secret)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except OSError:
        print(
            "proxy failed due to a system or network I/O error; check command, bind address, and permissions",
            file=sys.stderr,
        )
        return 1


def _hook_command(args: argparse.Namespace) -> int:
    if args.action == "print-config":
        target = args.target or (args.client if args.client != "auto" else None)
        if not target:
            print(
                "target is required for print-config; pass --target claude-code|copilot-cli|codex",
                file=sys.stderr,
            )
            return 2
        try:
            rendered = render_hook_config(
                target,
                rulepacks=tuple(args.rulepack),
                audit_log=args.audit_log,
            )
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        print(rendered, end="" if rendered.endswith("\n") else "\n")
        return 0

    secret = _resolve_cli_secret(args.secret, args.secret_env)
    if secret is None:
        print(
            f"secret is required; pass --secret or set {args.secret_env}",
            file=sys.stderr,
        )
        return 2
    scope = args.scope or os.environ.get("PYVEIL_SCOPE") or "agent-hook"
    default_mode = "block" if args.action == "pre-tool-use" else "redact"
    try:
        config = HookConfig(
            event=args.action,
            client=args.client,
            mode=args.mode or default_mode,
            level=Level.HIGH if args.level == "high" else Level.LOW,
            scope=scope,
            rulepacks=tuple(args.rulepack),
            protect_env_paths=not args.no_protect_env_paths,
            audit_log=args.audit_log,
        )
        stdin_text = sys.stdin.read()
        output, exit_code = run_hook_stdin(config, secret=secret, stdin_text=stdin_text)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except OSError:
        print("hook I/O failed; check stdin and audit log permissions", file=sys.stderr)
        return 1

    if exit_code != 0:
        print(output, file=sys.stderr)
    else:
        print(output)
    return exit_code


def _emit_cli_audit(
    destination: str | None,
    *,
    event: str,
    channel: str,
    action: str,
    findings: tuple[object, ...] | list[object] = (),
    started: float,
    scope: str,
    reason: str | None = None,
) -> None:
    if destination is None:
        return
    from .findings import Finding

    typed_findings = tuple(item for item in findings if isinstance(item, Finding))
    elapsed_ms = (time.perf_counter() - started) * 1000.0
    record = build_audit_event(
        event=event,
        direction="local",
        channel=channel,
        action=action,
        findings=typed_findings,
        latency_ms=elapsed_ms,
        scope=scope,
        reason=reason,
    )
    with AuditLogger(destination) as logger:
        logger.emit(record)


def _configured_command(args: argparse.Namespace) -> int:
    try:
        path = Path(args.path)
        if args.command == "init":
            init_run_config(
                path,
                input_path=args.input,
                input_format=args.input_format,
                example=args.example,
                secret_env=args.secret_env,
            )
            print("Created " + str(path) + "; keep the private key out of version control.")
            print("Run: pyveil run " + str(path))
        elif args.command == "test-config":
            load_run_config(path)
            print("ok: executable JSON config; input and secret are checked by 'pyveil run'")
        else:
            completed = run_file(path)
            locations = {"status": "completed", "output": str(completed.output), "receipt": str(completed.receipt)}
            if args.format == "json":
                print(json.dumps(locations, sort_keys=True))
            else:
                print("Output: " + locations["output"])
                print("Receipt: " + locations["receipt"])
                print("Local redaction completed; no provider was called.")
    except BlockedSensitiveData as exc:
        print(exc.summary(), file=sys.stderr)
        return 2
    except RunConfigError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except FileRunError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    except OSError:
        print("filesystem operation failed; check permissions and remove incomplete run files", file=sys.stderr)
        return 1
    return 0


def _read_text(path: str | None) -> str:
    if path and path != "-":
        return Path(path).read_text(encoding="utf-8")
    return sys.stdin.read()


def _resolve_cli_secret(secret: str | None, env_name: str = "PYVEIL_SECRET") -> str | None:
    return secret or os.environ.get(env_name)


def _resolve_cli_scope(scope: str | None) -> str:
    return scope or os.environ.get("PYVEIL_SCOPE") or "default"


def _redact_input(veil: Veil, text: str, channel: str) -> tuple[RedactionResult, bool]:
    if looks_like_json(text):
        try:
            return veil.redact_data(json.loads(text), channel=channel), True
        except json.JSONDecodeError:
            pass
    return veil.redact_text(text, channel=channel), False


def _text_output(result: RedactionResult, structured: bool) -> str:
    if structured:
        return json.dumps(result.data, ensure_ascii=False, separators=(",", ":"))
    return result.text


def _findings_json(result: RedactionResult) -> str:
    payload = {
        "findings": [
            {
                "type": finding.type,
                "detector": finding.detector,
                "rule_id": finding.rule_id,
                "start": finding.start,
                "end": finding.end,
                "path": finding.path,
                "placeholder": finding.placeholder,
                "fingerprint": finding.fingerprint,
            }
            for finding in result.findings
        ],
        "stats": {
            "total_findings": result.stats.total_findings,
            "counts_by_type": result.stats.counts_by_type,
        },
    }
    return json.dumps(payload, ensure_ascii=False, sort_keys=True)


def _result_json(result: RedactionResult) -> str:
    payload = {
        "data": result.data,
        "stats": {
            "total_findings": result.stats.total_findings,
            "counts_by_type": result.stats.counts_by_type,
        },
    }
    return json.dumps(payload, ensure_ascii=False, sort_keys=True)


def _demo(output_format: str) -> int:
    text = (
        "Email alice@example.com, call 010-1234-5678, and use API key "
        "sk-proj-DEMO_ONLY_000000000000000000."
    )
    veil = Veil.high(secret=b"pyveil-demo-only", scope="synthetic-demo")
    result = veil.redact_text(text, channel="prompt.input")
    if output_format == "json":
        payload = {
            "before": text,
            "after": result.text,
            "counts_by_type": result.stats.counts_by_type,
        }
        print(json.dumps(payload, ensure_ascii=False, sort_keys=True))
    else:
        print("before: " + text)
        print("after:  " + result.text)
        print("found:  " + ", ".join(sorted(result.stats.counts_by_type)))
    return 0


def _privacy_replay(output_format: str) -> int:
    from .privacy_replay import replay_output

    rendered, exit_code = replay_output(output_format)
    print(rendered)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
