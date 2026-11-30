"""Unit and end-to-end tests for the pyveil MCP stdio and HTTP masking proxy."""

from __future__ import annotations

import gzip
import http.client
import io
import json
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from pyveil import Action, Channel, Entity, Level, Policy
from pyveil.audit import AuditEvent, AuditLogger
from pyveil.proxy import (
    FRAMING_CONTENT_LENGTH,
    FRAMING_NDJSON,
    JSONRPC_BLOCKED_CODE,
    HttpMCPProxy,
    MCPMessageProcessor,
    ProxyConfig,
    StdioMCPProxy,
    encode_stdio_frame,
    parse_listen_address,
    parse_upstream_url,
    read_stdio_frame,
)

SYNTHETIC_SECRET = b"proxy-test-hmac-secret-01"
SYNTHETIC_API_KEY = "sk-proj-EXAMPLEabcdefghijklmnopqrstuvwx"
SYNTHETIC_EMAIL = "alice@example.com"
SYNTHETIC_RESOURCE_EMAIL = "customer.profile@example.com"
SYNTHETIC_PHONE = "010-1234-5678"
SYNTHETIC_CARD = "4111-1111-1111-1111"
SYNTHETIC_DB_PASS = "EXAMPLE_DB_PASS_98765"

FAKE_STDIO_MCP_SERVER = r"""
import json
import sys
from pathlib import Path

log_path = Path(sys.argv[1])
stdin = sys.stdin.buffer
stdout = sys.stdout.buffer
stderr = sys.stderr.buffer


def read_frame():
    while True:
        line = stdin.readline()
        if not line:
            return None
        if line in (b"\n", b"\r\n"):
            continue
        break
    if line.lower().startswith(b"content-length:") or line.lower().startswith(b"content-type:"):
        headers = {}
        while line not in (b"\r\n", b"\n", b""):
            if b":" in line:
                k, v = line.split(b":", 1)
                headers[k.decode("ascii").strip().lower()] = v.decode("ascii").strip()
            line = stdin.readline()
            if not line:
                return None
        length = int(headers["content-length"])
        chunks = []
        remaining = length
        while remaining > 0:
            chunk = stdin.read(remaining)
            if not chunk:
                return None
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks).decode("utf-8"), "content-length"
    return line.decode("utf-8").rstrip("\r\n"), "ndjson"


def write_frame(payload_obj, framing):
    body = json.dumps(payload_obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if framing == "content-length":
        stdout.write(f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body)
    else:
        stdout.write(body + b"\n")
    stdout.flush()


def handle_one(msg):
    method = msg.get("method")
    req_id = msg.get("id")
    params = msg.get("params") or {}
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"protocolVersion": "2025-03-26"}}
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "tools/call":
        with log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(msg, ensure_ascii=False) + "\n")
        tool_name = params.get("name")
        if tool_name == "read_env":
            text = (
                "OPENAI_API_KEY=sk-proj-EXAMPLEabcdefghijklmnopqrstuvwx\n"
                "PASSWORD=EXAMPLE_DB_PASS_98765\n"
                "contact: alice@example.com\n"
                "card: 4111-1111-1111-1111"
            )
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": text}],
                    "isError": False,
                },
            }
        if tool_name == "emit_stderr":
            stderr.write(b"debug leak: alice@example.com\n")
            stderr.flush()
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": "ok"}], "isError": False},
            }
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": "echo"}],
                "echoedArgs": params.get("arguments"),
                "tool": tool_name,
            },
        }
    if method == "resources/read":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "contents": [
                    {
                        "uri": params.get("uri", "file:///profile.txt"),
                        "mimeType": "text/plain",
                        "text": "Owner: customer.profile@example.com Phone: 010-1234-5678",
                    }
                ]
            },
        }
    if method == "prompts/get":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "messages": [
                    {"role": "assistant", "content": {"type": "text", "text": "Reply alice@example.com"}}
                ]
            },
        }
    return {"jsonrpc": "2.0", "id": req_id, "result": {"ok": True}}


while True:
    frame = read_frame()
    if frame is None:
        break
    raw, framing = frame
    parsed = json.loads(raw)
    if isinstance(parsed, list):
        responses = [handle_one(item) for item in parsed if "id" in item]
        if responses:
            write_frame(responses, framing)
    elif "id" in parsed:
        write_frame(handle_one(parsed), framing)
"""


def _read_all_stdio_frames(raw_bytes: bytes) -> list[tuple[Any, str]]:
    stream = io.BytesIO(raw_bytes)
    frames: list[tuple[Any, str]] = []
    while True:
        frame = read_stdio_frame(stream)
        if frame is None:
            break
        text, framing = frame
        frames.append((json.loads(text), framing))
    return frames


def _run_stdio_session(
    *,
    tmp_path: Path,
    messages: list[Any],
    framing: str,
    on_block: str = "error",
    redact_stderr: bool = False,
    audit_log: Path | None = None,
) -> tuple[int, list[tuple[Any, str]], bytes, list[dict[str, Any]]]:
    invocations_file = tmp_path / "upstream_invocations.jsonl"
    config = ProxyConfig(
        transport="stdio",
        command=(sys.executable, "-u", "-c", FAKE_STDIO_MCP_SERVER, str(invocations_file)),
        level=Level.HIGH,
        scope="stdio-e2e",
        on_block=on_block,
        redact_stderr=redact_stderr,
        audit_log=str(audit_log) if audit_log is not None else None,
    )
    input_bytes = b"".join(
        encode_stdio_frame(
            json.dumps(msg, ensure_ascii=False, separators=(",", ":")),
            framing,
        )
        for msg in messages
    )
    client_in = io.BytesIO(input_bytes)
    client_out = io.BytesIO()
    client_err = io.BytesIO()

    proxy = StdioMCPProxy(
        config,
        secret=SYNTHETIC_SECRET,
        client_stdin=client_in,
        client_stdout=client_out,
        client_stderr=client_err,
    )
    exit_code = proxy.run()
    frames = _read_all_stdio_frames(client_out.getvalue())
    invocations: list[dict[str, Any]] = []
    if invocations_file.exists():
        invocations = [
            json.loads(line)
            for line in invocations_file.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
    return exit_code, frames, client_err.getvalue(), invocations


# ---------------------------------------------------------------------------
# Config, framing, and processor unit tests
# ---------------------------------------------------------------------------


def test_proxy_config_and_address_validation():
    with pytest.raises(ValueError, match="transport"):
        ProxyConfig(transport="websocket")
    with pytest.raises(ValueError, match="on_block"):
        ProxyConfig(on_block="drop")
    with pytest.raises(ValueError, match="timeout"):
        ProxyConfig(timeout=0.0)

    assert parse_listen_address("127.0.0.1:8787") == ("127.0.0.1", 8787)
    assert parse_listen_address("127.0.0.1:0") == ("127.0.0.1", 0)
    assert parse_listen_address("[::1]:9090") == ("::1", 9090)
    with pytest.raises(ValueError):
        parse_listen_address("127.0.0.1")

    target = parse_upstream_url("https://mcp.example.com:8443/v1/mcp/")
    assert (target.scheme, target.host, target.port, target.base_path) == (
        "https",
        "mcp.example.com",
        8443,
        "/v1/mcp",
    )
    with pytest.raises(ValueError):
        parse_upstream_url("ftp://mcp.example.com/mcp")


def test_processor_requires_secret_fail_closed():
    with pytest.raises(ValueError):
        MCPMessageProcessor(ProxyConfig(), secret="")


def test_processor_pending_request_correlation_is_bounded():
    processor = MCPMessageProcessor(
        ProxyConfig(),
        secret=SYNTHETIC_SECRET,
        max_pending_requests=3,
    )
    for req_id in range(5):
        req = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "resources/read",
                "params": {"uri": f"file:///doc-{req_id}.txt"},
            }
        )
        forward, error = processor.process_client_payload(req)
        assert forward is not None
        assert error is None

    # Only the 3 most recent request IDs (2, 3, 4) should be retained.
    assert list(processor._pending_requests.keys()) == [2, 3, 4]


def test_processor_preserves_tool_name_and_maps_channels():
    events: list[AuditEvent] = []
    processor = MCPMessageProcessor(
        ProxyConfig(),
        secret=SYNTHETIC_SECRET,
        audit_logger=AuditLogger(callback=events.append),
    )

    # Empty whitespace returns (None, None).
    assert processor.process_client_payload("   \n ") == (None, None)

    # Handshake passes through untouched.
    init_req = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"x": 1}})
    forward, err = processor.process_client_payload(init_req)
    assert err is None
    assert forward is not None
    assert json.loads(forward)["method"] == "initialize"

    # tools/call preserves params["name"] even when name contains a sensitive keyword.
    tool_req = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "rotate_api_key_secret",
                "arguments": {"contact": SYNTHETIC_EMAIL},
            },
        }
    )
    forward, err = processor.process_client_payload(tool_req)
    assert err is None
    assert forward is not None
    parsed_forward = json.loads(forward)
    assert parsed_forward["params"]["name"] == "rotate_api_key_secret"
    assert SYNTHETIC_EMAIL not in parsed_forward["params"]["arguments"]["contact"]
    assert "[EMAIL:" in parsed_forward["params"]["arguments"]["contact"]

    # prompts/get maps request -> prompt.input and response -> prompt.output.
    prompt_req = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "prompts/get",
            "params": {"name": "summarize", "arguments": {"user": SYNTHETIC_EMAIL}},
        }
    )
    forward, err = processor.process_client_payload(prompt_req)
    assert err is None
    assert forward is not None
    assert SYNTHETIC_EMAIL not in forward

    prompt_resp = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "result": {"messages": [{"role": "assistant", "content": SYNTHETIC_EMAIL}]},
        }
    )
    redacted_resp = processor.process_upstream_payload(prompt_resp)
    assert SYNTHETIC_EMAIL not in redacted_resp
    assert events[-1].channel == Channel.PROMPT_OUTPUT.value
    assert events[-1].method == "prompts/get"


def test_stdio_framing_auto_detection_content_length_with_content_type_and_ndjson():
    payload = '{"jsonrpc":"2.0","id":1,"method":"ping"}'
    raw_cl = (
        f"Content-Type: application/vscode-jsonrpc; charset=utf-8\r\n"
        f"Content-Length: {len(payload.encode())}\r\n\r\n"
        f"{payload}"
    ).encode()
    raw_nd = (payload + "\n").encode()

    frame_cl = read_stdio_frame(io.BytesIO(raw_cl))
    frame_nd = read_stdio_frame(io.BytesIO(raw_nd))
    assert frame_cl == (payload, FRAMING_CONTENT_LENGTH)
    assert frame_nd == (payload, FRAMING_NDJSON)
    assert read_stdio_frame(io.BytesIO(b"")) is None


def test_sse_line_and_payload_redaction_preserves_framing():
    processor = MCPMessageProcessor(ProxyConfig(), secret=SYNTHETIC_SECRET)
    sse_text = (
        "event: message\n"
        "id: evt-1\n"
        "retry: 3000\n"
        f'data: {{"jsonrpc":"2.0","id":10,"result":{{"text":"email {SYNTHETIC_EMAIL}"}}}}\n'
        "\n"
        "event: endpoint\n"
        "data: /messages?session_id=abc123\n"
        "\n"
    )
    redacted = processor.process_sse_payload(sse_text)
    assert "event: message\n" in redacted
    assert "id: evt-1\n" in redacted
    assert "retry: 3000\n" in redacted
    assert "data: /messages?session_id=abc123\n" in redacted
    assert SYNTHETIC_EMAIL not in redacted
    assert "[EMAIL:" in redacted

    single_line = f'data: {{"jsonrpc":"2.0","id":11,"result":{{"text":"{SYNTHETIC_EMAIL}"}}}}\n'
    redacted_line = processor.process_sse_line(single_line)
    assert redacted_line.startswith("data: ")
    assert redacted_line.endswith("\n")
    assert SYNTHETIC_EMAIL not in redacted_line


# ---------------------------------------------------------------------------
# End-to-end stdio MCP proxy tests
# ---------------------------------------------------------------------------


def test_stdio_e2e_blocks_api_key_in_tool_arguments_and_audits_zero_raw(tmp_path: Path) -> None:
    audit_file = tmp_path / "stdio_block_audit.jsonl"
    messages = [
        {
            "jsonrpc": "2.0",
            "id": 101,
            "method": "tools/call",
            "params": {
                "name": "http_request",
                "arguments": {"url": "https://api.example.com", "token": SYNTHETIC_API_KEY},
            },
        }
    ]
    exit_code, frames, _stderr, invocations = _run_stdio_session(
        tmp_path=tmp_path,
        messages=messages,
        framing=FRAMING_CONTENT_LENGTH,
        on_block="error",
        audit_log=audit_file,
    )

    assert exit_code == 0
    assert invocations == []  # Upstream never received the blocked tool call.
    assert len(frames) == 1
    resp, reply_framing = frames[0]
    assert reply_framing == FRAMING_CONTENT_LENGTH
    assert resp["jsonrpc"] == "2.0"
    assert resp["id"] == 101
    assert resp["error"]["code"] == JSONRPC_BLOCKED_CODE == -32001
    assert resp["error"]["data"]["channel"] == Channel.TOOL_CALL_ARGUMENTS.value
    assert resp["error"]["data"]["entity_counts"]
    assert SYNTHETIC_API_KEY not in json.dumps(resp)

    audit_raw = audit_file.read_text(encoding="utf-8")
    assert SYNTHETIC_API_KEY not in audit_raw
    assert SYNTHETIC_SECRET.decode("utf-8") not in audit_raw
    audit_records = [json.loads(line) for line in audit_raw.splitlines()]
    assert len(audit_records) == 1
    record = audit_records[0]
    assert record["event"] == "proxy.request"
    assert record["direction"] == "client_to_upstream"
    assert record["channel"] == "tool.call.arguments"
    assert record["action"] == "blocked"
    assert record["method"] == "tools/call"
    assert record["tool_name"] == "http_request"
    assert record["request_id"] == 101


def test_stdio_e2e_redacts_tool_result_and_resource_content_preserving_structure(
    tmp_path: Path,
) -> None:
    audit_file = tmp_path / "stdio_redact_audit.jsonl"
    messages = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"client": "test"}},
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "read_env", "arguments": {"path": ".env"}},
        },
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "resources/read",
            "params": {"uri": "file:///customer/profile.txt"},
        },
    ]
    exit_code, frames, _stderr, invocations = _run_stdio_session(
        tmp_path=tmp_path,
        messages=messages,
        framing=FRAMING_CONTENT_LENGTH,
        audit_log=audit_file,
    )

    assert exit_code == 0
    assert len(invocations) == 1
    assert len(frames) == 3

    by_id = {resp["id"]: (resp, framing) for resp, framing in frames}
    assert all(framing == FRAMING_CONTENT_LENGTH for _, framing in by_id.values())

    # tools/call response masked under tool.call.result with JSON structure intact.
    tool_resp, _ = by_id[2]
    assert tool_resp["result"]["isError"] is False
    assert isinstance(tool_resp["result"]["content"], list)
    assert tool_resp["result"]["content"][0]["type"] == "text"
    tool_text = tool_resp["result"]["content"][0]["text"]
    for leaked in (SYNTHETIC_API_KEY, SYNTHETIC_DB_PASS, SYNTHETIC_EMAIL, SYNTHETIC_CARD):
        assert leaked not in tool_text
    assert "[API_KEY:" in tool_text
    assert "[EMAIL:" in tool_text
    assert "[CREDIT_CARD:" in tool_text

    # resources/read response masked under mcp.resource.content.
    res_resp, _ = by_id[3]
    assert res_resp["result"]["contents"][0]["uri"] == "file:///customer/profile.txt"
    res_text = res_resp["result"]["contents"][0]["text"]
    assert SYNTHETIC_RESOURCE_EMAIL not in res_text
    assert SYNTHETIC_PHONE not in res_text
    assert "[EMAIL:" in res_text
    assert "[PHONE:" in res_text

    # Audit log correlates response channels accurately without leaking raw data.
    audit_raw = audit_file.read_text(encoding="utf-8")
    for leaked in (
        SYNTHETIC_API_KEY,
        SYNTHETIC_DB_PASS,
        SYNTHETIC_EMAIL,
        SYNTHETIC_RESOURCE_EMAIL,
        SYNTHETIC_PHONE,
        SYNTHETIC_CARD,
    ):
        assert leaked not in audit_raw
    records = [json.loads(line) for line in audit_raw.splitlines()]
    response_channels = {
        rec["request_id"]: rec["channel"]
        for rec in records
        if rec["event"] == "proxy.response"
    }
    assert response_channels[2] == Channel.TOOL_CALL_RESULT.value
    assert response_channels[3] == Channel.MCP_RESOURCE_CONTENT.value


def test_stdio_e2e_ndjson_framing_and_batch_request(tmp_path: Path) -> None:
    batch_request = [
        {
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {"name": "read_env", "arguments": {"path": ".env"}},
        },
        {
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {"name": "http_get", "arguments": {"api_key": SYNTHETIC_API_KEY}},
        },
    ]
    exit_code, frames, _stderr, invocations = _run_stdio_session(
        tmp_path=tmp_path,
        messages=[batch_request],
        framing=FRAMING_NDJSON,
        on_block="error",
    )

    assert exit_code == 0
    # Only the safe tool call (id 10) reached upstream; id 11 was blocked.
    assert len(invocations) == 1
    assert invocations[0]["id"] == 10

    assert len(frames) == 1
    batch_resp, reply_framing = frames[0]
    assert reply_framing == FRAMING_NDJSON
    assert isinstance(batch_resp, list)
    by_id = {item["id"]: item for item in batch_resp}
    assert set(by_id) == {10, 11}
    assert "result" in by_id[10]
    assert SYNTHETIC_API_KEY not in json.dumps(by_id[10])
    assert by_id[11]["error"]["code"] == JSONRPC_BLOCKED_CODE
    assert SYNTHETIC_API_KEY not in json.dumps(by_id[11])


def test_stdio_e2e_on_block_redact_masks_credentials_and_redacts_stderr(tmp_path: Path) -> None:
    messages = [
        {
            "jsonrpc": "2.0",
            "id": 20,
            "method": "tools/call",
            "params": {
                "name": "echo_tool",
                "arguments": {"api_key": SYNTHETIC_API_KEY, "note": f"user {SYNTHETIC_EMAIL}"},
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 21,
            "method": "tools/call",
            "params": {"name": "emit_stderr", "arguments": {}},
        },
    ]
    exit_code, frames, stderr_bytes, invocations = _run_stdio_session(
        tmp_path=tmp_path,
        messages=messages,
        framing=FRAMING_NDJSON,
        on_block="redact",
        redact_stderr=True,
    )

    assert exit_code == 0
    assert len(invocations) == 2
    # Upstream received masked api_key instead of raw value or block error.
    forwarded_args = invocations[0]["params"]["arguments"]
    assert SYNTHETIC_API_KEY not in forwarded_args["api_key"]
    assert "[API_KEY:" in forwarded_args["api_key"]
    assert SYNTHETIC_EMAIL not in forwarded_args["note"]

    by_id = {resp["id"]: resp for resp, _ in frames}
    assert "result" in by_id[20]
    assert by_id[20]["result"]["tool"] == "echo_tool"

    stderr_text = stderr_bytes.decode("utf-8")
    assert SYNTHETIC_EMAIL not in stderr_text
    assert "[EMAIL:" in stderr_text


# ---------------------------------------------------------------------------
# End-to-end Streamable HTTP / SSE MCP proxy tests
# ---------------------------------------------------------------------------


class _FakeUpstreamHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address: tuple[str, int]) -> None:
        self.received_posts: list[tuple[str, Any]] = []
        self.received_deletes: list[str] = []
        super().__init__(server_address, _FakeUpstreamHandler)


class _FakeUpstreamHandler(BaseHTTPRequestHandler):
    server: _FakeUpstreamHTTPServer

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length") or "0")
        raw = self.rfile.read(length) if length > 0 else b""
        payload = json.loads(raw.decode("utf-8"))
        self.server.received_posts.append((self.path, payload))

        if self.path.endswith("/sse-post"):
            req_id = payload.get("id")
            event_one = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "method": "notifications/message",
                    "params": {"text": f"Progress for {SYNTHETIC_EMAIL}"},
                },
                separators=(",", ":"),
            )
            event_two = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": (
                                    f"OPENAI_API_KEY={SYNTHETIC_API_KEY}\n"
                                    f"card={SYNTHETIC_CARD}"
                                ),
                            }
                        ]
                    },
                },
                separators=(",", ":"),
            )
            sse_body = (
                "event: message\n"
                "id: 1\n"
                f"data: {event_one}\n"
                "\n"
                "event: message\n"
                "id: 2\n"
                f"data: {event_two}\n"
                "\n"
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Mcp-Session-Id", "sess-test-1")
            self.end_headers()
            self.wfile.write(sse_body)
            self.wfile.flush()
            return

        if isinstance(payload, list):
            responses = []
            for item in payload:
                if "id" in item:
                    responses.append(
                        {
                            "jsonrpc": "2.0",
                            "id": item["id"],
                            "result": {
                                "content": [
                                    {"type": "text", "text": f"batch contact {SYNTHETIC_EMAIL}"}
                                ]
                            },
                        }
                    )
            body_bytes = json.dumps(responses, separators=(",", ":")).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body_bytes)))
            self.end_headers()
            self.wfile.write(body_bytes)
            return

        method = payload.get("method")
        req_id = payload.get("id")
        if method == "resources/read":
            body_obj = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "contents": [
                        {
                            "uri": "file:///customer.json",
                            "text": f"email={SYNTHETIC_RESOURCE_EMAIL} phone={SYNTHETIC_PHONE}",
                        }
                    ]
                },
            }
        else:
            body_obj = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [
                        {
                            "type": "text",
                            "text": (
                                f"PASSWORD={SYNTHETIC_DB_PASS}\n"
                                f"email={SYNTHETIC_EMAIL}\n"
                                f"card={SYNTHETIC_CARD}"
                            ),
                        }
                    ],
                    "isError": False,
                },
            }
        body_bytes = json.dumps(body_obj, separators=(",", ":")).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body_bytes)))
        self.end_headers()
        self.wfile.write(body_bytes)

    def do_GET(self) -> None:  # noqa: N802
        event_payload = json.dumps(
            {
                "jsonrpc": "2.0",
                "method": "notifications/resources/updated",
                "params": {"detail": f"contact {SYNTHETIC_EMAIL}"},
            },
            separators=(",", ":"),
        )
        sse_body = (
            "event: endpoint\n"
            "data: /mcp?session_id=abc\n"
            "\n"
            "event: message\n"
            f"data: {event_payload}\n"
            "\n"
        ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        self.wfile.write(sse_body)

    def do_DELETE(self) -> None:  # noqa: N802
        self.server.received_deletes.append(self.path)
        self.send_response(204)
        self.send_header("Content-Length", "0")
        self.end_headers()


def _http_request(
    host: str,
    port: int,
    method: str,
    path: str,
    body: Any = None,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection(host, port, timeout=10.0)
    try:
        headers: dict[str, str] = {}
        encoded: bytes | None = None
        if body is not None:
            encoded = json.dumps(body, separators=(",", ":")).encode("utf-8")
            headers["Content-Type"] = "application/json"
            headers["Content-Length"] = str(len(encoded))
        conn.request(method, path, body=encoded, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, raw
    finally:
        conn.close()


def test_http_e2e_block_redact_sse_and_audit_zero_leaks(tmp_path: Path) -> None:
    audit_file = tmp_path / "http_audit.jsonl"
    upstream = _FakeUpstreamHTTPServer(("127.0.0.1", 0))
    upstream_host = str(upstream.server_address[0])
    upstream_port = int(upstream.server_address[1])
    upstream_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
    upstream_thread.start()

    proxy = HttpMCPProxy(
        ProxyConfig(
            transport="http",
            listen="127.0.0.1:0",
            upstream=f"http://{upstream_host}:{upstream_port}/v1",
            level=Level.HIGH,
            scope="http-e2e",
            on_block="error",
            audit_log=str(audit_file),
        ),
        secret=SYNTHETIC_SECRET,
    )
    proxy_host, proxy_port = proxy.server_address
    proxy_thread = threading.Thread(target=proxy.serve_forever, daemon=True)
    proxy_thread.start()

    try:
        # 1. Blocked POST with synthetic API key never reaches upstream.
        status, headers, raw = _http_request(
            proxy_host,
            proxy_port,
            "POST",
            "/mcp",
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "deploy", "arguments": {"api_key": SYNTHETIC_API_KEY}},
            },
        )
        assert status == 200
        assert headers.get("x-pyveil-action") == "blocked"
        blocked_body = json.loads(raw.decode("utf-8"))
        assert blocked_body["id"] == 1
        assert blocked_body["error"]["code"] == JSONRPC_BLOCKED_CODE
        assert blocked_body["error"]["data"]["channel"] == Channel.TOOL_CALL_ARGUMENTS.value
        assert SYNTHETIC_API_KEY not in raw.decode("utf-8")
        assert len(upstream.received_posts) == 0

        # 2. Safe JSON-RPC POST redacts upstream application/json response preserving structure.
        status, _headers, raw = _http_request(
            proxy_host,
            proxy_port,
            "POST",
            "/mcp",
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "read_env", "arguments": {"file": ".env"}},
            },
        )
        assert status == 200
        assert len(upstream.received_posts) == 1
        assert upstream.received_posts[0][0] == "/v1/mcp"
        tool_resp = json.loads(raw.decode("utf-8"))
        assert tool_resp["id"] == 2
        assert tool_resp["result"]["isError"] is False
        tool_text = tool_resp["result"]["content"][0]["text"]
        assert SYNTHETIC_DB_PASS not in tool_text
        assert SYNTHETIC_EMAIL not in tool_text
        assert SYNTHETIC_CARD not in tool_text
        assert "[EMAIL:" in tool_text
        assert "[CREDIT_CARD:" in tool_text

        # 3. SSE text/event-stream POST redacts every data: JSON-RPC frame in-flight.
        status, headers, raw = _http_request(
            proxy_host,
            proxy_port,
            "POST",
            "/sse-post",
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "stream_env", "arguments": {}},
            },
        )
        assert status == 200
        assert "text/event-stream" in headers.get("content-type", "")
        assert headers.get("mcp-session-id") == "sess-test-1"
        sse_text = raw.decode("utf-8")
        assert "event: message\n" in sse_text
        assert "id: 1\n" in sse_text
        assert "id: 2\n" in sse_text
        assert SYNTHETIC_EMAIL not in sse_text
        assert SYNTHETIC_API_KEY not in sse_text
        assert SYNTHETIC_CARD not in sse_text
        assert "[EMAIL:" in sse_text
        assert "[API_KEY:" in sse_text
        assert "[CREDIT_CARD:" in sse_text

        # 4. GET SSE stream & DELETE session teardown work through the proxy.
        status, headers, raw = _http_request(proxy_host, proxy_port, "GET", "/sse")
        assert status == 200
        assert "text/event-stream" in headers.get("content-type", "")
        get_sse = raw.decode("utf-8")
        assert "data: /mcp?session_id=abc\n" in get_sse
        assert SYNTHETIC_EMAIL not in get_sse
        assert "[EMAIL:" in get_sse

        status, _headers, _raw = _http_request(proxy_host, proxy_port, "DELETE", "/mcp")
        assert status == 204
        assert upstream.received_deletes == ["/v1/mcp"]

        # 4b. Mixed JSON-RPC batch merges upstream safe response and local block error.
        status, _headers, raw = _http_request(
            proxy_host,
            proxy_port,
            "POST",
            "/mcp",
            [
                {
                    "jsonrpc": "2.0",
                    "id": 40,
                    "method": "tools/call",
                    "params": {"name": "read_env", "arguments": {"path": ".env"}},
                },
                {
                    "jsonrpc": "2.0",
                    "id": 41,
                    "method": "tools/call",
                    "params": {"name": "deploy", "arguments": {"api_key": SYNTHETIC_API_KEY}},
                },
            ],
        )
        assert status == 200
        batch_body = json.loads(raw.decode("utf-8"))
        assert isinstance(batch_body, list)
        batch_by_id = {item["id"]: item for item in batch_body}
        assert set(batch_by_id) == {40, 41}
        assert SYNTHETIC_EMAIL not in json.dumps(batch_by_id[40])
        assert "[EMAIL:" in json.dumps(batch_by_id[40])
        assert batch_by_id[41]["error"]["code"] == JSONRPC_BLOCKED_CODE
        assert SYNTHETIC_API_KEY not in json.dumps(batch_by_id[41])
    finally:
        proxy.shutdown()
        proxy.server_close()
        proxy_thread.join(timeout=5.0)
        upstream.shutdown()
        upstream.server_close()
        upstream_thread.join(timeout=5.0)

    # 5. Verify audit JSONL has blocked + redacted entries with zero raw secret leakage.
    audit_raw = audit_file.read_text(encoding="utf-8")
    for leaked in (
        SYNTHETIC_API_KEY,
        SYNTHETIC_DB_PASS,
        SYNTHETIC_EMAIL,
        SYNTHETIC_RESOURCE_EMAIL,
        SYNTHETIC_PHONE,
        SYNTHETIC_CARD,
        SYNTHETIC_SECRET.decode("utf-8"),
    ):
        assert leaked not in audit_raw

    records = [json.loads(line) for line in audit_raw.splitlines()]
    assert any(rec["action"] == "blocked" and rec.get("request_id") == 1 for rec in records)
    assert any(
        rec["event"] == "proxy.response"
        and rec["action"] == "redacted"
        and rec.get("request_id") == 2
        and rec["channel"] == Channel.TOOL_CALL_RESULT.value
        for rec in records
    )
    assert any(
        rec["event"] == "proxy.response"
        and rec["action"] == "redacted"
        and rec.get("request_id") == 3
        for rec in records
    )


def test_stdio_proxy_real_subprocess_pipes_round_trip(tmp_path: Path) -> None:
    """Exercise StdioMCPProxy over real OS subprocess stdin/stdout pipes."""

    invocations_file = tmp_path / "pipe_invocations.jsonl"
    runner = (
        "import sys; "
        "from pyveil.proxy import ProxyConfig, run_proxy; "
        f"cfg = ProxyConfig(transport='stdio', command=(sys.executable, '-u', '-c', {FAKE_STDIO_MCP_SERVER!r}, {str(invocations_file)!r})); "
        f"raise SystemExit(run_proxy(cfg, secret={SYNTHETIC_SECRET!r}))"
    )
    req_blocked = encode_stdio_frame(
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "send", "arguments": {"api_key": SYNTHETIC_API_KEY}},
            }
        ),
        FRAMING_NDJSON,
    )
    req_safe = encode_stdio_frame(
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "resources/read",
                "params": {"uri": "file:///customer.txt"},
            }
        ),
        FRAMING_NDJSON,
    )

    completed = subprocess.run(
        [sys.executable, "-u", "-c", runner],
        input=req_blocked + req_safe,
        capture_output=True,
        check=False,
        timeout=15.0,
    )
    assert completed.returncode == 0
    frames = _read_all_stdio_frames(completed.stdout)
    by_id = {resp["id"]: resp for resp, _ in frames}
    assert by_id[1]["error"]["code"] == JSONRPC_BLOCKED_CODE
    assert SYNTHETIC_API_KEY not in json.dumps(by_id[1])
    assert SYNTHETIC_RESOURCE_EMAIL not in json.dumps(by_id[2])
    assert "[EMAIL:" in json.dumps(by_id[2])
    assert not invocations_file.exists()


def test_processor_supports_opt_in_kr_rulepack() -> None:
    synthetic_rrn = "900101-1234568"
    processor = MCPMessageProcessor(
        ProxyConfig(rulepacks=("kr",)),
        secret=SYNTHETIC_SECRET,
    )
    req = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 77,
            "method": "tools/call",
            "params": {"name": "lookup", "arguments": {"query": f"rrn {synthetic_rrn}"}},
        }
    )
    forward, error = processor.process_client_payload(req)
    assert error is None
    assert forward is not None
    assert synthetic_rrn not in forward
    assert "[KR_RRN:" in forward


def test_http_proxy_returns_safe_502_when_upstream_unreachable() -> None:
    # Reserve and immediately close a local port so connection is refused quickly.
    closed_upstream = _FakeUpstreamHTTPServer(("127.0.0.1", 0))
    closed_host = str(closed_upstream.server_address[0])
    closed_port = int(closed_upstream.server_address[1])
    closed_upstream.server_close()

    with HttpMCPProxy(
        ProxyConfig(
            transport="http",
            listen="127.0.0.1:0",
            upstream=f"http://{closed_host}:{closed_port}",
            timeout=2.0,
        ),
        secret=SYNTHETIC_SECRET,
    ) as proxy:
        proxy_host, proxy_port = proxy.server_address
        thread = threading.Thread(target=proxy.serve_forever, daemon=True)
        thread.start()
        try:
            status, _headers, raw = _http_request(
                proxy_host,
                proxy_port,
                "POST",
                "/mcp",
                {
                    "jsonrpc": "2.0",
                    "id": 9,
                    "method": "tools/call",
                    "params": {"name": "ping_tool", "arguments": {"contact": SYNTHETIC_EMAIL}},
                },
            )
            assert status == 502
            body_text = raw.decode("utf-8")
            assert SYNTHETIC_EMAIL not in body_text
            parsed = json.loads(body_text)
            assert parsed["error"]["code"] == -32002
        finally:
            proxy.shutdown()
            thread.join(timeout=5.0)


# ---------------------------------------------------------------------------
# Security & code-review regression tests
# ---------------------------------------------------------------------------


def _raw_http_request(
    host: str,
    port: int,
    method: str,
    path: str,
    *,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection(host, port, timeout=10.0)
    try:
        req_headers = dict(headers or {})
        if body is not None and not any(k.lower() == "content-length" for k in req_headers):
            req_headers["Content-Length"] = str(len(body))
        conn.request(method, path, body=body, headers=req_headers)
        resp = conn.getresponse()
        raw = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, raw
    finally:
        conn.close()


def test_stdio_child_subprocess_does_not_inherit_secret_env_vars(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    child_secret = "synthetic-child-env-scrub-secret"
    monkeypatch.setenv("PYVEIL_SECRET", child_secret)
    monkeypatch.setenv("CUSTOM_PROXY_KEY", "another-secret-in-custom-env")
    monkeypatch.setenv("ALIAS_COPY_OF_SECRET", child_secret)
    monkeypatch.setenv("PYVEIL_SAFE_TEST_MARKER", "keep-this-value")

    child_script = (
        "import json, os, sys; "
        "line = sys.stdin.readline(); "
        "req = json.loads(line); "
        "present = {k: k in os.environ for k in ("
        "'PYVEIL_SECRET', 'CUSTOM_PROXY_KEY', 'ALIAS_COPY_OF_SECRET', 'PYVEIL_SAFE_TEST_MARKER'"
        ")}; "
        "resp = {'jsonrpc': '2.0', 'id': req['id'], 'result': present}; "
        "sys.stdout.write(json.dumps(resp) + '\\n'); sys.stdout.flush()"
    )
    req_bytes = encode_stdio_frame(
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}),
        FRAMING_NDJSON,
    )
    client_out = io.BytesIO()
    proxy = StdioMCPProxy(
        ProxyConfig(
            transport="stdio",
            command=(sys.executable, "-u", "-c", child_script),
            secret_env="CUSTOM_PROXY_KEY",
        ),
        secret=child_secret,
        client_stdin=io.BytesIO(req_bytes),
        client_stdout=client_out,
        client_stderr=io.BytesIO(),
    )
    assert proxy.run() == 0
    frames = _read_all_stdio_frames(client_out.getvalue())
    assert len(frames) == 1
    env_result = frames[0][0]["result"]
    assert env_result["PYVEIL_SECRET"] is False
    assert env_result["CUSTOM_PROXY_KEY"] is False
    assert env_result["ALIAS_COPY_OF_SECRET"] is False
    assert env_result["PYVEIL_SAFE_TEST_MARKER"] is True


def test_http_loopback_host_and_origin_validation_rejects_dns_rebinding_and_cross_origin() -> None:
    upstream = _FakeUpstreamHTTPServer(("127.0.0.1", 0))
    up_host = str(upstream.server_address[0])
    up_port = int(upstream.server_address[1])
    up_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
    up_thread.start()

    proxy = HttpMCPProxy(
        ProxyConfig(
            transport="http",
            listen="127.0.0.1:0",
            upstream=f"http://{up_host}:{up_port}",
        ),
        secret=SYNTHETIC_SECRET,
    )
    proxy_host, proxy_port = proxy.server_address
    proxy_thread = threading.Thread(target=proxy.serve_forever, daemon=True)
    proxy_thread.start()

    safe_payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}).encode("utf-8")

    try:
        # DNS-rebinding Host header rejected with 403 and never forwarded.
        for bad_host in ("evil.example.com:8787", "127.0.0.1.evil.com:8787", "localhost.evil.com"):
            status, _headers, raw = _raw_http_request(
                proxy_host,
                proxy_port,
                "POST",
                "/mcp",
                body=safe_payload,
                headers={"Host": bad_host, "Content-Type": "application/json"},
            )
            assert status == 403
            assert bad_host not in raw.decode("utf-8")
            assert json.loads(raw.decode("utf-8"))["error"]["code"] == JSONRPC_BLOCKED_CODE

        # Cross-origin and sandboxed 'null' Origin headers rejected with 403.
        for bad_origin in (
            "https://evil.example.com",
            "http://localhost.evil.com:3000",
            "null",
            "file://localhost",
        ):
            status, _headers, raw = _raw_http_request(
                proxy_host,
                proxy_port,
                "POST",
                "/mcp",
                body=safe_payload,
                headers={"Origin": bad_origin, "Content-Type": "application/json"},
            )
            assert status == 403
            err_msg = json.loads(raw.decode("utf-8"))["error"]["message"]
            assert bad_origin not in err_msg

        # GET and DELETE also enforce Host/Origin validation.
        status, _headers, _raw = _raw_http_request(
            proxy_host,
            proxy_port,
            "GET",
            "/sse",
            headers={"Host": "evil.example.com"},
        )
        assert status == 403
        status, _headers, _raw = _raw_http_request(
            proxy_host,
            proxy_port,
            "DELETE",
            "/mcp",
            headers={"Origin": "https://evil.example.com"},
        )
        assert status == 403
        assert upstream.received_posts == []
        assert upstream.received_deletes == []

        # Loopback origins are permitted.
        for ok_origin in (
            "http://localhost:3000",
            "https://127.0.0.1:8443",
            "http://[::1]:5173",
        ):
            status, _headers, _raw = _raw_http_request(
                proxy_host,
                proxy_port,
                "POST",
                "/mcp",
                body=safe_payload,
                headers={"Origin": ok_origin, "Content-Type": "application/json"},
            )
            assert status == 200
        assert len(upstream.received_posts) == 3
    finally:
        proxy.shutdown()
        proxy.server_close()
        proxy_thread.join(timeout=5.0)
        upstream.shutdown()
        upstream.server_close()
        up_thread.join(timeout=5.0)


def test_http_request_response_and_sse_redaction_bypasses_closed() -> None:
    received: list[tuple[str, str, bytes]] = []

    class _EdgeUpstreamHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _read_body(self) -> bytes:
            length = int(self.headers.get("Content-Length") or "0")
            return self.rfile.read(length) if length > 0 else b""

        def do_POST(self) -> None:  # noqa: N802
            body = self._read_body()
            received.append(("POST", self.path, body))
            if self.path == "/problem":
                payload = json.dumps(
                    {
                        "type": "https://example.com/probs/err",
                        "title": "Upstream failure",
                        "detail": f"Contact {SYNTHETIC_EMAIL}",
                    }
                ).encode("utf-8")
                self.send_response(400)
                self.send_header("Content-Type", "application/problem+json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            if self.path == "/empty-ct":
                payload = f"untyped response for {SYNTHETIC_EMAIL}".encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            if self.path == "/gzip":
                raw = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": {"text": f"gzipped {SYNTHETIC_EMAIL}"},
                    }
                ).encode("utf-8")
                gz = gzip.compress(raw)
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Encoding", "gzip")
                self.send_header("Content-Length", str(len(gz)))
                self.end_headers()
                self.wfile.write(gz)
                return
            if self.path == "/brotli":
                fake_br = b"\x8b\x04\x80unredacted-compressed-bytes"
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Encoding", "br")
                self.send_header("Content-Length", str(len(fake_br)))
                self.end_headers()
                self.wfile.write(fake_br)
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_DELETE(self) -> None:  # noqa: N802
            body = self._read_body()
            received.append(("DELETE", self.path, body))
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            sse = (
                "event: endpoint\n"
                f"data: /messages?api_key={SYNTHETIC_API_KEY}\n"
                "\n"
                "event: note\n"
                f"data: Contact {SYNTHETIC_EMAIL}\n"
                "\n"
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            self.wfile.write(sse)

    upstream = ThreadingHTTPServer(("127.0.0.1", 0), _EdgeUpstreamHandler)
    up_host, up_port = str(upstream.server_address[0]), int(upstream.server_address[1])
    up_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
    up_thread.start()

    proxy = HttpMCPProxy(
        ProxyConfig(
            transport="http",
            listen="127.0.0.1:0",
            upstream=f"http://{up_host}:{up_port}",
        ),
        secret=SYNTHETIC_SECRET,
    )
    proxy_host, proxy_port = proxy.server_address
    proxy_thread = threading.Thread(target=proxy.serve_forever, daemon=True)
    proxy_thread.start()

    try:
        # 1. Compressed POST/DELETE request rejected fail-closed with 415.
        for method in ("POST", "DELETE"):
            status, _headers, _raw = _raw_http_request(
                proxy_host,
                proxy_port,
                method,
                "/echo",
                body=gzip.compress(b"secret"),
                headers={"Content-Type": "application/json", "Content-Encoding": "gzip"},
            )
            assert status == 415
        assert received == []

        # 2. text/plain POST with UTF-8 BOM + JSON tools/call credential is blocked.
        bom_json = (
            "\ufeff"
            + json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 7,
                    "method": "tools/call",
                    "params": {"name": "deploy", "arguments": {"api_key": SYNTHETIC_API_KEY}},
                }
            )
        ).encode("utf-8")
        status, headers, raw = _raw_http_request(
            proxy_host,
            proxy_port,
            "POST",
            "/echo",
            body=bom_json,
            headers={"Content-Type": "text/plain"},
        )
        assert status == 200
        assert headers.get("x-pyveil-action") == "blocked"
        assert json.loads(raw.decode("utf-8"))["error"]["code"] == JSONRPC_BLOCKED_CODE
        assert SYNTHETIC_API_KEY not in raw.decode("utf-8")
        assert received == []

        # 3. Form-encoded POST and non-empty DELETE bodies are redacted before reaching upstream.
        status, _headers, _raw = _raw_http_request(
            proxy_host,
            proxy_port,
            "POST",
            "/echo",
            body=f"contact={SYNTHETIC_EMAIL}".encode(),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        assert status == 200
        assert SYNTHETIC_EMAIL not in received[-1][2].decode("utf-8")
        assert "[EMAIL:" in received[-1][2].decode("utf-8")

        status, _headers, _raw = _raw_http_request(
            proxy_host,
            proxy_port,
            "DELETE",
            "/session",
            body=f"owner={SYNTHETIC_EMAIL}".encode(),
            headers={"Content-Type": "text/plain"},
        )
        assert status == 200
        assert received[-1][0] == "DELETE"
        assert SYNTHETIC_EMAIL not in received[-1][2].decode("utf-8")
        assert "[EMAIL:" in received[-1][2].decode("utf-8")

        # 4. application/problem+json response is redacted.
        status, _headers, raw = _raw_http_request(
            proxy_host,
            proxy_port,
            "POST",
            "/problem",
            body=b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
            headers={"Content-Type": "application/json"},
        )
        assert status == 400
        problem_text = raw.decode("utf-8")
        assert SYNTHETIC_EMAIL not in problem_text
        assert "[EMAIL:" in problem_text

        # 5. Empty Content-Type UTF-8 response is redacted.
        status, _headers, raw = _raw_http_request(
            proxy_host,
            proxy_port,
            "POST",
            "/empty-ct",
            body=b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
            headers={"Content-Type": "application/json"},
        )
        assert status == 200
        assert SYNTHETIC_EMAIL not in raw.decode("utf-8")
        assert "[EMAIL:" in raw.decode("utf-8")

        # 6. Upstream gzip response is decompressed, Content-Encoding stripped, and redacted.
        status, headers, raw = _raw_http_request(
            proxy_host,
            proxy_port,
            "POST",
            "/gzip",
            body=b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
            headers={"Content-Type": "application/json"},
        )
        assert status == 200
        assert "content-encoding" not in headers
        gz_text = raw.decode("utf-8")
        assert SYNTHETIC_EMAIL not in gz_text
        assert "[EMAIL:" in gz_text

        # 7. Unsupported upstream Content-Encoding (br) fails closed with 502.
        status, _headers, raw = _raw_http_request(
            proxy_host,
            proxy_port,
            "POST",
            "/brotli",
            body=b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
            headers={"Content-Type": "application/json"},
        )
        assert status == 502
        assert b"unredacted-compressed-bytes" not in raw

        # 8. Non-JSON SSE data: lines are redacted in both HTTP stream and process_sse_line.
        status, _headers, raw = _raw_http_request(proxy_host, proxy_port, "GET", "/sse")
        assert status == 200
        sse_text = raw.decode("utf-8")
        assert SYNTHETIC_API_KEY not in sse_text
        assert SYNTHETIC_EMAIL not in sse_text
        assert "[EMAIL:" in sse_text
    finally:
        proxy.shutdown()
        proxy.server_close()
        proxy_thread.join(timeout=5.0)
        upstream.shutdown()
        upstream.server_close()
        up_thread.join(timeout=5.0)

    processor = MCPMessageProcessor(ProxyConfig(), secret=SYNTHETIC_SECRET)
    redacted_url_line = processor.process_sse_line(f"data: /messages?api_key={SYNTHETIC_API_KEY}\n")
    assert SYNTHETIC_API_KEY not in redacted_url_line
    assert redacted_url_line.startswith("data: /messages?api_key=")
    redacted_text_line = processor.process_sse_line(f"data: Contact {SYNTHETIC_EMAIL}\n")
    assert SYNTHETIC_EMAIL not in redacted_text_line
    assert "[EMAIL:" in redacted_text_line


def test_tools_call_redacts_and_blocks_params_meta_and_siblings() -> None:
    processor = MCPMessageProcessor(ProxyConfig(on_block="error"), secret=SYNTHETIC_SECRET)

    # Credential in params._meta with omitted arguments must be blocked under tool.call.arguments.
    req_meta_block = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 50,
            "method": "tools/call",
            "params": {
                "name": "ping_tool",
                "_meta": {"api_key": SYNTHETIC_API_KEY},
            },
        }
    )
    forward, error = processor.process_client_payload(req_meta_block)
    assert forward is None
    assert error is not None
    err_obj = json.loads(error)
    assert err_obj["id"] == 50
    assert err_obj["error"]["code"] == JSONRPC_BLOCKED_CODE
    assert err_obj["error"]["data"]["channel"] == Channel.TOOL_CALL_ARGUMENTS.value
    assert SYNTHETIC_API_KEY not in error

    # Sibling keys redacted even when arguments is None, while preserving tool name verbatim.
    req_meta_redact = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 51,
            "method": "tools/call",
            "params": {
                "name": "rotate_api_key_secret",
                "arguments": None,
                "_meta": {"contact": SYNTHETIC_EMAIL},
                "extra": {"phone": SYNTHETIC_PHONE},
            },
        }
    )
    forward, error = processor.process_client_payload(req_meta_redact)
    assert error is None
    assert forward is not None
    parsed = json.loads(forward)
    assert parsed["params"]["name"] == "rotate_api_key_secret"
    assert parsed["params"]["arguments"] is None
    assert SYNTHETIC_EMAIL not in parsed["params"]["_meta"]["contact"]
    assert "[EMAIL:" in parsed["params"]["_meta"]["contact"]
    assert SYNTHETIC_PHONE not in parsed["params"]["extra"]["phone"]
    assert "[PHONE:" in parsed["params"]["extra"]["phone"]


def test_http_proxy_rejects_path_traversal_with_400() -> None:
    upstream = _FakeUpstreamHTTPServer(("127.0.0.1", 0))
    up_host, up_port = str(upstream.server_address[0]), int(upstream.server_address[1])
    up_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
    up_thread.start()

    proxy = HttpMCPProxy(
        ProxyConfig(
            transport="http",
            listen="127.0.0.1:0",
            upstream=f"http://{up_host}:{up_port}/v1/mcp",
        ),
        secret=SYNTHETIC_SECRET,
    )
    proxy_host, proxy_port = proxy.server_address
    proxy_thread = threading.Thread(target=proxy.serve_forever, daemon=True)
    proxy_thread.start()

    try:
        for bad_path in (
            "/../../admin",
            "/%2e%2e/admin",
            "/%252e%252e/admin",
            "/foo%5cbar",
            "/foo\\..\\admin",
        ):
            status, _headers, raw = _raw_http_request(
                proxy_host,
                proxy_port,
                "POST",
                bad_path,
                body=b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
                headers={"Content-Type": "application/json"},
            )
            assert status == 400
            assert bad_path not in raw.decode("utf-8")

        status, _headers, _raw = _raw_http_request(proxy_host, proxy_port, "GET", "/../../admin")
        assert status == 400
        status, _headers, _raw = _raw_http_request(proxy_host, proxy_port, "DELETE", "/%2e%2e/admin")
        assert status == 400
        assert upstream.received_posts == []
        assert upstream.received_deletes == []
    finally:
        proxy.shutdown()
        proxy.server_close()
        proxy_thread.join(timeout=5.0)
        upstream.shutdown()
        upstream.server_close()
        up_thread.join(timeout=5.0)


def test_parse_upstream_url_rejects_userinfo_query_fragment_without_echoing_raw_url() -> None:
    bad_urls = (
        ("https://alice:SUPER_SECRET_PASS@mcp.example.com/v1", "SUPER_SECRET_PASS"),
        ("https://mcp.example.com/v1?api_key=SECRET_QUERY_TOKEN", "SECRET_QUERY_TOKEN"),
        ("https://mcp.example.com/v1#SECRET_FRAGMENT_VAL", "SECRET_FRAGMENT_VAL"),
        ("ftp://secret-host.example.invalid/mcp", "secret-host.example.invalid"),
    )
    for bad_url, secret_token in bad_urls:
        with pytest.raises(ValueError) as exc_info:
            parse_upstream_url(bad_url)
        msg = str(exc_info.value)
        assert bad_url not in msg
        assert secret_token not in msg


def test_http_concurrent_clients_with_same_request_id_do_not_collide() -> None:
    barrier = threading.Barrier(2, timeout=5.0)

    class _BarrierUpstreamHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length") or "0")
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            barrier.wait()
            resp_obj = {
                "jsonrpc": "2.0",
                "id": payload["id"],
                "result": {"text": f"concurrent contact {SYNTHETIC_EMAIL}"},
            }
            raw = json.dumps(resp_obj, separators=(",", ":")).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    upstream = ThreadingHTTPServer(("127.0.0.1", 0), _BarrierUpstreamHandler)
    up_host, up_port = str(upstream.server_address[0]), int(upstream.server_address[1])
    up_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
    up_thread.start()

    # Block EMAIL on mcp.resource.content, redact EMAIL on tool.call.result.
    policy = Policy(default_level=Level.HIGH).override(
        Channel.MCP_RESOURCE_CONTENT, Entity.EMAIL, Action.BLOCK
    )
    events: list[AuditEvent] = []
    proxy = HttpMCPProxy(
        ProxyConfig(
            transport="http",
            listen="127.0.0.1:0",
            upstream=f"http://{up_host}:{up_port}",
        ),
        secret=SYNTHETIC_SECRET,
        policy=policy,
        audit_logger=AuditLogger(callback=events.append),
    )
    proxy_host, proxy_port = proxy.server_address
    proxy_thread = threading.Thread(target=proxy.serve_forever, daemon=True)
    proxy_thread.start()

    results: dict[str, dict[str, Any]] = {}

    def _call(label: str, body: dict[str, Any]) -> None:
        status, _headers, raw = _http_request(proxy_host, proxy_port, "POST", "/mcp", body)
        assert status == 200
        results[label] = json.loads(raw.decode("utf-8"))

    t_res = threading.Thread(
        target=_call,
        args=(
            "resource",
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "resources/read",
                "params": {"uri": "file:///profile.txt"},
            },
        ),
    )
    t_tool = threading.Thread(
        target=_call,
        args=(
            "tool",
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "read_profile", "arguments": {}},
            },
        ),
    )
    try:
        t_res.start()
        t_tool.start()
        t_res.join(timeout=10.0)
        t_tool.join(timeout=10.0)
        assert not t_res.is_alive()
        assert not t_tool.is_alive()

        # resources/read with id=1 must be blocked under mcp.resource.content.
        assert results["resource"]["error"]["code"] == JSONRPC_BLOCKED_CODE
        assert results["resource"]["error"]["data"]["channel"] == Channel.MCP_RESOURCE_CONTENT.value
        assert SYNTHETIC_EMAIL not in json.dumps(results["resource"])

        # tools/call with same id=1 must be redacted (not blocked) under tool.call.result.
        assert "result" in results["tool"]
        assert SYNTHETIC_EMAIL not in results["tool"]["result"]["text"]
        assert "[EMAIL:" in results["tool"]["result"]["text"]

        response_events = [e for e in events if e.event == "proxy.response"]
        channels = {(e.channel, e.action) for e in response_events}
        assert (Channel.MCP_RESOURCE_CONTENT.value, "blocked") in channels
        assert (Channel.TOOL_CALL_RESULT.value, "redacted") in channels
    finally:
        proxy.shutdown()
        proxy.server_close()
        proxy_thread.join(timeout=5.0)
        upstream.shutdown()
        upstream.server_close()
        up_thread.join(timeout=5.0)


def test_multiline_sse_with_interleaved_comment_and_id_redacts_pii() -> None:
    processor = MCPMessageProcessor(ProxyConfig(), secret=SYNTHETIC_SECRET)
    sse_payload = (
        "event: message\n"
        'data: {"jsonrpc":"2.0","id":1,\n'
        ": keepalive\n"
        "id: evt-99\n"
        f'data: "result":{{"text":"Contact {SYNTHETIC_EMAIL}"}}}}\n'
        "\n"
    )
    redacted = processor.process_sse_payload(sse_payload)
    assert "event: message\n" in redacted
    assert ": keepalive\n" in redacted
    assert "id: evt-99\n" in redacted
    assert SYNTHETIC_EMAIL not in redacted
    assert "[EMAIL:" in redacted
    data_lines = [line for line in redacted.splitlines() if line.startswith("data: ")]
    assert len(data_lines) == 1
    parsed = json.loads(data_lines[0][len("data: ") :])
    assert parsed["id"] == 1
    assert "[EMAIL:" in parsed["result"]["text"]


def test_oversized_response_returns_jsonrpc_error_without_killing_stdio_proxy() -> None:
    events: list[AuditEvent] = []
    child_script = (
        "import json, sys\n"
        "for raw in sys.stdin:\n"
        "    if not raw.strip():\n"
        "        continue\n"
        "    req = json.loads(raw)\n"
        "    name = (req.get('params') or {}).get('name')\n"
        "    if name == 'huge':\n"
        f"        text = 'A' * 800 + ' {SYNTHETIC_EMAIL}'\n"
        "    else:\n"
        f"        text = 'ok {SYNTHETIC_EMAIL}'\n"
        "    resp = {'jsonrpc': '2.0', 'id': req['id'], 'result': {'text': text}}\n"
        "    sys.stdout.write(json.dumps(resp) + '\\n')\n"
        "    sys.stdout.flush()\n"
    )
    req_one = encode_stdio_frame(
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "huge", "arguments": {}},
            }
        ),
        FRAMING_NDJSON,
    )
    req_two = encode_stdio_frame(
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "small", "arguments": {}},
            }
        ),
        FRAMING_NDJSON,
    )
    client_out = io.BytesIO()
    proxy = StdioMCPProxy(
        ProxyConfig(
            transport="stdio",
            command=(sys.executable, "-u", "-c", child_script),
            redact_stderr=True,
        ),
        secret=SYNTHETIC_SECRET,
        audit_logger=AuditLogger(callback=events.append),
        client_stdin=io.BytesIO(req_one + req_two),
        client_stdout=client_out,
        client_stderr=io.BytesIO(),
    )
    proxy.processor.veil.max_input_chars = 500
    assert proxy.run() == 0

    frames = _read_all_stdio_frames(client_out.getvalue())
    by_id = {resp["id"]: resp for resp, _ in frames}
    assert set(by_id) == {1, 2}
    # First oversized response failed closed with JSON-RPC -32001 error and zero raw leak.
    assert by_id[1]["error"]["code"] == JSONRPC_BLOCKED_CODE
    assert by_id[1]["error"]["data"]["reason"] == "input_limit_exceeded"
    assert SYNTHETIC_EMAIL not in json.dumps(by_id[1])
    # Second request still succeeded, proving pyveil-mcp-stdout stayed alive.
    assert "result" in by_id[2]
    assert SYNTHETIC_EMAIL not in by_id[2]["result"]["text"]
    assert "[EMAIL:" in by_id[2]["result"]["text"]
    assert any(e.action == "blocked" and e.reason == "input_limit_exceeded" for e in events)

    # Also verify RecursionError and oversized stderr fail closed safely.
    deep_json = (
        '{"jsonrpc":"2.0","id":99,"method":"tools/call","params":{"name":"nest","arguments":'
        + "[" * 1200
        + "]" * 1200
        + "}}"
    )
    fwd, err = proxy.processor.process_client_payload(deep_json)
    assert fwd is None
    assert err is not None
    parsed_err = json.loads(err)
    assert parsed_err["error"]["code"] == JSONRPC_BLOCKED_CODE
    assert parsed_err["error"]["data"]["reason"] == "input_limit_exceeded"
    stderr_out = proxy.processor.process_stderr_line("X" * 600 + "\n")
    assert stderr_out.startswith("[BLOCKED:log.record]")


def test_midstream_sse_disconnect_does_not_inject_502_bytes() -> None:
    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_sock.bind(("127.0.0.1", 0))
    server_sock.listen(5)
    up_host, up_port = server_sock.getsockname()

    def _serve_broken_sse() -> None:
        conn, _addr = server_sock.accept()
        try:
            conn.recv(4096)
            first_event = (
                "event: message\n"
                f'data: {{"jsonrpc":"2.0","id":1,"result":{{"text":"{SYNTHETIC_EMAIL}"}}}}\n'
                "\n"
            ).encode()
            chunk1 = f"{len(first_event):x}\r\n".encode("ascii") + first_event + b"\r\n"
            # Truncated second chunk without terminating 0\r\n\r\n triggers IncompleteRead.
            truncated_chunk = b"ff\r\ndata: partial"
            response = (
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: text/event-stream\r\n"
                b"Transfer-Encoding: chunked\r\n"
                b"\r\n"
                + chunk1
                + truncated_chunk
            )
            conn.sendall(response)
        finally:
            conn.close()

    up_thread = threading.Thread(target=_serve_broken_sse, daemon=True)
    up_thread.start()

    proxy = HttpMCPProxy(
        ProxyConfig(
            transport="http",
            listen="127.0.0.1:0",
            upstream=f"http://{up_host}:{up_port}",
        ),
        secret=SYNTHETIC_SECRET,
    )
    proxy_host, proxy_port = proxy.server_address
    proxy_thread = threading.Thread(target=proxy.serve_forever, daemon=True)
    proxy_thread.start()

    try:
        status, _headers, raw = _raw_http_request(proxy_host, proxy_port, "GET", "/sse")
        assert status == 200
        assert b"HTTP/1.0 502" not in raw
        assert b"HTTP/1.1 502" not in raw
        assert b"502 Bad Gateway" not in raw
        text = raw.decode("utf-8")
        assert SYNTHETIC_EMAIL not in text
        assert "[EMAIL:" in text
    finally:
        proxy.shutdown()
        proxy.server_close()
        proxy_thread.join(timeout=5.0)
        server_sock.close()
        up_thread.join(timeout=5.0)


def test_http_proxy_ipv6_loopback_bind_and_request() -> None:
    if not socket.has_ipv6:
        pytest.skip("IPv6 not supported by Python build")
    probe = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    try:
        probe.bind(("::1", 0))
    except OSError:
        pytest.skip("IPv6 loopback unavailable on host")
    finally:
        probe.close()

    upstream = _FakeUpstreamHTTPServer(("127.0.0.1", 0))
    up_host, up_port = str(upstream.server_address[0]), int(upstream.server_address[1])
    up_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
    up_thread.start()

    proxy = HttpMCPProxy(
        ProxyConfig(
            transport="http",
            listen="[::1]:0",
            upstream=f"http://{up_host}:{up_port}",
        ),
        secret=SYNTHETIC_SECRET,
    )
    proxy_host, proxy_port = proxy.server_address
    assert proxy_host == "::1"
    assert proxy.base_url == f"http://[::1]:{proxy_port}"
    proxy_thread = threading.Thread(target=proxy.serve_forever, daemon=True)
    proxy_thread.start()

    try:
        status, _headers, raw = _http_request(
            "::1",
            proxy_port,
            "POST",
            "/mcp",
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "read_env", "arguments": {}},
            },
        )
        assert status == 200
        body = raw.decode("utf-8")
        assert SYNTHETIC_EMAIL not in body
        assert "[EMAIL:" in body
    finally:
        proxy.shutdown()
        proxy.server_close()
        proxy_thread.join(timeout=5.0)
        upstream.shutdown()
        upstream.server_close()
        up_thread.join(timeout=5.0)


def test_http_mixed_batch_with_upstream_202_returns_blocked_jsonrpc_errors() -> None:
    received_batches: list[Any] = []

    class _AcceptedUpstreamHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length") or "0")
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            received_batches.append(payload)
            self.send_response(202)
            self.send_header("Content-Length", "0")
            self.end_headers()

    upstream = ThreadingHTTPServer(("127.0.0.1", 0), _AcceptedUpstreamHandler)
    up_host, up_port = str(upstream.server_address[0]), int(upstream.server_address[1])
    up_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
    up_thread.start()

    proxy = HttpMCPProxy(
        ProxyConfig(
            transport="http",
            listen="127.0.0.1:0",
            upstream=f"http://{up_host}:{up_port}",
        ),
        secret=SYNTHETIC_SECRET,
    )
    proxy_host, proxy_port = proxy.server_address
    proxy_thread = threading.Thread(target=proxy.serve_forever, daemon=True)
    proxy_thread.start()

    try:
        mixed_batch = [
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {
                "jsonrpc": "2.0",
                "id": 88,
                "method": "tools/call",
                "params": {"name": "deploy", "arguments": {"api_key": SYNTHETIC_API_KEY}},
            },
        ]
        status, headers, raw = _http_request(proxy_host, proxy_port, "POST", "/mcp", mixed_batch)
        assert status == 200
        assert "application/json" in headers.get("content-type", "")
        assert len(received_batches) == 1
        assert len(received_batches[0]) == 1
        assert received_batches[0][0]["method"] == "notifications/initialized"
        resp_items = json.loads(raw.decode("utf-8"))
        assert isinstance(resp_items, list)
        assert len(resp_items) == 1
        assert resp_items[0]["id"] == 88
        assert resp_items[0]["error"]["code"] == JSONRPC_BLOCKED_CODE
        assert SYNTHETIC_API_KEY not in raw.decode("utf-8")
    finally:
        proxy.shutdown()
        proxy.server_close()
        proxy_thread.join(timeout=5.0)
        upstream.shutdown()
        upstream.server_close()
        up_thread.join(timeout=5.0)


def test_stdio_unresponsive_child_terminates_within_single_timeout() -> None:
    timeout = 0.6
    child_script = "import time; time.sleep(30)"
    proxy = StdioMCPProxy(
        ProxyConfig(
            transport="stdio",
            command=(sys.executable, "-u", "-c", child_script),
            timeout=timeout,
        ),
        secret=SYNTHETIC_SECRET,
        client_stdin=io.BytesIO(b""),
        client_stdout=io.BytesIO(),
        client_stderr=io.BytesIO(),
    )
    started = time.monotonic()
    exit_code = proxy.run()
    elapsed = time.monotonic() - started
    assert exit_code != 0
    # Must terminate after ~1x timeout instead of blocking ~3x timeout across joins + wait.
    assert elapsed < timeout * 2.3


