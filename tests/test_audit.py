"""Tests for structured raw-free JSONL audit logging."""

from __future__ import annotations

import io
import json
import re
import threading
from pathlib import Path

from pyveil import Channel, Veil
from pyveil.audit import AUDIT_SCHEMA_VERSION, AuditEvent, AuditLogger, build_audit_event
from pyveil.findings import Finding

SYNTHETIC_SECRET = b"audit-unit-test-hmac-secret-01"
SYNTHETIC_API_KEY = "sk-proj-EXAMPLEabcdefghijklmnopqrstuvwx"
SYNTHETIC_EMAIL = "alice@example.com"
SYNTHETIC_PHONE = "010-1234-5678"
SYNTHETIC_CARD = "4111-1111-1111-1111"


def test_audit_event_schema_and_optional_fields():
    minimal = build_audit_event(
        event="proxy.request",
        direction="client_to_upstream",
        channel=Channel.TOOL_CALL_ARGUMENTS.value,
        action="pass",
        latency_ms=-5.0,
        scope="mcp-proxy",
    )

    payload = minimal.to_dict()
    assert payload["schema_version"] == AUDIT_SCHEMA_VERSION == 1
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z", payload["timestamp"])
    assert payload["event"] == "proxy.request"
    assert payload["direction"] == "client_to_upstream"
    assert payload["channel"] == "tool.call.arguments"
    assert payload["action"] == "pass"
    assert payload["finding_count"] == 0
    assert payload["entity_counts"] == {}
    assert payload["rule_ids"] == []
    assert payload["latency_ms"] == 0.0
    assert payload["scope"] == "mcp-proxy"
    for optional_key in ("method", "tool_name", "request_id", "reason"):
        assert optional_key not in payload

    detailed = build_audit_event(
        event="proxy.request",
        direction="client_to_upstream",
        channel=Channel.TOOL_CALL_ARGUMENTS.value,
        action="blocked",
        latency_ms=1.23456,
        scope="mcp-proxy",
        method="tools/call",
        tool_name="http_get",
        request_id=42,
        reason="policy_blocked",
        timestamp="2026-01-02T03:04:05.678Z",
    )
    detailed_dict = detailed.to_dict()
    assert detailed_dict["method"] == "tools/call"
    assert detailed_dict["tool_name"] == "http_get"
    assert detailed_dict["request_id"] == 42
    assert detailed_dict["reason"] == "policy_blocked"
    assert detailed_dict["latency_ms"] == 1.235
    assert detailed_dict["timestamp"] == "2026-01-02T03:04:05.678Z"

    # Boolean values must not be treated as integer JSON-RPC request IDs.
    bool_id_event = build_audit_event(
        event="proxy.request",
        direction="client_to_upstream",
        channel="prompt.input",
        action="pass",
        request_id=True,
    )
    assert bool_id_event.request_id is None
    assert "request_id" not in bool_id_event.to_dict()

    # String and zero request IDs must be preserved.
    zero_id_event = build_audit_event(
        event="proxy.request",
        direction="client_to_upstream",
        channel="prompt.input",
        action="pass",
        request_id=0,
    )
    assert zero_id_event.to_dict()["request_id"] == 0

    str_id_event = build_audit_event(
        event="proxy.request",
        direction="client_to_upstream",
        channel="prompt.input",
        action="pass",
        request_id="req-abc",
    )
    assert str_id_event.to_dict()["request_id"] == "req-abc"


def test_build_audit_event_sorts_entity_counts_and_rule_ids():
    findings = (
        Finding(
            type="PHONE",
            detector="phone",
            rule_id="korean_mobile",
            confidence=1.0,
            placeholder="[PHONE:aaaaaaaaaaaa]",
            fingerprint="aaaaaaaaaaaa",
        ),
        Finding(
            type="API_KEY",
            detector="api_key",
            rule_id="openai_key",
            confidence=1.0,
            placeholder="[API_KEY:bbbbbbbbbbbb]",
            fingerprint="bbbbbbbbbbbb",
        ),
        Finding(
            type="EMAIL",
            detector="email",
            rule_id="email_address",
            confidence=1.0,
            placeholder="[EMAIL:cccccccccccc]",
            fingerprint="cccccccccccc",
        ),
        Finding(
            type="API_KEY",
            detector="api_key",
            rule_id="openai_key",
            confidence=1.0,
            placeholder="[API_KEY:dddddddddddd]",
            fingerprint="dddddddddddd",
        ),
    )

    event = build_audit_event(
        event="proxy.response",
        direction="upstream_to_client",
        channel="tool.call.result",
        action="redacted",
        findings=findings,
        latency_ms=2.5,
        scope="audit-sort",
    )

    assert event.finding_count == 4
    assert list(event.entity_counts.items()) == [
        ("API_KEY", 2),
        ("EMAIL", 1),
        ("PHONE", 1),
    ]
    assert event.rule_ids == ("email_address", "korean_mobile", "openai_key")

    parsed = json.loads(event.to_json())
    assert list(parsed["entity_counts"].keys()) == ["API_KEY", "EMAIL", "PHONE"]
    assert parsed["rule_ids"] == ["email_address", "korean_mobile", "openai_key"]


def test_audit_event_never_leaks_raw_values_secrets_or_placeholders():
    veil = Veil.high(secret=SYNTHETIC_SECRET, scope="audit-leak-check")
    text = (
        f"key={SYNTHETIC_API_KEY} "
        f"email={SYNTHETIC_EMAIL} "
        f"phone={SYNTHETIC_PHONE} "
        f"card={SYNTHETIC_CARD}"
    )
    result = veil.redact_text(text, channel=Channel.TOOL_CALL_RESULT)
    assert len(result.findings) >= 4

    event = build_audit_event(
        event="proxy.response",
        direction="upstream_to_client",
        channel=Channel.TOOL_CALL_RESULT.value,
        action="redacted",
        findings=result.findings,
        latency_ms=0.75,
        scope="audit-leak-check",
        method="tools/call",
        tool_name="read_profile",
        request_id=7,
    )
    serialized = event.to_json()

    forbidden = [
        SYNTHETIC_API_KEY,
        SYNTHETIC_EMAIL,
        SYNTHETIC_PHONE,
        SYNTHETIC_CARD,
        SYNTHETIC_SECRET.decode("utf-8"),
    ]
    for finding in result.findings:
        if finding.placeholder:
            forbidden.append(finding.placeholder)
        if finding.fingerprint:
            forbidden.append(finding.fingerprint)

    for marker in forbidden:
        assert marker not in serialized


def test_audit_logger_writes_jsonl_to_file_and_creates_parents(tmp_path: Path) -> None:
    audit_file = tmp_path / "nested" / "logs" / "audit.jsonl"

    first = build_audit_event(
        event="proxy.request",
        direction="client_to_upstream",
        channel="tool.call.arguments",
        action="blocked",
        scope="file-test",
        request_id=1,
    )
    second = build_audit_event(
        event="proxy.response",
        direction="upstream_to_client",
        channel="tool.call.result",
        action="redacted",
        scope="file-test",
        request_id=2,
    )

    with AuditLogger(audit_file) as logger:
        logger.emit(first)

    # Re-opening must append rather than truncate existing JSONL records.
    with AuditLogger(audit_file) as logger:
        logger.emit(second)

    lines = audit_file.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    records = [json.loads(line) for line in lines]
    assert [record["request_id"] for record in records] == [1, 2]
    assert [record["action"] for record in records] == ["blocked", "redacted"]


def test_audit_logger_writes_to_stringio_and_callback():
    buf = io.StringIO()
    received: list[AuditEvent] = []
    event = build_audit_event(
        event="proxy.request",
        direction="client_to_upstream",
        channel="prompt.input",
        action="redacted",
        scope="stream-test",
        request_id="req-99",
    )

    logger = AuditLogger(stream=buf, callback=received.append)
    logger.emit(event)
    logger.close()

    assert not buf.closed  # Caller-provided streams are not closed by AuditLogger.
    lines = buf.getvalue().splitlines()
    assert len(lines) == 1
    assert json.loads(lines[0])["request_id"] == "req-99"
    assert received == [event]

    # Callback-only logger without stream.
    callback_only: list[AuditEvent] = []
    with AuditLogger(callback=callback_only.append) as cb_logger:
        cb_logger.emit(event)
    assert callback_only == [event]


def test_audit_logger_thread_safety(tmp_path: Path) -> None:
    audit_file = tmp_path / "threaded_audit.jsonl"
    callback_ids: list[int] = []
    thread_count = 8
    events_per_thread = 25

    def on_event(event: AuditEvent) -> None:
        if isinstance(event.request_id, int):
            callback_ids.append(event.request_id)

    with AuditLogger(audit_file, callback=on_event) as logger:
        barrier = threading.Barrier(thread_count)

        def worker(worker_idx: int) -> None:
            barrier.wait()
            for offset in range(events_per_thread):
                req_id = worker_idx * events_per_thread + offset
                logger.emit(
                    build_audit_event(
                        event="proxy.request",
                        direction="client_to_upstream",
                        channel="tool.call.arguments",
                        action="pass",
                        scope="thread-test",
                        request_id=req_id,
                    )
                )

        threads = [threading.Thread(target=worker, args=(idx,)) for idx in range(thread_count)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=10.0)
            assert not thread.is_alive()

    lines = audit_file.read_text(encoding="utf-8").splitlines()
    expected_total = thread_count * events_per_thread
    assert len(lines) == expected_total

    parsed_ids = sorted(json.loads(line)["request_id"] for line in lines)
    assert parsed_ids == list(range(expected_total))
    assert sorted(callback_ids) == list(range(expected_total))
