"""Structured raw-free JSONL audit logging for pyveil boundaries."""

from __future__ import annotations

import json
import sys
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Sequence, TextIO

from .findings import Finding
from .utils import stats_counts

AUDIT_SCHEMA_VERSION = 1

AuditCallback = Callable[["AuditEvent"], None]


def _utc_timestamp() -> str:
    now = datetime.now(timezone.utc)
    return now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"


@dataclass(frozen=True)
class AuditEvent:
    """Structured metadata-only boundary audit event.

    Audit events intentionally exclude raw sensitive values, payload bodies,
    secrets, and placeholder tokens so they can be routed to local files or
    telemetry pipelines without re-exposing redacted values.
    """

    event: str
    direction: str
    channel: str
    action: str
    finding_count: int
    entity_counts: dict[str, int]
    rule_ids: tuple[str, ...]
    latency_ms: float
    scope: str
    timestamp: str
    schema_version: int = AUDIT_SCHEMA_VERSION
    method: str | None = None
    tool_name: str | None = None
    request_id: str | int | None = None
    reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "schema_version": self.schema_version,
            "timestamp": self.timestamp,
            "event": self.event,
            "direction": self.direction,
            "channel": self.channel,
            "action": self.action,
            "finding_count": self.finding_count,
            "entity_counts": dict(sorted(self.entity_counts.items())),
            "rule_ids": list(self.rule_ids),
            "latency_ms": round(float(self.latency_ms), 3),
            "scope": self.scope,
        }
        if self.method is not None:
            payload["method"] = self.method
        if self.tool_name is not None:
            payload["tool_name"] = self.tool_name
        if self.request_id is not None:
            payload["request_id"] = self.request_id
        if self.reason is not None:
            payload["reason"] = self.reason
        return payload

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, separators=(",", ":"))


def build_audit_event(
    *,
    event: str,
    direction: str,
    channel: str,
    action: str,
    findings: Sequence[Finding] = (),
    latency_ms: float = 0.0,
    scope: str = "default",
    method: str | None = None,
    tool_name: str | None = None,
    request_id: str | int | None = None,
    reason: str | None = None,
    timestamp: str | None = None,
) -> AuditEvent:
    """Build a raw-free :class:`AuditEvent` from finding metadata."""

    entity_counts = dict(sorted(stats_counts(finding.type for finding in findings).items()))
    rule_ids = tuple(sorted({finding.rule_id for finding in findings if finding.rule_id}))
    safe_request_id: str | int | None = (
        request_id
        if isinstance(request_id, (str, int)) and not isinstance(request_id, bool)
        else None
    )
    return AuditEvent(
        event=event,
        direction=direction,
        channel=channel,
        action=action,
        finding_count=len(findings),
        entity_counts=entity_counts,
        rule_ids=rule_ids,
        latency_ms=round(max(0.0, float(latency_ms)), 3),
        scope=scope,
        timestamp=timestamp or _utc_timestamp(),
        method=method,
        tool_name=tool_name,
        request_id=safe_request_id,
        reason=reason,
    )


class AuditLogger:
    """Thread-safe JSONL writer for :class:`AuditEvent` records."""

    def __init__(
        self,
        destination: str | Path | None = None,
        *,
        stream: TextIO | None = None,
        callback: AuditCallback | None = None,
    ) -> None:
        self._lock = threading.Lock()
        self._stream: TextIO | None = stream
        self._owns_stream = False
        self._callback = callback
        if destination is not None and stream is None:
            target = str(destination)
            if target in ("-", "stderr"):
                self._stream = sys.stderr
            elif target == "stdout":
                self._stream = sys.stdout
            else:
                path = Path(destination)
                if path.parent and not path.parent.exists():
                    path.parent.mkdir(parents=True, exist_ok=True)
                self._stream = path.open("a", encoding="utf-8")
                self._owns_stream = True

    def emit(self, event: AuditEvent) -> None:
        """Write one JSONL event line and notify optional callback."""

        line = event.to_json()
        with self._lock:
            if self._stream is not None:
                self._stream.write(line + "\n")
                self._stream.flush()
            if self._callback is not None:
                self._callback(event)

    def close(self) -> None:
        with self._lock:
            if self._owns_stream and self._stream is not None:
                self._stream.close()
                self._stream = None
                self._owns_stream = False

    def __enter__(self) -> AuditLogger:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()
