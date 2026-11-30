"""One-command MCP stdio and Streamable HTTP/SSE redaction proxy."""

from __future__ import annotations

import gzip
import http.client
import ipaddress
import json
import os
import posixpath
import socket
import subprocess
import sys
import threading
import time
import zlib
from collections import OrderedDict
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import IO, Any, Sequence
from urllib.parse import unquote, urlsplit

from .audit import AuditEvent, AuditLogger, build_audit_event
from .constants import Channel
from .core import Veil
from .exceptions import BlockedSensitiveData
from .findings import Finding
from .levels import Action, Level
from .placeholders import Secret, normalize_secret
from .policy import DEFAULT_BLOCKED, Policy
from .utils import stats_counts

JSONRPC_BLOCKED_CODE = -32001
JSONRPC_UPSTREAM_ERROR_CODE = -32002
MAX_PENDING_REQUESTS = 4096
MAX_STDIO_FRAME_BYTES = 16 * 1024 * 1024

FRAMING_CONTENT_LENGTH = "content-length"
FRAMING_NDJSON = "ndjson"

PASSTHROUGH_METHODS = frozenset(
    {
        "initialize",
        "notifications/initialized",
        "ping",
    }
)

_HOP_BY_HOP_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
    }
)


@dataclass(frozen=True)
class ProxyConfig:
    """Configuration for the pyveil MCP stdio or HTTP masking proxy."""

    transport: str = "stdio"
    command: tuple[str, ...] = ()
    listen: str = "127.0.0.1:8787"
    upstream: str | None = None
    level: Level = Level.HIGH
    scope: str = "mcp-proxy"
    rulepacks: tuple[str, ...] = ()
    on_block: str = "error"
    redact_requests: bool = True
    redact_responses: bool = True
    redact_stderr: bool = False
    audit_log: str | None = None
    timeout: float = 30.0
    secret_env: str = "PYVEIL_SECRET"

    def __post_init__(self) -> None:
        if self.transport not in ("stdio", "http"):
            raise ValueError(
                f"unsupported transport {self.transport!r}; expected 'stdio' or 'http'"
            )
        if self.on_block not in ("error", "redact"):
            raise ValueError(
                f"unsupported on_block {self.on_block!r}; expected 'error' or 'redact'"
            )
        if not isinstance(self.level, Level):
            raise TypeError("level must be a Level enum value")
        if self.timeout <= 0:
            raise ValueError("timeout must be positive")


@dataclass(frozen=True)
class _UpstreamTarget:
    scheme: str
    host: str
    port: int
    base_path: str


def build_proxy_policy(level: Level, on_block: str = "error") -> Policy:
    """Construct the channel policy for an MCP proxy instance."""

    policy = Policy(default_level=level)
    if on_block == "redact":
        for channel, entity in DEFAULT_BLOCKED:
            policy = policy.override(channel, entity, Action.REDACT)
    elif on_block != "error":
        raise ValueError(f"unsupported on_block {on_block!r}; expected 'error' or 'redact'")
    return policy


def parse_listen_address(listen: str) -> tuple[str, int]:
    """Parse a ``host:port`` or ``[ipv6]:port`` bind address."""

    text = listen.strip()
    if not text:
        return ("127.0.0.1", 8787)
    if text.startswith("["):
        end = text.find("]")
        if end == -1:
            raise ValueError(f"invalid IPv6 listen address: {listen!r}")
        host = text[1:end]
        rest = text[end + 1 :]
        if not rest.startswith(":"):
            raise ValueError(f"listen address must include :port: {listen!r}")
        port_str = rest[1:]
    elif ":" in text:
        host, port_str = text.rsplit(":", 1)
    else:
        raise ValueError(f"listen address must be host:port: {listen!r}")
    try:
        port = int(port_str)
    except ValueError as exc:
        raise ValueError(f"invalid port in listen address: {listen!r}") from exc
    if not (0 <= port <= 65535):
        raise ValueError(f"port out of range: {port}")
    return (host or "127.0.0.1", port)


class _BadRequestPathError(ValueError):
    """Raised when an HTTP request path fails traversal or syntax validation."""


def _has_unsafe_path_components(path: str) -> bool:
    if "\\" in path or "\x00" in path:
        return True
    return any(segment == ".." for segment in path.split("/"))


def _is_loopback_host(host: str) -> bool:
    candidate = host.strip().lower()
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    if not candidate:
        return False
    if candidate == "localhost":
        return True
    try:
        return ipaddress.ip_address(candidate).is_loopback
    except ValueError:
        return False


def _has_control_or_whitespace(text: str) -> bool:
    return any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text)


def _is_valid_loopback_host_header(value: str) -> bool:
    host_value = value.strip()
    if not host_value or _has_control_or_whitespace(host_value):
        return False
    if any(ch in host_value for ch in ("/", "\\", "@", "?", "#")):
        return False
    try:
        parsed = urlsplit(f"http://{host_value}")
        _ = parsed.port
    except ValueError:
        return False
    if (
        parsed.username is not None
        or parsed.password is not None
        or parsed.path
        or parsed.query
        or parsed.fragment
        or not parsed.hostname
    ):
        return False
    return _is_loopback_host(parsed.hostname)


def _is_valid_loopback_origin_header(value: str) -> bool:
    origin = value.strip()
    if not origin or origin.lower() == "null" or _has_control_or_whitespace(origin):
        return False
    if "\\" in origin:
        return False
    try:
        parsed = urlsplit(origin)
        _ = parsed.port
    except ValueError:
        return False
    if parsed.scheme.lower() not in ("http", "https"):
        return False
    if (
        parsed.username is not None
        or parsed.password is not None
        or parsed.path
        or parsed.query
        or parsed.fragment
        or not parsed.hostname
    ):
        return False
    return _is_loopback_host(parsed.hostname)


def _is_json_media_type(media_type: str) -> bool:
    return media_type in ("application/json", "application/json-rpc") or media_type.endswith(
        "+json"
    )


def _parse_content_encodings(header_values: Sequence[str] | None) -> list[str]:
    if not header_values:
        return []
    encodings: list[str] = []
    for raw in header_values:
        for part in raw.split(","):
            token = part.strip().lower()
            if token:
                encodings.append(token)
    return encodings


def _build_child_env(secret_bytes: bytes, secret_env: str) -> dict[str, str]:
    """Build a child subprocess environment with pyveil secret values scrubbed."""

    child_env = dict(os.environ)
    child_env.pop("PYVEIL_SECRET", None)
    if secret_env:
        child_env.pop(secret_env, None)
    if len(secret_bytes) >= 4:
        for key in list(child_env):
            try:
                encoded = child_env[key].encode("utf-8")
            except UnicodeEncodeError:
                continue
            if encoded == secret_bytes:
                child_env.pop(key, None)
    return child_env


def parse_upstream_url(url: str) -> _UpstreamTarget:
    """Parse an upstream HTTP/HTTPS URL with optional path prefix."""

    text = url.strip()
    try:
        parsed = urlsplit(text)
    except ValueError:
        raise ValueError("invalid upstream URL") from None
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError("upstream URL must use http or https scheme")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("upstream URL must not include credentials")
    if parsed.query or parsed.fragment or "?" in text or "#" in text:
        raise ValueError("upstream URL must not include query or fragment")
    if not parsed.hostname:
        raise ValueError("upstream URL must include a host")
    try:
        explicit_port = parsed.port
    except ValueError:
        raise ValueError("upstream URL has an invalid port") from None
    port = explicit_port if explicit_port is not None else (443 if scheme == "https" else 80)
    if not (1 <= port <= 65535):
        raise ValueError("upstream URL port out of range")
    base_path = parsed.path.rstrip("/")
    if base_path and _has_unsafe_path_components(base_path):
        raise ValueError("upstream URL base path must not contain traversal segments")
    return _UpstreamTarget(scheme=scheme, host=parsed.hostname, port=port, base_path=base_path)


def _is_valid_request_id(value: Any) -> bool:
    return isinstance(value, (str, int)) and not isinstance(value, bool)


def _compact_json(payload: Any) -> str:
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":"))


def _split_line_ending(line: str) -> tuple[str, str]:
    if line.endswith("\r\n"):
        return line[:-2], "\r\n"
    if line.endswith("\n"):
        return line[:-1], "\n"
    if line.endswith("\r"):
        return line[:-1], "\r"
    return line, ""


def _build_blocked_error_object(
    request_id: Any,
    exc: BlockedSensitiveData,
) -> dict[str, Any]:
    entity_counts = dict(sorted(stats_counts(finding.type for finding in exc.findings).items()))
    rule_ids = sorted({finding.rule_id for finding in exc.findings if finding.rule_id})
    safe_id: str | int | None = request_id if _is_valid_request_id(request_id) else None
    return {
        "jsonrpc": "2.0",
        "id": safe_id,
        "error": {
            "code": JSONRPC_BLOCKED_CODE,
            "message": exc.summary(),
            "data": {
                "channel": exc.channel,
                "entity_counts": entity_counts,
                "rule_ids": rule_ids,
            },
        },
    }


def _build_limit_error_object(
    request_id: Any,
    channel: str,
) -> dict[str, Any]:
    safe_id: str | int | None = request_id if _is_valid_request_id(request_id) else None
    return {
        "jsonrpc": "2.0",
        "id": safe_id,
        "error": {
            "code": JSONRPC_BLOCKED_CODE,
            "message": "Blocked payload: input exceeded redaction safety limits",
            "data": {
                "channel": channel,
                "reason": "input_limit_exceeded",
                "entity_counts": {},
                "rule_ids": [],
            },
        },
    }


def _response_channel_for_method(method: str | None) -> Channel:
    if method == "tools/call":
        return Channel.TOOL_CALL_RESULT
    if method == "resources/read":
        return Channel.MCP_RESOURCE_CONTENT
    if method in ("prompts/get", "sampling/createMessage"):
        return Channel.PROMPT_OUTPUT
    return Channel.TOOL_CALL_RESULT


def _read_exact(stream: IO[bytes], length: int) -> bytes | None:
    if length == 0:
        return b""
    chunks: list[bytes] = []
    remaining = length
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            return None
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def read_stdio_frame(stream: IO[bytes]) -> tuple[str, str] | None:
    """Read one stdio MCP frame and auto-detect Content-Length vs NDJSON framing."""

    while True:
        first_line = stream.readline()
        if not first_line:
            return None
        if first_line in (b"\n", b"\r\n"):
            continue
        break

    lower_first = first_line.lower()
    if lower_first.startswith(b"content-length:") or lower_first.startswith(b"content-type:"):
        headers: dict[str, str] = {}
        line = first_line
        while True:
            if line in (b"\r\n", b"\n", b""):
                break
            if b":" in line:
                key_bytes, val_bytes = line.split(b":", 1)
                headers[key_bytes.decode("ascii", errors="replace").strip().lower()] = (
                    val_bytes.decode("ascii", errors="replace").strip()
                )
            line = stream.readline()
            if not line:
                return None
        length_raw = headers.get("content-length")
        if length_raw is None:
            raise ValueError("missing Content-Length header in stdio frame")
        try:
            content_length = int(length_raw)
        except ValueError as exc:
            raise ValueError("invalid Content-Length header in stdio frame") from exc
        if content_length < 0 or content_length > MAX_STDIO_FRAME_BYTES:
            raise ValueError("Content-Length out of allowed bounds")
        body = _read_exact(stream, content_length)
        if body is None:
            return None
        return body.decode("utf-8", errors="replace"), FRAMING_CONTENT_LENGTH

    return first_line.decode("utf-8", errors="replace").rstrip("\r\n"), FRAMING_NDJSON


def encode_stdio_frame(payload: str, framing: str) -> bytes:
    """Encode a serialized JSON-RPC payload using the selected stdio framing."""

    body = payload.encode("utf-8")
    if framing == FRAMING_CONTENT_LENGTH:
        header = f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
        return header + body
    if framing == FRAMING_NDJSON:
        return body.rstrip(b"\r\n") + b"\n"
    raise ValueError(f"unsupported stdio framing: {framing!r}")


class MCPMessageProcessor:
    """Channel-aware JSON-RPC 2.0 and SSE message processor for MCP traffic."""

    def __init__(
        self,
        config: ProxyConfig,
        *,
        secret: Secret,
        policy: Policy | None = None,
        audit_logger: AuditLogger | None = None,
        max_pending_requests: int = MAX_PENDING_REQUESTS,
    ) -> None:
        if max_pending_requests <= 0:
            raise ValueError("max_pending_requests must be positive")
        self.config = config
        effective_policy = (
            policy if policy is not None else build_proxy_policy(config.level, config.on_block)
        )
        self.veil = Veil(
            secret=secret,
            level=config.level,
            scope=config.scope,
            policy=effective_policy,
            rulepacks=config.rulepacks,
        )
        self._owns_audit_logger = False
        if audit_logger is not None:
            self.audit_logger: AuditLogger | None = audit_logger
        elif config.audit_log is not None:
            self.audit_logger = AuditLogger(config.audit_log)
            self._owns_audit_logger = True
        else:
            self.audit_logger = None
        self._max_pending_requests = max_pending_requests
        self._lock = threading.Lock()
        self._pending_requests: OrderedDict[str | int, tuple[str, str | None]] = OrderedDict()

    def close(self) -> None:
        if self._owns_audit_logger and self.audit_logger is not None:
            self.audit_logger.close()
            self._owns_audit_logger = False

    def __enter__(self) -> MCPMessageProcessor:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _emit_audit(self, event: AuditEvent) -> None:
        if self.audit_logger is not None:
            self.audit_logger.emit(event)

    def _record_audit(
        self,
        *,
        event: str,
        direction: str,
        channel: str,
        action: str,
        start: float,
        findings: Sequence[Finding] = (),
        method: str | None = None,
        tool_name: str | None = None,
        request_id: Any = None,
        reason: str | None = None,
    ) -> None:
        if self.audit_logger is None:
            return
        self._emit_audit(
            build_audit_event(
                event=event,
                direction=direction,
                channel=channel,
                action=action,
                findings=findings,
                latency_ms=(time.perf_counter() - start) * 1000.0,
                scope=self.veil.scope,
                method=method,
                tool_name=tool_name,
                request_id=request_id,
                reason=reason,
            )
        )

    def _remember_request(
        self,
        request_id: Any,
        method: str | None,
        tool_name: str | None,
        request_map: dict[str | int, tuple[str | None, str | None]] | None = None,
    ) -> None:
        if not _is_valid_request_id(request_id) or not method:
            return
        if request_map is not None:
            request_map[request_id] = (method, tool_name)
            return
        with self._lock:
            if request_id in self._pending_requests:
                self._pending_requests.move_to_end(request_id)
            self._pending_requests[request_id] = (method, tool_name)
            while len(self._pending_requests) > self._max_pending_requests:
                self._pending_requests.popitem(last=False)

    def _consume_request(
        self,
        request_id: Any,
        request_map: dict[str | int, tuple[str | None, str | None]] | None = None,
    ) -> tuple[str | None, str | None]:
        if not _is_valid_request_id(request_id):
            return None, None
        if request_map is not None:
            local_entry = request_map.pop(request_id, None)
            if local_entry is None:
                return None, None
            return local_entry
        with self._lock:
            entry = self._pending_requests.pop(request_id, None)
        if entry is None:
            return None, None
        return entry

    def process_client_payload(
        self,
        raw_text: str,
        request_map: dict[str | int, tuple[str | None, str | None]] | None = None,
    ) -> tuple[str | None, str | None]:
        """Process one client-to-upstream payload.

        Returns ``(forward_payload, immediate_client_response)``:
        - Empty/whitespace input returns ``(None, None)``.
        - Safe or redacted payloads return ``(forward_json, None)``.
        - Fully blocked payloads return ``(None, json_rpc_error_json)``.
        - Mixed batches return ``(safe_batch_json, error_batch_json)``.
        """

        if not raw_text:
            return None, None
        text = raw_text.lstrip("\ufeff")
        if not text or not text.strip():
            return None, None

        try:
            parsed = json.loads(text)
        except RecursionError:
            start = time.perf_counter()
            self._record_audit(
                event="proxy.request",
                direction="client_to_upstream",
                channel=Channel.PROMPT_INPUT.value,
                action="blocked",
                start=start,
                reason="input_limit_exceeded",
            )
            return None, _compact_json(_build_limit_error_object(None, Channel.PROMPT_INPUT.value))
        except json.JSONDecodeError:
            if not self.config.redact_requests:
                return text, None
            start = time.perf_counter()
            try:
                result = self.veil.redact_text(text, channel=Channel.PROMPT_INPUT)
            except BlockedSensitiveData as exc:
                self._record_audit(
                    event="proxy.request",
                    direction="client_to_upstream",
                    channel=exc.channel,
                    action="blocked",
                    start=start,
                    findings=exc.findings,
                    reason="policy_blocked",
                )
                return None, _compact_json(_build_blocked_error_object(None, exc))
            except (ValueError, RecursionError):
                self._record_audit(
                    event="proxy.request",
                    direction="client_to_upstream",
                    channel=Channel.PROMPT_INPUT.value,
                    action="blocked",
                    start=start,
                    reason="input_limit_exceeded",
                )
                return None, _compact_json(
                    _build_limit_error_object(None, Channel.PROMPT_INPUT.value)
                )
            self._record_audit(
                event="proxy.request",
                direction="client_to_upstream",
                channel=Channel.PROMPT_INPUT.value,
                action="redacted" if result.findings else "pass",
                start=start,
                findings=result.findings,
            )
            return result.text, None

        if isinstance(parsed, dict):
            forwarded, error_obj = self._process_client_message(parsed, request_map=request_map)
            return (
                _compact_json(forwarded) if forwarded is not None else None,
                _compact_json(error_obj) if error_obj is not None else None,
            )

        if isinstance(parsed, list):
            if not parsed:
                return text, None
            forwarded_items: list[Any] = []
            error_items: list[dict[str, Any]] = []
            for item in parsed:
                if isinstance(item, dict):
                    forwarded_item, error_item = self._process_client_message(
                        item, request_map=request_map
                    )
                    if forwarded_item is not None:
                        forwarded_items.append(forwarded_item)
                    if error_item is not None:
                        error_items.append(error_item)
                elif self.config.redact_requests and isinstance(item, (str, list)):
                    start = time.perf_counter()
                    try:
                        item_result = self.veil.redact_data(item, channel=Channel.PROMPT_INPUT)
                    except BlockedSensitiveData as exc:
                        self._record_audit(
                            event="proxy.request",
                            direction="client_to_upstream",
                            channel=exc.channel,
                            action="blocked",
                            start=start,
                            findings=exc.findings,
                            reason="policy_blocked",
                        )
                        error_items.append(_build_blocked_error_object(None, exc))
                    except (ValueError, RecursionError):
                        self._record_audit(
                            event="proxy.request",
                            direction="client_to_upstream",
                            channel=Channel.PROMPT_INPUT.value,
                            action="blocked",
                            start=start,
                            reason="input_limit_exceeded",
                        )
                        error_items.append(
                            _build_limit_error_object(None, Channel.PROMPT_INPUT.value)
                        )
                    else:
                        self._record_audit(
                            event="proxy.request",
                            direction="client_to_upstream",
                            channel=Channel.PROMPT_INPUT.value,
                            action="redacted" if item_result.findings else "pass",
                            start=start,
                            findings=item_result.findings,
                        )
                        forwarded_items.append(item_result.data)
                else:
                    forwarded_items.append(item)
            forward_json = _compact_json(forwarded_items) if forwarded_items else None
            error_json = _compact_json(error_items) if error_items else None
            return forward_json, error_json

        if isinstance(parsed, str) and self.config.redact_requests:
            start = time.perf_counter()
            try:
                str_result = self.veil.redact_data(parsed, channel=Channel.PROMPT_INPUT)
            except BlockedSensitiveData as exc:
                self._record_audit(
                    event="proxy.request",
                    direction="client_to_upstream",
                    channel=exc.channel,
                    action="blocked",
                    start=start,
                    findings=exc.findings,
                    reason="policy_blocked",
                )
                return None, _compact_json(_build_blocked_error_object(None, exc))
            except (ValueError, RecursionError):
                self._record_audit(
                    event="proxy.request",
                    direction="client_to_upstream",
                    channel=Channel.PROMPT_INPUT.value,
                    action="blocked",
                    start=start,
                    reason="input_limit_exceeded",
                )
                return None, _compact_json(
                    _build_limit_error_object(None, Channel.PROMPT_INPUT.value)
                )
            self._record_audit(
                event="proxy.request",
                direction="client_to_upstream",
                channel=Channel.PROMPT_INPUT.value,
                action="redacted" if str_result.findings else "pass",
                start=start,
                findings=str_result.findings,
            )
            return _compact_json(str_result.data), None

        return text, None

    def _process_client_message(
        self,
        msg: dict[str, Any],
        request_map: dict[str | int, tuple[str | None, str | None]] | None = None,
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        start = time.perf_counter()
        raw_method = msg.get("method")
        method: str | None = raw_method if isinstance(raw_method, str) else None
        request_id = msg.get("id")
        params = msg.get("params")
        tool_name: str | None = None
        if method == "tools/call" and isinstance(params, dict):
            raw_tool_name = params.get("name")
            if isinstance(raw_tool_name, str):
                tool_name = raw_tool_name

        # Protocol handshake and keepalive methods pass through unmodified.
        if method in PASSTHROUGH_METHODS:
            self._remember_request(request_id, method, tool_name, request_map=request_map)
            self._record_audit(
                event="proxy.request",
                direction="client_to_upstream",
                channel=Channel.PROMPT_INPUT.value,
                action="pass",
                start=start,
                method=method,
                tool_name=tool_name,
                request_id=request_id,
            )
            return msg, None

        if method == "tools/call":
            channel = Channel.TOOL_CALL_ARGUMENTS
            target_payload: dict[str, Any] = {}
            if isinstance(params, dict):
                sibling_params = {k: v for k, v in params.items() if k != "name"}
                if sibling_params:
                    target_payload["params"] = sibling_params
            elif params is not None:
                target_payload["params"] = params
            for key, val in msg.items():
                if key not in ("jsonrpc", "id", "method", "params"):
                    target_payload[key] = val

            if not self.config.redact_requests or not target_payload:
                self._remember_request(request_id, method, tool_name, request_map=request_map)
                self._record_audit(
                    event="proxy.request",
                    direction="client_to_upstream",
                    channel=channel.value,
                    action="pass",
                    start=start,
                    method=method,
                    tool_name=tool_name,
                    request_id=request_id,
                )
                return msg, None

            try:
                result = self.veil.redact_data(target_payload, channel=channel)
            except BlockedSensitiveData as exc:
                self._record_audit(
                    event="proxy.request",
                    direction="client_to_upstream",
                    channel=exc.channel,
                    action="blocked",
                    start=start,
                    findings=exc.findings,
                    method=method,
                    tool_name=tool_name,
                    request_id=request_id,
                    reason="policy_blocked",
                )
                return None, _build_blocked_error_object(request_id, exc)
            except (ValueError, RecursionError):
                self._record_audit(
                    event="proxy.request",
                    direction="client_to_upstream",
                    channel=channel.value,
                    action="blocked",
                    start=start,
                    method=method,
                    tool_name=tool_name,
                    request_id=request_id,
                    reason="input_limit_exceeded",
                )
                return None, _build_limit_error_object(request_id, channel.value)

            redacted_payload = result.data
            new_msg = dict(msg)
            if "params" in target_payload:
                if isinstance(params, dict):
                    redacted_siblings = redacted_payload["params"]
                    new_params: dict[str, Any] = {}
                    for key in params:
                        if key == "name":
                            new_params[key] = params[key]
                        else:
                            new_params[key] = redacted_siblings[key]
                    new_msg["params"] = new_params
                else:
                    new_msg["params"] = redacted_payload["params"]
            for key in target_payload:
                if key != "params":
                    new_msg[key] = redacted_payload[key]
            self._remember_request(request_id, method, tool_name, request_map=request_map)
            self._record_audit(
                event="proxy.request",
                direction="client_to_upstream",
                channel=channel.value,
                action="redacted" if result.findings else "pass",
                start=start,
                findings=result.findings,
                method=method,
                tool_name=tool_name,
                request_id=request_id,
            )
            return new_msg, None

        # Client-to-upstream requests (prompts/get, sampling/createMessage, resources/read, etc.),
        # client responses to server-initiated requests, or non-JSON-RPC JSON request bodies.
        channel = Channel.PROMPT_INPUT
        client_fields = {
            k: v for k, v in msg.items() if k not in ("jsonrpc", "id", "method")
        }

        if (
            not self.config.redact_requests
            or not client_fields
            or all(v is None for v in client_fields.values())
        ):
            self._remember_request(request_id, method, tool_name, request_map=request_map)
            self._record_audit(
                event="proxy.request",
                direction="client_to_upstream",
                channel=channel.value,
                action="pass",
                start=start,
                method=method,
                tool_name=tool_name,
                request_id=request_id,
            )
            return msg, None

        try:
            result = self.veil.redact_data(client_fields, channel=channel)
        except BlockedSensitiveData as exc:
            self._record_audit(
                event="proxy.request",
                direction="client_to_upstream",
                channel=exc.channel,
                action="blocked",
                start=start,
                findings=exc.findings,
                method=method,
                tool_name=tool_name,
                request_id=request_id,
                reason="policy_blocked",
            )
            return None, _build_blocked_error_object(request_id, exc)
        except (ValueError, RecursionError):
            self._record_audit(
                event="proxy.request",
                direction="client_to_upstream",
                channel=channel.value,
                action="blocked",
                start=start,
                method=method,
                tool_name=tool_name,
                request_id=request_id,
                reason="input_limit_exceeded",
            )
            return None, _build_limit_error_object(request_id, channel.value)

        redacted_client_fields = result.data
        new_msg = {}
        for key in msg:
            if key in ("jsonrpc", "id", "method"):
                new_msg[key] = msg[key]
            else:
                new_msg[key] = redacted_client_fields[key]
        self._remember_request(request_id, method, tool_name, request_map=request_map)
        self._record_audit(
            event="proxy.request",
            direction="client_to_upstream",
            channel=channel.value,
            action="redacted" if result.findings else "pass",
            start=start,
            findings=result.findings,
            method=method,
            tool_name=tool_name,
            request_id=request_id,
        )
        return new_msg, None

    def process_upstream_payload(
        self,
        raw_text: str,
        request_map: dict[str | int, tuple[str | None, str | None]] | None = None,
    ) -> str:
        """Process and redact one upstream-to-client JSON-RPC or text payload."""

        if not raw_text:
            return raw_text
        text = raw_text.lstrip("\ufeff")
        if not text or not text.strip():
            return raw_text

        try:
            parsed = json.loads(text)
        except RecursionError:
            start = time.perf_counter()
            self._record_audit(
                event="proxy.response",
                direction="upstream_to_client",
                channel=Channel.TOOL_CALL_RESULT.value,
                action="blocked",
                start=start,
                reason="input_limit_exceeded",
            )
            return _compact_json(_build_limit_error_object(None, Channel.TOOL_CALL_RESULT.value))
        except json.JSONDecodeError:
            if not self.config.redact_responses:
                return raw_text
            start = time.perf_counter()
            try:
                result = self.veil.redact_text(text, channel=Channel.TOOL_CALL_RESULT)
            except BlockedSensitiveData as exc:
                self._record_audit(
                    event="proxy.response",
                    direction="upstream_to_client",
                    channel=exc.channel,
                    action="blocked",
                    start=start,
                    findings=exc.findings,
                    reason="policy_blocked",
                )
                return _compact_json(_build_blocked_error_object(None, exc))
            except (ValueError, RecursionError):
                self._record_audit(
                    event="proxy.response",
                    direction="upstream_to_client",
                    channel=Channel.TOOL_CALL_RESULT.value,
                    action="blocked",
                    start=start,
                    reason="input_limit_exceeded",
                )
                return _compact_json(
                    _build_limit_error_object(None, Channel.TOOL_CALL_RESULT.value)
                )
            self._record_audit(
                event="proxy.response",
                direction="upstream_to_client",
                channel=Channel.TOOL_CALL_RESULT.value,
                action="redacted" if result.findings else "pass",
                start=start,
                findings=result.findings,
            )
            return result.text

        if isinstance(parsed, dict):
            return _compact_json(self._process_upstream_message(parsed, request_map=request_map))

        if isinstance(parsed, list):
            processed: list[Any] = []
            for item in parsed:
                if isinstance(item, dict):
                    processed.append(self._process_upstream_message(item, request_map=request_map))
                elif self.config.redact_responses and isinstance(item, (str, list)):
                    start = time.perf_counter()
                    try:
                        item_result = self.veil.redact_data(item, channel=Channel.TOOL_CALL_RESULT)
                    except BlockedSensitiveData as exc:
                        self._record_audit(
                            event="proxy.response",
                            direction="upstream_to_client",
                            channel=exc.channel,
                            action="blocked",
                            start=start,
                            findings=exc.findings,
                            reason="policy_blocked",
                        )
                        processed.append(_build_blocked_error_object(None, exc))
                    except (ValueError, RecursionError):
                        self._record_audit(
                            event="proxy.response",
                            direction="upstream_to_client",
                            channel=Channel.TOOL_CALL_RESULT.value,
                            action="blocked",
                            start=start,
                            reason="input_limit_exceeded",
                        )
                        processed.append(
                            _build_limit_error_object(None, Channel.TOOL_CALL_RESULT.value)
                        )
                    else:
                        self._record_audit(
                            event="proxy.response",
                            direction="upstream_to_client",
                            channel=Channel.TOOL_CALL_RESULT.value,
                            action="redacted" if item_result.findings else "pass",
                            start=start,
                            findings=item_result.findings,
                        )
                        processed.append(item_result.data)
                else:
                    processed.append(item)
            return _compact_json(processed)

        if isinstance(parsed, str) and self.config.redact_responses:
            start = time.perf_counter()
            try:
                str_result = self.veil.redact_data(parsed, channel=Channel.TOOL_CALL_RESULT)
            except BlockedSensitiveData as exc:
                self._record_audit(
                    event="proxy.response",
                    direction="upstream_to_client",
                    channel=exc.channel,
                    action="blocked",
                    start=start,
                    findings=exc.findings,
                    reason="policy_blocked",
                )
                return _compact_json(_build_blocked_error_object(None, exc))
            except (ValueError, RecursionError):
                self._record_audit(
                    event="proxy.response",
                    direction="upstream_to_client",
                    channel=Channel.TOOL_CALL_RESULT.value,
                    action="blocked",
                    start=start,
                    reason="input_limit_exceeded",
                )
                return _compact_json(
                    _build_limit_error_object(None, Channel.TOOL_CALL_RESULT.value)
                )
            self._record_audit(
                event="proxy.response",
                direction="upstream_to_client",
                channel=Channel.TOOL_CALL_RESULT.value,
                action="redacted" if str_result.findings else "pass",
                start=start,
                findings=str_result.findings,
            )
            return _compact_json(str_result.data)

        return text

    def _process_upstream_message(
        self,
        msg: dict[str, Any],
        request_map: dict[str | int, tuple[str | None, str | None]] | None = None,
    ) -> dict[str, Any]:
        start = time.perf_counter()
        raw_method = msg.get("method")
        request_id = msg.get("id")
        tool_name: str | None = None

        if isinstance(raw_method, str):
            method: str | None = raw_method
            channel = _response_channel_for_method(method)
        else:
            method, tool_name = self._consume_request(request_id, request_map=request_map)
            channel = _response_channel_for_method(method)

        upstream_fields = {
            k: v for k, v in msg.items() if k not in ("jsonrpc", "id", "method")
        }

        if (
            not self.config.redact_responses
            or not upstream_fields
            or all(v is None for v in upstream_fields.values())
        ):
            self._record_audit(
                event="proxy.response",
                direction="upstream_to_client",
                channel=channel.value,
                action="pass",
                start=start,
                method=method,
                tool_name=tool_name,
                request_id=request_id,
            )
            return msg

        try:
            result = self.veil.redact_data(upstream_fields, channel=channel)
        except BlockedSensitiveData as exc:
            self._record_audit(
                event="proxy.response",
                direction="upstream_to_client",
                channel=exc.channel,
                action="blocked",
                start=start,
                findings=exc.findings,
                method=method,
                tool_name=tool_name,
                request_id=request_id,
                reason="policy_blocked",
            )
            return _build_blocked_error_object(request_id, exc)
        except (ValueError, RecursionError):
            self._record_audit(
                event="proxy.response",
                direction="upstream_to_client",
                channel=channel.value,
                action="blocked",
                start=start,
                method=method,
                tool_name=tool_name,
                request_id=request_id,
                reason="input_limit_exceeded",
            )
            return _build_limit_error_object(request_id, channel.value)

        redacted_upstream_fields = result.data
        new_msg: dict[str, Any] = {}
        for key in msg:
            if key in ("jsonrpc", "id", "method"):
                new_msg[key] = msg[key]
            else:
                new_msg[key] = redacted_upstream_fields[key]
        self._record_audit(
            event="proxy.response",
            direction="upstream_to_client",
            channel=channel.value,
            action="redacted" if result.findings else "pass",
            start=start,
            findings=result.findings,
            method=method,
            tool_name=tool_name,
            request_id=request_id,
        )
        return new_msg

    def process_sse_line(
        self,
        line: str,
        request_map: dict[str | int, tuple[str | None, str | None]] | None = None,
    ) -> str:
        """Redact a single SSE ``data:`` line."""

        body, ending = _split_line_ending(line)
        if not body.startswith("data:"):
            return line
        prefix, data_part = ("data: ", body[6:]) if body.startswith("data: ") else ("data:", body[5:])
        if not data_part.strip() or not self.config.redact_responses:
            return line
        return prefix + self.process_upstream_payload(data_part, request_map=request_map) + ending

    def process_sse_payload(
        self,
        text: str,
        request_map: dict[str | int, tuple[str | None, str | None]] | None = None,
    ) -> str:
        """Redact all ``data:`` events in a complete SSE payload."""

        if not text:
            return text
        redactor = _SSEStreamRedactor(self, request_map=request_map)
        chunks: list[str] = []
        for line in text.splitlines(keepends=True):
            chunks.extend(redactor.feed_line(line))
        chunks.extend(redactor.finish())
        return "".join(chunks)

    def process_stderr_line(self, line: str) -> str:
        """Redact an upstream stderr line under ``Channel.LOG_RECORD``."""

        if not self.config.redact_stderr or not line:
            return line
        body, ending = _split_line_ending(line)
        if not body:
            return line
        start = time.perf_counter()
        try:
            result = self.veil.redact_text(body, channel=Channel.LOG_RECORD)
        except BlockedSensitiveData as exc:
            self._record_audit(
                event="proxy.stderr",
                direction="upstream_to_client",
                channel=exc.channel,
                action="blocked",
                start=start,
                findings=exc.findings,
                reason="policy_blocked",
            )
            return f"[BLOCKED:{exc.channel}]" + ending
        except (ValueError, RecursionError):
            self._record_audit(
                event="proxy.stderr",
                direction="upstream_to_client",
                channel=Channel.LOG_RECORD.value,
                action="blocked",
                start=start,
                reason="input_limit_exceeded",
            )
            return f"[BLOCKED:{Channel.LOG_RECORD.value}]" + ending
        if result.findings:
            self._record_audit(
                event="proxy.stderr",
                direction="upstream_to_client",
                channel=Channel.LOG_RECORD.value,
                action="redacted",
                start=start,
                findings=result.findings,
            )
        return result.text + ending


class _SSEStreamRedactor:
    """Incremental line-by-line redactor for ``text/event-stream`` responses."""

    def __init__(
        self,
        processor: MCPMessageProcessor,
        request_map: dict[str | int, tuple[str | None, str | None]] | None = None,
    ) -> None:
        self._processor = processor
        self._request_map = request_map
        self._pending_lines: list[str] = []
        self._pending_data: list[str] = []
        self._pending_prefix = "data: "
        self._line_ending = "\n"
        self._last_ending = ""

    def feed_line(self, line: str) -> list[str]:
        body, ending = _split_line_ending(line)
        if body == "":
            emitted = self.finish()
            emitted.append(line)
            return emitted

        if body.startswith("data:") or body == "data":
            if body.startswith("data: "):
                prefix, data_part = "data: ", body[6:]
            elif body.startswith("data:"):
                prefix, data_part = "data:", body[5:]
            else:
                prefix, data_part = "data:", ""
            if not self._pending_lines:
                self._pending_prefix = prefix
                self._line_ending = ending or "\n"
            elif ending:
                self._line_ending = ending
            self._last_ending = ending
            self._pending_lines.append(line)
            self._pending_data.append(data_part)
            return []

        # Preserve non-data SSE fields (event:, id:, retry:, : comments) inside
        # the current event without prematurely dispatching accumulated data:.
        return [line]

    def finish(self) -> list[str]:
        if not self._pending_lines:
            return []
        joined = "\n".join(self._pending_data)
        prefix = self._pending_prefix
        line_sep = self._line_ending or "\n"
        last_ending = self._last_ending
        original_lines = list(self._pending_lines)
        self._pending_lines.clear()
        self._pending_data.clear()
        self._pending_prefix = "data: "
        self._line_ending = "\n"
        self._last_ending = ""

        if not joined.strip() or not self._processor.config.redact_responses:
            return original_lines

        redacted = self._processor.process_upstream_payload(
            joined,
            request_map=self._request_map,
        )
        parts = redacted.split("\n")
        if len(parts) == 1:
            return [f"{prefix}{parts[0]}{last_ending}"]
        emitted = [f"{prefix}{part}{line_sep}" for part in parts[:-1]]
        emitted.append(f"{prefix}{parts[-1]}{last_ending}")
        return emitted


def _extract_batch_request_ids(batch_json: str) -> set[str | int]:
    try:
        parsed = json.loads(batch_json)
    except json.JSONDecodeError:
        return set()
    if not isinstance(parsed, list):
        return set()
    ids: set[str | int] = set()
    for item in parsed:
        if isinstance(item, dict) and _is_valid_request_id(item.get("id")):
            ids.add(item["id"])
    return ids


def _merge_batch_errors_into_response(
    response_json: str,
    error_items: list[dict[str, Any]],
) -> str:
    if not error_items:
        return response_json
    try:
        parsed = json.loads(response_json)
    except json.JSONDecodeError:
        return response_json
    if isinstance(parsed, list):
        return _compact_json(parsed + error_items)
    if isinstance(parsed, dict):
        return _compact_json([parsed] + error_items)
    return response_json


class StdioMCPProxy:
    """Stdio MCP masking proxy bridging client stdio and an upstream subprocess."""

    def __init__(
        self,
        config: ProxyConfig,
        *,
        secret: Secret,
        policy: Policy | None = None,
        audit_logger: AuditLogger | None = None,
        client_stdin: IO[bytes] | None = None,
        client_stdout: IO[bytes] | None = None,
        client_stderr: IO[bytes] | None = None,
    ) -> None:
        if config.transport != "stdio":
            raise ValueError("StdioMCPProxy requires config.transport == 'stdio'")
        if not config.command:
            raise ValueError("command is required for stdio MCP proxy")
        self.config = config
        self._secret_bytes = normalize_secret(secret)
        self.processor = MCPMessageProcessor(
            config,
            secret=secret,
            policy=policy,
            audit_logger=audit_logger,
        )
        self._client_stdin = client_stdin
        self._client_stdout = client_stdout
        self._client_stderr = client_stderr

    def run(self) -> int:
        """Spawn the upstream MCP server, bridge traffic, and return its exit code."""

        stdin_stream = self._client_stdin if self._client_stdin is not None else sys.stdin.buffer
        stdout_stream = (
            self._client_stdout if self._client_stdout is not None else sys.stdout.buffer
        )
        stderr_stream = (
            self._client_stderr if self._client_stderr is not None else sys.stderr.buffer
        )

        child_env = _build_child_env(self._secret_bytes, self.config.secret_env)
        proc = subprocess.Popen(
            list(self.config.command),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=child_env,
            shell=False,
        )
        if proc.stdin is None or proc.stdout is None or proc.stderr is None:
            proc.kill()
            raise RuntimeError("failed to open subprocess stdio pipes")

        stdout_lock = threading.Lock()
        framing_lock = threading.Lock()
        client_framing: list[str | None] = [None]
        batch_lock = threading.Lock()
        pending_batches: list[tuple[set[str | int], list[dict[str, Any]], str]] = []

        def write_client_frame(payload: str, framing: str) -> None:
            encoded = encode_stdio_frame(payload, framing)
            with stdout_lock:
                stdout_stream.write(encoded)
                stdout_stream.flush()

        def merge_pending_batch_errors(payload: str) -> tuple[str, list[tuple[str, str]]]:
            extra_frames: list[tuple[str, str]] = []
            with batch_lock:
                if not pending_batches:
                    return payload, extra_frames
            try:
                parsed = json.loads(payload)
            except (json.JSONDecodeError, RecursionError):
                return payload, extra_frames

            if isinstance(parsed, list):
                response_ids = {
                    item["id"]
                    for item in parsed
                    if isinstance(item, dict) and _is_valid_request_id(item.get("id"))
                }
                merged_errors: list[dict[str, Any]] = []
                with batch_lock:
                    remaining: list[tuple[set[str | int], list[dict[str, Any]], str]] = []
                    for expected_ids, errors, framing in pending_batches:
                        if expected_ids & response_ids:
                            expected_ids -= response_ids
                            if not expected_ids:
                                merged_errors.extend(errors)
                                continue
                        remaining.append((expected_ids, errors, framing))
                    pending_batches[:] = remaining
                if merged_errors:
                    return _compact_json(parsed + merged_errors), extra_frames
                return payload, extra_frames

            if isinstance(parsed, dict) and _is_valid_request_id(parsed.get("id")):
                resp_id = parsed["id"]
                with batch_lock:
                    remaining = []
                    for expected_ids, errors, framing in pending_batches:
                        if resp_id in expected_ids:
                            expected_ids.discard(resp_id)
                            if not expected_ids:
                                extra_frames.append((_compact_json(errors), framing))
                                continue
                        remaining.append((expected_ids, errors, framing))
                    pending_batches[:] = remaining
            return payload, extra_frames

        def pump_upstream_stdout() -> None:
            assert proc.stdout is not None
            try:
                while True:
                    try:
                        frame = read_stdio_frame(proc.stdout)
                    except ValueError:
                        break
                    if frame is None:
                        break
                    raw_text, upstream_framing = frame
                    redacted = self.processor.process_upstream_payload(raw_text)
                    redacted, extra_frames = merge_pending_batch_errors(redacted)
                    with framing_lock:
                        reply_framing = client_framing[0] or upstream_framing
                    write_client_frame(redacted, reply_framing)
                    for extra_payload, extra_framing in extra_frames:
                        write_client_frame(extra_payload, extra_framing)
            except OSError:
                pass
            finally:
                with batch_lock:
                    leftover = list(pending_batches)
                    pending_batches.clear()
                for _expected, errors, framing in leftover:
                    try:
                        write_client_frame(_compact_json(errors), framing)
                    except OSError:
                        break

        def pump_upstream_stderr() -> None:
            assert proc.stderr is not None
            try:
                while True:
                    raw_line = proc.stderr.readline()
                    if not raw_line:
                        break
                    if self.config.redact_stderr:
                        text = raw_line.decode("utf-8", errors="replace")
                        redacted_line = self.processor.process_stderr_line(text)
                        stderr_stream.write(redacted_line.encode("utf-8"))
                    else:
                        stderr_stream.write(raw_line)
                    stderr_stream.flush()
            except OSError:
                pass

        stdout_thread = threading.Thread(target=pump_upstream_stdout, name="pyveil-mcp-stdout")
        stderr_thread = threading.Thread(target=pump_upstream_stderr, name="pyveil-mcp-stderr")
        stdout_thread.start()
        stderr_thread.start()

        interrupted = False
        try:
            while True:
                try:
                    frame = read_stdio_frame(stdin_stream)
                except ValueError:
                    break
                if frame is None:
                    break
                raw_text, framing = frame
                with framing_lock:
                    client_framing[0] = framing
                forward_payload, error_payload = self.processor.process_client_payload(raw_text)
                if forward_payload is None and error_payload is not None:
                    write_client_frame(error_payload, framing)
                    continue
                if forward_payload is not None and error_payload is not None:
                    expected_ids = _extract_batch_request_ids(forward_payload)
                    parsed_errors = json.loads(error_payload)
                    error_list = parsed_errors if isinstance(parsed_errors, list) else [parsed_errors]
                    if expected_ids:
                        with batch_lock:
                            pending_batches.append((expected_ids, error_list, framing))
                    else:
                        write_client_frame(error_payload, framing)
                if forward_payload is not None:
                    encoded = encode_stdio_frame(forward_payload, framing)
                    try:
                        proc.stdin.write(encoded)
                        proc.stdin.flush()
                    except (BrokenPipeError, OSError):
                        break
        except KeyboardInterrupt:
            interrupted = True
        finally:
            try:
                proc.stdin.close()
            except OSError:
                pass
            if interrupted and proc.poll() is None:
                proc.terminate()
            try:
                exit_code = proc.wait(timeout=self.config.timeout)
            except subprocess.TimeoutExpired:
                proc.terminate()
                try:
                    exit_code = proc.wait(timeout=min(5.0, self.config.timeout))
                except subprocess.TimeoutExpired:
                    proc.kill()
                    exit_code = proc.wait()
            stdout_thread.join(timeout=self.config.timeout)
            stderr_thread.join(timeout=self.config.timeout)
            self.processor.close()

        return 0 if interrupted else exit_code


class _ProxyHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_cls: type[BaseHTTPRequestHandler],
        *,
        config: ProxyConfig,
        processor: MCPMessageProcessor,
        upstream_target: _UpstreamTarget,
    ) -> None:
        if ":" in server_address[0]:
            self.address_family = socket.AF_INET6
        self.proxy_config = config
        self.processor = processor
        self.upstream_target = upstream_target
        super().__init__(server_address, handler_cls)
        self.require_loopback_headers = _is_loopback_host(server_address[0]) or _is_loopback_host(
            str(self.server_address[0])
        )


class _MCPHttpRequestHandler(BaseHTTPRequestHandler):
    server: _ProxyHTTPServer
    _response_started: bool = False

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _validate_loopback_headers(self) -> bool:
        if not self.server.require_loopback_headers:
            return True

        host_values = self.headers.get_all("Host") or []
        if len(host_values) > 1:
            self._send_forbidden()
            return False
        if len(host_values) == 0:
            if self.request_version != "HTTP/1.0":
                self._send_forbidden()
                return False
        elif not _is_valid_loopback_host_header(host_values[0]):
            self._send_forbidden()
            return False

        origin_values = self.headers.get_all("Origin") or []
        if len(origin_values) > 1:
            self._send_forbidden()
            return False
        if len(origin_values) == 1 and not _is_valid_loopback_origin_header(origin_values[0]):
            self._send_forbidden()
            return False

        return True

    def _send_forbidden(self) -> None:
        self.close_connection = True
        error_body = _compact_json(
            {
                "jsonrpc": "2.0",
                "id": None,
                "error": {
                    "code": JSONRPC_BLOCKED_CODE,
                    "message": "Forbidden: invalid Host or Origin header for loopback proxy",
                },
            }
        ).encode("utf-8")
        self._send_json_bytes(403, error_body)

    def _send_bad_request(self) -> None:
        self.close_connection = True
        error_body = _compact_json(
            {
                "jsonrpc": "2.0",
                "id": None,
                "error": {
                    "code": JSONRPC_BLOCKED_CODE,
                    "message": "Bad Request: invalid request path",
                },
            }
        ).encode("utf-8")
        self._send_json_bytes(400, error_body)

    def _send_unsupported_media_encoding(self) -> None:
        self.close_connection = True
        error_body = _compact_json(
            {
                "jsonrpc": "2.0",
                "id": None,
                "error": {
                    "code": JSONRPC_BLOCKED_CODE,
                    "message": "Unsupported Media Type: Content-Encoding is not supported when request redaction is enabled",
                },
            }
        ).encode("utf-8")
        self._send_json_bytes(415, error_body)

    def _send_bad_gateway(self, message: str = "Upstream MCP server unreachable") -> None:
        error_body = _compact_json(
            {
                "jsonrpc": "2.0",
                "id": None,
                "error": {
                    "code": JSONRPC_UPSTREAM_ERROR_CODE,
                    "message": message,
                },
            }
        ).encode("utf-8")
        self._send_json_bytes(502, error_body)

    def _check_request_encoding(self) -> bool:
        if not self.server.proxy_config.redact_requests:
            return True
        encodings = _parse_content_encodings(self.headers.get_all("Content-Encoding"))
        if any(enc != "identity" for enc in encodings):
            self._send_unsupported_media_encoding()
            return False
        return True

    def _prepare_client_body(
        self,
        raw_body: bytes,
        *,
        empty_as_none: bool,
        request_map: dict[str | int, tuple[str | None, str | None]],
    ) -> tuple[bool, bytes | None, list[dict[str, Any]]]:
        if not raw_body:
            return True, (None if empty_as_none else raw_body), []

        body_text = raw_body.decode("utf-8", errors="replace").lstrip("\ufeff")
        forward_payload, error_payload = self.server.processor.process_client_payload(
            body_text,
            request_map=request_map,
        )
        if forward_payload is None and error_payload is not None:
            self._send_json_bytes(
                200,
                error_payload.encode("utf-8"),
                extra_headers={"X-PyVeil-Action": "blocked"},
            )
            return False, None, []

        pending_error_items: list[dict[str, Any]] = []
        if forward_payload is not None and error_payload is not None:
            parsed_errors = json.loads(error_payload)
            if isinstance(parsed_errors, list):
                pending_error_items = parsed_errors
            elif isinstance(parsed_errors, dict):
                pending_error_items = [parsed_errors]

        forward_body = forward_payload.encode("utf-8") if forward_payload is not None else raw_body
        return True, forward_body, pending_error_items

    def do_POST(self) -> None:  # noqa: N802
        self._response_started = False
        if not self._validate_loopback_headers():
            return
        try:
            upstream_path = self._build_upstream_path()
        except _BadRequestPathError:
            self._send_bad_request()
            return
        if not self._check_request_encoding():
            return
        raw_body = self._read_request_body()
        request_map: dict[str | int, tuple[str | None, str | None]] = {}
        should_forward, forward_body, pending_error_items = self._prepare_client_body(
            raw_body,
            empty_as_none=False,
            request_map=request_map,
        )
        if not should_forward:
            return
        self._forward_to_upstream(
            "POST",
            forward_body,
            upstream_path=upstream_path,
            pending_error_items=pending_error_items,
            request_map=request_map,
        )

    def do_GET(self) -> None:  # noqa: N802
        self._response_started = False
        if not self._validate_loopback_headers():
            return
        try:
            upstream_path = self._build_upstream_path()
        except _BadRequestPathError:
            self._send_bad_request()
            return
        self._forward_to_upstream("GET", None, upstream_path=upstream_path)

    def do_DELETE(self) -> None:  # noqa: N802
        self._response_started = False
        if not self._validate_loopback_headers():
            return
        try:
            upstream_path = self._build_upstream_path()
        except _BadRequestPathError:
            self._send_bad_request()
            return
        if not self._check_request_encoding():
            return
        raw_body = self._read_request_body()
        request_map: dict[str | int, tuple[str | None, str | None]] = {}
        should_forward, forward_body, pending_error_items = self._prepare_client_body(
            raw_body,
            empty_as_none=True,
            request_map=request_map,
        )
        if not should_forward:
            return
        self._forward_to_upstream(
            "DELETE",
            forward_body,
            upstream_path=upstream_path,
            pending_error_items=pending_error_items,
            request_map=request_map,
        )

    def _read_request_body(self) -> bytes:
        transfer_encoding = (self.headers.get("Transfer-Encoding") or "").lower()
        if "chunked" in transfer_encoding:
            chunks: list[bytes] = []
            while True:
                size_line = self.rfile.readline()
                if not size_line:
                    break
                size_str = size_line.split(b";", 1)[0].strip()
                if not size_str:
                    break
                chunk_size = int(size_str, 16)
                if chunk_size == 0:
                    self.rfile.readline()
                    break
                data = self.rfile.read(chunk_size)
                chunks.append(data)
                self.rfile.read(2)
            return b"".join(chunks)

        length_header = self.headers.get("Content-Length")
        if not length_header:
            return b""
        try:
            length = int(length_header)
        except ValueError:
            return b""
        if length <= 0:
            return b""
        return self.rfile.read(length)

    def _build_upstream_path(self) -> str:
        target = self.server.upstream_target
        try:
            parsed = urlsplit(self.path)
        except ValueError:
            raise _BadRequestPathError("invalid request path") from None
        if parsed.scheme or parsed.netloc:
            raise _BadRequestPathError("invalid request path")

        req_path = parsed.path
        decoded_once = unquote(req_path)
        decoded_twice = unquote(decoded_once)
        if (
            _has_unsafe_path_components(req_path)
            or _has_unsafe_path_components(decoded_once)
            or _has_unsafe_path_components(decoded_twice)
        ):
            raise _BadRequestPathError("path traversal rejected")

        base = posixpath.normpath(target.base_path) if target.base_path else ""
        if base == "/":
            base = ""

        def _join_and_norm(part: str) -> str:
            if not base:
                joined = part or "/"
            elif part in ("", "/"):
                joined = base
            else:
                joined = base + (part if part.startswith("/") else "/" + part)
            norm = posixpath.normpath(joined)
            if norm.startswith("//"):
                norm = "/" + norm.lstrip("/")
            if not norm.startswith("/"):
                norm = "/" + norm
            return norm

        normalized = _join_and_norm(req_path)
        decoded_norm = _join_and_norm(decoded_once)
        if base:
            if not (normalized == base or normalized.startswith(base + "/")):
                raise _BadRequestPathError("request path escapes upstream base path")
            if not (decoded_norm == base or decoded_norm.startswith(base + "/")):
                raise _BadRequestPathError("request path escapes upstream base path")

        if req_path.endswith("/") and req_path != "/" and not normalized.endswith("/"):
            normalized = normalized + "/"

        if parsed.query:
            return f"{normalized}?{parsed.query}"
        return normalized

    def _build_forward_headers(self, body: bytes | None) -> dict[str, str]:
        headers: dict[str, str] = {}
        for key, value in self.headers.items():
            lower = key.lower()
            if lower in _HOP_BY_HOP_HEADERS or lower in (
                "host",
                "content-length",
                "accept-encoding",
            ):
                continue
            headers[key] = value
        headers["Accept-Encoding"] = "identity"
        if body is not None:
            headers["Content-Length"] = str(len(body))
        return headers

    def _open_upstream_connection(self) -> http.client.HTTPConnection:
        target = self.server.upstream_target
        timeout = self.server.proxy_config.timeout
        if target.scheme == "https":
            return http.client.HTTPSConnection(target.host, target.port, timeout=timeout)
        return http.client.HTTPConnection(target.host, target.port, timeout=timeout)

    def _forward_to_upstream(
        self,
        method: str,
        body: bytes | None,
        *,
        upstream_path: str | None = None,
        pending_error_items: list[dict[str, Any]] | None = None,
        request_map: dict[str | int, tuple[str | None, str | None]] | None = None,
    ) -> None:
        conn: http.client.HTTPConnection | None = None
        try:
            target_path = (
                upstream_path if upstream_path is not None else self._build_upstream_path()
            )
            conn = self._open_upstream_connection()
            forward_headers = self._build_forward_headers(body)
            conn.request(method, target_path, body=body, headers=forward_headers)
            upstream_resp = conn.getresponse()
            self._relay_upstream_response(
                upstream_resp,
                pending_error_items=pending_error_items or [],
                request_map=request_map,
            )
        except _BadRequestPathError:
            if not self._response_started:
                self._send_bad_request()
        except (OSError, http.client.HTTPException):
            if not self._response_started:
                self._send_bad_gateway()
            else:
                self.close_connection = True
        finally:
            if conn is not None:
                try:
                    conn.close()
                except OSError:
                    pass

    def _relay_upstream_response(
        self,
        upstream_resp: http.client.HTTPResponse,
        *,
        pending_error_items: list[dict[str, Any]],
        request_map: dict[str | int, tuple[str | None, str | None]] | None = None,
    ) -> None:
        content_type_header = upstream_resp.getheader("Content-Type") or ""
        media_type = content_type_header.split(";", 1)[0].strip().lower()
        encodings = _parse_content_encodings(
            [v for k, v in upstream_resp.getheaders() if k.lower() == "content-encoding"]
        )
        non_identity = [enc for enc in encodings if enc != "identity"]

        if media_type == "text/event-stream":
            if self.server.proxy_config.redact_responses and non_identity:
                self._send_bad_gateway("Upstream response Content-Encoding is unsupported")
                return
            self._relay_sse_response(
                upstream_resp,
                pending_error_items=pending_error_items,
                request_map=request_map,
            )
            return

        strip_content_encoding = False
        if self.server.proxy_config.redact_responses and non_identity:
            if non_identity == ["gzip"]:
                raw_body = upstream_resp.read()
                if raw_body:
                    try:
                        raw_body = gzip.decompress(raw_body)
                    except (OSError, EOFError, zlib.error):
                        self._send_bad_gateway("Upstream gzip response could not be decompressed")
                        return
                strip_content_encoding = True
            else:
                self._send_bad_gateway("Upstream response Content-Encoding is unsupported")
                return
        else:
            raw_body = upstream_resp.read()

        if not raw_body.strip() and pending_error_items:
            out_bytes = _compact_json(pending_error_items).encode("utf-8")
            extra_headers: dict[str, str] = {}
            for key, value in upstream_resp.getheaders():
                lower = key.lower()
                if lower in _HOP_BY_HOP_HEADERS or lower in (
                    "content-length",
                    "content-type",
                    "content-encoding",
                ):
                    continue
                extra_headers[key] = value
            self._send_json_bytes(200, out_bytes, extra_headers=extra_headers or None)
            return

        out_bytes = raw_body
        if raw_body:
            if _is_json_media_type(media_type):
                resp_text = raw_body.decode("utf-8", errors="replace").lstrip("\ufeff")
                if resp_text.strip():
                    redacted_text = self.server.processor.process_upstream_payload(
                        resp_text,
                        request_map=request_map,
                    )
                    if pending_error_items:
                        redacted_text = _merge_batch_errors_into_response(
                            redacted_text, pending_error_items
                        )
                    out_bytes = redacted_text.encode("utf-8")
            elif media_type.startswith("text/") and self.server.proxy_config.redact_responses:
                resp_text = raw_body.decode("utf-8", errors="replace").lstrip("\ufeff")
                redacted_text = self.server.processor.process_upstream_payload(
                    resp_text,
                    request_map=request_map,
                )
                if pending_error_items:
                    redacted_text = _merge_batch_errors_into_response(
                        redacted_text, pending_error_items
                    )
                out_bytes = redacted_text.encode("utf-8")
            elif media_type == "" and self.server.proxy_config.redact_responses:
                try:
                    resp_text = raw_body.decode("utf-8").lstrip("\ufeff")
                except UnicodeDecodeError:
                    resp_text = ""
                else:
                    redacted_text = self.server.processor.process_upstream_payload(
                        resp_text,
                        request_map=request_map,
                    )
                    if pending_error_items:
                        redacted_text = _merge_batch_errors_into_response(
                            redacted_text, pending_error_items
                        )
                    out_bytes = redacted_text.encode("utf-8")

        self._response_started = True
        self.send_response(upstream_resp.status)
        for key, value in upstream_resp.getheaders():
            lower = key.lower()
            if lower in _HOP_BY_HOP_HEADERS or lower == "content-length":
                continue
            if strip_content_encoding and lower == "content-encoding":
                continue
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(out_bytes)))
        self.end_headers()
        if out_bytes:
            self.wfile.write(out_bytes)
            self.wfile.flush()

    def _relay_sse_response(
        self,
        upstream_resp: http.client.HTTPResponse,
        *,
        pending_error_items: list[dict[str, Any]],
        request_map: dict[str | int, tuple[str | None, str | None]] | None = None,
    ) -> None:
        self._response_started = True
        self.send_response(upstream_resp.status)
        has_cache_control = False
        for key, value in upstream_resp.getheaders():
            lower = key.lower()
            if lower in _HOP_BY_HOP_HEADERS or lower == "content-length":
                continue
            if lower == "cache-control":
                has_cache_control = True
            self.send_header(key, value)
        if not has_cache_control:
            self.send_header("Cache-Control", "no-cache")
        self.end_headers()

        redactor = _SSEStreamRedactor(self.server.processor, request_map=request_map)

        def write_chunks(chunks: list[str]) -> None:
            for chunk in chunks:
                self.wfile.write(chunk.encode("utf-8"))
            if chunks:
                self.wfile.flush()

        try:
            while True:
                raw_line = upstream_resp.readline()
                if not raw_line:
                    break
                line = raw_line.decode("utf-8", errors="replace")
                write_chunks(redactor.feed_line(line))
            write_chunks(redactor.finish())
            if pending_error_items:
                write_chunks(["data: " + _compact_json(pending_error_items) + "\n\n"])
        except (BrokenPipeError, ConnectionResetError, OSError, http.client.HTTPException):
            self.close_connection = True

    def _send_json_bytes(
        self,
        status: int,
        payload: bytes,
        *,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self._response_started = True
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        if extra_headers:
            for key, value in extra_headers.items():
                self.send_header(key, value)
        self.end_headers()
        self.wfile.write(payload)
        self.wfile.flush()


class HttpMCPProxy:
    """Streamable HTTP and SSE MCP masking proxy backed by ``ThreadingHTTPServer``."""

    def __init__(
        self,
        config: ProxyConfig,
        *,
        secret: Secret,
        policy: Policy | None = None,
        audit_logger: AuditLogger | None = None,
    ) -> None:
        if config.transport != "http":
            raise ValueError("HttpMCPProxy requires config.transport == 'http'")
        if not config.upstream:
            raise ValueError("upstream URL is required for HTTP MCP proxy")
        self.config = config
        self._upstream_target = parse_upstream_url(config.upstream)
        listen_addr = parse_listen_address(config.listen)
        self.processor = MCPMessageProcessor(
            config,
            secret=secret,
            policy=policy,
            audit_logger=audit_logger,
        )
        try:
            self.server = _ProxyHTTPServer(
                listen_addr,
                _MCPHttpRequestHandler,
                config=config,
                processor=self.processor,
                upstream_target=self._upstream_target,
            )
        except Exception:
            self.processor.close()
            raise
        self._closed = False

    @property
    def server_address(self) -> tuple[str, int]:
        addr = self.server.server_address
        return (str(addr[0]), int(addr[1]))

    @property
    def base_url(self) -> str:
        host, port = self.server_address
        if ":" in host and not host.startswith("["):
            return f"http://[{host}]:{port}"
        return f"http://{host}:{port}"

    def serve_forever(self, poll_interval: float = 0.5) -> None:
        self.server.serve_forever(poll_interval=poll_interval)

    def shutdown(self) -> None:
        self.server.shutdown()

    def server_close(self) -> None:
        if not self._closed:
            self._closed = True
            self.server.server_close()
            self.processor.close()

    def __enter__(self) -> HttpMCPProxy:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.server_close()


def run_proxy(
    config: ProxyConfig,
    *,
    secret: Secret,
    policy: Policy | None = None,
    audit_logger: AuditLogger | None = None,
) -> int:
    """Run the configured MCP stdio or HTTP masking proxy."""

    if config.transport == "stdio":
        proxy = StdioMCPProxy(
            config,
            secret=secret,
            policy=policy,
            audit_logger=audit_logger,
        )
        return proxy.run()
    if config.transport == "http":
        http_proxy = HttpMCPProxy(
            config,
            secret=secret,
            policy=policy,
            audit_logger=audit_logger,
        )
        try:
            http_proxy.serve_forever()
        except KeyboardInterrupt:
            return 0
        finally:
            http_proxy.server_close()
        return 0
    raise ValueError(f"unsupported transport {config.transport!r}")


__all__ = [
    "FRAMING_CONTENT_LENGTH",
    "FRAMING_NDJSON",
    "HttpMCPProxy",
    "JSONRPC_BLOCKED_CODE",
    "JSONRPC_UPSTREAM_ERROR_CODE",
    "MAX_PENDING_REQUESTS",
    "MCPMessageProcessor",
    "PASSTHROUGH_METHODS",
    "ProxyConfig",
    "StdioMCPProxy",
    "build_proxy_policy",
    "encode_stdio_frame",
    "parse_listen_address",
    "parse_upstream_url",
    "read_stdio_frame",
    "run_proxy",
]
