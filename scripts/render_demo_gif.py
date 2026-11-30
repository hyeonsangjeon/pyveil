from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

from PIL import Image, ImageDraw, ImageFont

# Reproducible 30-second dark-terminal demo GIF generator for pyveil v0.4.0.
#
# Executes the real local pyveil CLI (`sys.executable -m pyveil ...`) with a
# clearly labeled synthetic demo secret to capture authentic outputs across:
#   1. PreToolUse Hook blocking Read /app/.env (`permissionDecision: "deny"`)
#   2. MCP Proxy fail-closed JSON-RPC -32001 block (0 upstream forwards)
#   3. MCP Proxy + `--rulepack kr` in-flight Korean & global PII redaction
#   4. Raw-free JSONL audit log verification (0 raw sensitive values leaked)
#
# Usage:
#   uv run --with pillow python scripts/render_demo_gif.py

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUTPUT = ROOT / "docs" / "media" / "pyveil-v04-demo.gif"
BENCHMARK_PATH = ROOT / "evaluation" / "benchmark-results.json"

MAX_GIF_BYTES = 450 * 1024  # 460,800 bytes (below 512 KiB CI binary guard)
CANVAS_WIDTH = 900
CANVAS_HEIGHT = 520

# Clearly labeled synthetic demo values (never real credentials or PII).
DEMO_SECRET = "pyveil-synthetic-demo-secret-only"
SYNTHETIC_ENV_PATH = "/app/.env"
SYNTHETIC_API_KEY = "sk-proj-DEMO_ONLY_000000000000000000"
SYNTHETIC_EMAIL = "minjun@example.com"
SYNTHETIC_KR_RRN = "900101-1234568"
SYNTHETIC_KR_BANK_NUMBER = "110-123-456789"
SYNTHETIC_KR_BANK_LABEL = "KB 국민은행"
SYNTHETIC_KR_BANK_FULL = f"{SYNTHETIC_KR_BANK_LABEL} {SYNTHETIC_KR_BANK_NUMBER}"

# Dark terminal palette (flat fills for crisp 64-color GIF compression).
Color = tuple[int, int, int]
BG_OUTER: Color = (7, 11, 16)
BG_WINDOW: Color = (13, 17, 23)
BG_CHROME: Color = (22, 27, 34)
BG_STEPPER: Color = (15, 21, 30)
BG_CARD: Color = (20, 27, 37)
BG_CARD_RED: Color = (35, 19, 25)
BG_CARD_GREEN: Color = (15, 33, 25)
BG_CARD_AMBER: Color = (34, 27, 16)
BG_PILL_ACTIVE: Color = (20, 39, 54)
BORDER_COLOR: Color = (48, 54, 61)
DIVIDER_COLOR: Color = (33, 38, 45)
TEXT_PRIMARY: Color = (235, 242, 250)
TEXT_MUTED: Color = (139, 148, 158)
TEXT_DIM: Color = (99, 110, 123)
CYAN: Color = (34, 211, 238)
VIOLET: Color = (167, 139, 250)
GREEN: Color = (74, 222, 128)
RED: Color = (251, 113, 133)
AMBER: Color = (251, 191, 36)
TRAFFIC_RED: Color = (255, 95, 86)
TRAFFIC_YELLOW: Color = (255, 189, 46)
TRAFFIC_GREEN: Color = (39, 201, 63)

Span = tuple[str, Color, bool]

STEPS: tuple[str, ...] = (
    "1  PreToolUse Hook",
    "2  MCP Fail-Closed",
    "3  KR PII Redact",
    "4  Raw-Free Audit",
)

UPSTREAM_MCP_SERVER_SCRIPT = """
import json
import sys

for raw_line in sys.stdin:
    line = raw_line.strip()
    if not line:
        continue
    msg = json.loads(line)
    req_id = msg.get("id")
    if msg.get("method") != "tools/call":
        continue
    params = msg.get("params") or {}
    tool_name = params.get("name")
    if tool_name == "http_post":
        raise SystemExit("FAIL: blocked tool call reached upstream MCP server")
    if tool_name == "get_customer":
        response = {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "structuredContent": {
                    "email": "minjun@example.com",
                    "kr_rrn": "900101-1234568",
                    "bank": "KB 국민은행 110-123-456789",
                    "api_key": "sk-proj-DEMO_ONLY_000000000000000000",
                }
            },
        }
        sys.stdout.write(json.dumps(response, ensure_ascii=False) + "\\n")
        sys.stdout.flush()
"""


@dataclass(frozen=True)
class CapturedDemo:
    version: str
    runtime_dependency_count: int
    median_ms_per_doc: float
    hook_exit_code: int
    hook_response: dict[str, Any]
    hook_audit_raw: str
    hook_audit: dict[str, Any]
    proxy_block_response: dict[str, Any]
    proxy_kr_response: dict[str, Any]
    proxy_block_audit_raw: str
    proxy_block_audit: dict[str, Any]
    proxy_kr_audit_raw: str
    proxy_kr_audit: dict[str, Any]


@dataclass(frozen=True)
class CardBlock:
    lines: list[list[Span]]
    bg_color: Color
    accent_color: Color
    line_height: int = 21
    pad_y: int = 7


@dataclass(frozen=True)
class FrameSpec:
    step_index: int
    status_badge: str
    status_color: Color
    status_detail: str
    items: list[list[Span] | CardBlock | int]
    duration_cs: int  # centiseconds (1 cs = 10ms)
    cursor_at: tuple[int, int] | None = None  # (item_idx, line_idx)


class FontBundle:
    """Monospace + Hangul fallback font bundle with baseline-aligned glyph rendering."""

    def __init__(self) -> None:
        self.mono_reg = self._load_first(
            [
                ("/System/Library/Fonts/Menlo.ttc", 0),
                ("/System/Library/Fonts/Monaco.ttf", 0),
                ("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", 0),
            ],
            size=14,
        )
        self.mono_bold = self._load_first(
            [
                ("/System/Library/Fonts/Menlo.ttc", 1),
                ("/System/Library/Fonts/Menlo.ttc", 0),
                ("/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf", 0),
            ],
            size=14,
        )
        self.mono_sm = self._load_first(
            [
                ("/System/Library/Fonts/Menlo.ttc", 0),
                ("/System/Library/Fonts/Monaco.ttf", 0),
                ("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", 0),
            ],
            size=12,
        )
        self.mono_sm_bold = self._load_first(
            [
                ("/System/Library/Fonts/Menlo.ttc", 1),
                ("/System/Library/Fonts/Menlo.ttc", 0),
                ("/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf", 0),
            ],
            size=12,
        )
        self.kr_reg = self._load_first(
            [
                ("/System/Library/Fonts/AppleSDGothicNeo.ttc", 0),
                ("/System/Library/Fonts/Supplemental/AppleGothic.ttf", 0),
                ("/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc", 0),
            ],
            size=14,
        )
        self.kr_bold = self._load_first(
            [
                ("/System/Library/Fonts/AppleSDGothicNeo.ttc", 6),
                ("/System/Library/Fonts/AppleSDGothicNeo.ttc", 0),
                ("/System/Library/Fonts/Supplemental/AppleGothic.ttf", 0),
            ],
            size=14,
        )
        self.mono_ascent = self.mono_reg.getmetrics()[0]
        self.kr_ascent = self.kr_reg.getmetrics()[0]
        self.kr_y_offset = self.mono_ascent - self.kr_ascent

    @staticmethod
    def _load_first(candidates: Sequence[tuple[str, int]], size: int) -> ImageFont.FreeTypeFont:
        for path, index in candidates:
            if Path(path).is_file():
                return ImageFont.truetype(path, size=size, index=index)
        raise FileNotFoundError(f"No suitable font found among: {candidates!r}")

    @staticmethod
    def _is_hangul(char: str) -> bool:
        code = ord(char)
        return (
            0xAC00 <= code <= 0xD7A3
            or 0x1100 <= code <= 0x11FF
            or 0x3130 <= code <= 0x318F
        )

    def split_runs(self, text: str) -> list[tuple[str, bool]]:
        if not text:
            return []
        runs: list[tuple[str, bool]] = []
        buf: list[str] = [text[0]]
        current_kr = self._is_hangul(text[0])
        for ch in text[1:]:
            is_kr = self._is_hangul(ch)
            if is_kr == current_kr:
                buf.append(ch)
            else:
                runs.append(("".join(buf), current_kr))
                buf = [ch]
                current_kr = is_kr
        runs.append(("".join(buf), current_kr))
        return runs

    def draw_spans(
        self,
        draw: ImageDraw.ImageDraw,
        x: float,
        y: float,
        spans: Sequence[Span],
    ) -> float:
        cursor_x = x
        for text, color, bold in spans:
            if not text:
                continue
            for run_text, is_kr in self.split_runs(text):
                if is_kr:
                    font = self.kr_bold if bold else self.kr_reg
                    draw.text((cursor_x, y + self.kr_y_offset), run_text, font=font, fill=color)
                else:
                    font = self.mono_bold if bold else self.mono_reg
                    draw.text((cursor_x, y), run_text, font=font, fill=color)
                cursor_x += font.getlength(run_text)
        return cursor_x


def load_measured_metadata() -> tuple[str, int, float]:
    """Read exact measured version, dependency count, and median latency from benchmark JSON."""
    data = json.loads(BENCHMARK_PATH.read_text(encoding="utf-8"))
    pyveil_metrics = data["tools"]["pyveil"]
    return (
        str(pyveil_metrics["version"]),
        int(pyveil_metrics["runtime_dependency_count"]),
        float(pyveil_metrics["warm_redaction_latency"]["median_ms_per_doc"]),
    )


def capture_real_demo_outputs() -> CapturedDemo:
    """Execute real local pyveil CLI commands and verify zero raw sensitive leaks."""
    measured_version, runtime_deps, median_ms_per_doc = load_measured_metadata()

    env = dict(os.environ)
    env["PYVEIL_SECRET"] = DEMO_SECRET
    env["PYTHONUTF8"] = "1"
    python_path = env.get("PYTHONPATH")
    env["PYTHONPATH"] = str(ROOT) if not python_path else f"{ROOT}{os.pathsep}{python_path}"

    # Verify CLI version matches measured benchmark metadata.
    ver_proc = subprocess.run(
        [sys.executable, "-m", "pyveil", "--version"],
        text=True,
        capture_output=True,
        env=env,
        check=True,
    )
    cli_version = ver_proc.stdout.strip().split()[-1]
    if cli_version != measured_version:
        raise RuntimeError(
            f"CLI version {cli_version!r} differs from benchmark metadata {measured_version!r}"
        )

    # Scene 1: Real PreToolUse hook blocking Read /app/.env.
    hook_payload = {
        "hook_event_name": "PreToolUse",
        "tool_name": "Read",
        "tool_use_id": "toolu_01",
        "tool_input": {"file_path": SYNTHETIC_ENV_PATH},
    }
    hook_proc = subprocess.run(
        [sys.executable, "-m", "pyveil", "hook", "pre-tool-use", "--audit-log", "stderr"],
        input=json.dumps(hook_payload),
        text=True,
        capture_output=True,
        env=env,
        check=False,
    )
    if hook_proc.returncode != 0:
        raise RuntimeError(
            f"pyveil hook pre-tool-use failed (exit {hook_proc.returncode}): {hook_proc.stderr}"
        )
    hook_response = json.loads(hook_proc.stdout.strip())
    hook_audit_lines = [line for line in hook_proc.stderr.splitlines() if line.strip()]
    if len(hook_audit_lines) != 1:
        raise RuntimeError(f"Expected 1 hook audit line, got {len(hook_audit_lines)}")
    hook_audit_raw = hook_audit_lines[0]
    hook_audit = json.loads(hook_audit_raw)

    if hook_response.get("hookSpecificOutput", {}).get("permissionDecision") != "deny":
        raise RuntimeError(f"Expected permissionDecision='deny', got: {hook_response!r}")
    if SYNTHETIC_ENV_PATH in hook_proc.stdout or SYNTHETIC_ENV_PATH in hook_audit_raw:
        raise RuntimeError("Sensitive path leaked into hook output or audit log")

    # Scenes 2 & 3: Real MCP stdio proxy with --rulepack kr and --audit-log stderr.
    req_block = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "http_post",
            "arguments": {"body": f"OPENAI_API_KEY={SYNTHETIC_API_KEY}"},
        },
    }
    req_kr = {
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "get_customer",
            "arguments": {"customer_id": "CUST-42"},
        },
    }
    proxy_stdin = (
        json.dumps(req_block, ensure_ascii=False)
        + "\n"
        + json.dumps(req_kr, ensure_ascii=False)
        + "\n"
    )
    proxy_proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "pyveil",
            "proxy",
            "--rulepack",
            "kr",
            "--audit-log",
            "stderr",
            "--",
            sys.executable,
            "-u",
            "-c",
            UPSTREAM_MCP_SERVER_SCRIPT,
        ],
        input=proxy_stdin,
        text=True,
        capture_output=True,
        env=env,
        check=False,
    )
    if proxy_proc.returncode != 0:
        raise RuntimeError(
            f"pyveil proxy failed (exit {proxy_proc.returncode}): {proxy_proc.stderr}"
        )

    stdout_lines = [line for line in proxy_proc.stdout.splitlines() if line.strip()]
    if len(stdout_lines) != 2:
        raise RuntimeError(f"Expected 2 proxy JSON-RPC responses, got {len(stdout_lines)}")
    proxy_block_response = json.loads(stdout_lines[0])
    proxy_kr_response = json.loads(stdout_lines[1])

    if proxy_block_response.get("error", {}).get("code") != -32001:
        raise RuntimeError(f"Expected JSON-RPC -32001 block, got: {proxy_block_response!r}")

    masked_record = proxy_kr_response.get("result", {}).get("structuredContent", {})
    for field, prefix in (
        ("email", "[EMAIL:"),
        ("kr_rrn", "[KR_RRN:"),
        ("bank", f"{SYNTHETIC_KR_BANK_LABEL} [KR_BANK_ACCOUNT:"),
        ("api_key", "[API_KEY:"),
    ):
        value = str(masked_record.get(field, ""))
        if not value.startswith(prefix):
            raise RuntimeError(f"Field {field!r} was not masked as expected: {value!r}")

    audit_lines = [line for line in proxy_proc.stderr.splitlines() if line.strip()]
    parsed_proxy_audits = [(line, json.loads(line)) for line in audit_lines]
    block_audits = [
        pair
        for pair in parsed_proxy_audits
        if pair[1].get("event") == "proxy.request" and pair[1].get("action") == "blocked"
    ]
    kr_audits = [
        pair
        for pair in parsed_proxy_audits
        if pair[1].get("event") == "proxy.response" and pair[1].get("action") == "redacted"
    ]
    if len(block_audits) != 1 or len(kr_audits) != 1:
        raise RuntimeError(f"Unexpected proxy audit records: {audit_lines!r}")

    proxy_block_audit_raw, proxy_block_audit = block_audits[0]
    proxy_kr_audit_raw, proxy_kr_audit = kr_audits[0]

    # Strict zero-raw-value verification across all captured outputs and audit logs.
    raw_sensitive_values = (
        SYNTHETIC_ENV_PATH,
        SYNTHETIC_API_KEY,
        SYNTHETIC_EMAIL,
        SYNTHETIC_KR_RRN,
        SYNTHETIC_KR_BANK_NUMBER,
    )
    all_protected_text = "\n".join(
        [
            hook_proc.stdout,
            proxy_proc.stdout,
            hook_audit_raw,
            proxy_block_audit_raw,
            proxy_kr_audit_raw,
        ]
    )
    for raw_val in raw_sensitive_values:
        if raw_val in all_protected_text:
            raise RuntimeError(f"Raw synthetic value leaked into output/audit: {raw_val!r}")

    return CapturedDemo(
        version=cli_version,
        runtime_dependency_count=runtime_deps,
        median_ms_per_doc=median_ms_per_doc,
        hook_exit_code=hook_proc.returncode,
        hook_response=hook_response,
        hook_audit_raw=hook_audit_raw,
        hook_audit=hook_audit,
        proxy_block_response=proxy_block_response,
        proxy_kr_response=proxy_kr_response,
        proxy_block_audit_raw=proxy_block_audit_raw,
        proxy_block_audit=proxy_block_audit,
        proxy_kr_audit_raw=proxy_kr_audit_raw,
        proxy_kr_audit=proxy_kr_audit,
    )


def _typing_slices(spans: list[Span], step_chars: int) -> list[list[Span]]:
    """Build incremental prefix snapshots of a styled span line for typing animation."""
    total_len = sum(len(text) for text, _, _ in spans)
    snapshots: list[list[Span]] = []
    shown = step_chars
    while shown < total_len:
        snapshots.append(_slice_spans(spans, shown))
        shown += step_chars
    snapshots.append(spans)
    return snapshots


def _slice_spans(spans: Sequence[Span], limit: int) -> list[Span]:
    out: list[Span] = []
    remaining = limit
    for text, color, bold in spans:
        if remaining <= 0:
            break
        if len(text) <= remaining:
            out.append((text, color, bold))
            remaining -= len(text)
        else:
            out.append((text[:remaining], color, bold))
            remaining = 0
    return out


def _audit_projection(record: dict[str, Any]) -> dict[str, Any]:
    return {
        "event": record["event"],
        "tool": record.get("tool_name"),
        "action": record["action"],
        "entity_counts": record["entity_counts"],
        "latency_ms": record["latency_ms"],
    }


def _styled_audit_card(record: dict[str, Any]) -> CardBlock:
    proj = _audit_projection(record)
    action = str(proj["action"])
    is_blocked = action == "blocked"
    action_color = RED if is_blocked else GREEN
    accent = RED if is_blocked else GREEN
    bg = BG_CARD_RED if is_blocked else BG_CARD_GREEN
    counts_json = json.dumps(proj["entity_counts"], ensure_ascii=False, separators=(",", ":"))
    latency_str = json.dumps(proj["latency_ms"])

    line1: list[Span] = [
        ("{", TEXT_MUTED, False),
        ('"event"', VIOLET, False),
        (":", TEXT_MUTED, False),
        (json.dumps(proj["event"]), CYAN, True),
        (",", TEXT_MUTED, False),
        ('"tool"', VIOLET, False),
        (":", TEXT_MUTED, False),
        (json.dumps(proj["tool"]), TEXT_PRIMARY, False),
        (",", TEXT_MUTED, False),
        ('"action"', VIOLET, False),
        (":", TEXT_MUTED, False),
        (json.dumps(action), action_color, True),
        (",", TEXT_MUTED, False),
    ]

    if len(counts_json) <= 36:
        line2: list[Span] = [
            (" ", TEXT_PRIMARY, False),
            ('"entity_counts"', VIOLET, False),
            (":", TEXT_MUTED, False),
            (counts_json, AMBER, True),
            (",", TEXT_MUTED, False),
            ('"latency_ms"', VIOLET, False),
            (":", TEXT_MUTED, False),
            (latency_str, CYAN, False),
            ("}", TEXT_MUTED, False),
        ]
        lines = [line1, line2]
    else:
        line2 = [
            (" ", TEXT_PRIMARY, False),
            ('"entity_counts"', VIOLET, False),
            (":", TEXT_MUTED, False),
            (counts_json, AMBER, True),
            (",", TEXT_MUTED, False),
        ]
        line3: list[Span] = [
            (" ", TEXT_PRIMARY, False),
            ('"latency_ms"', VIOLET, False),
            (":", TEXT_MUTED, False),
            (latency_str, CYAN, False),
            ("}", TEXT_MUTED, False),
        ]
        lines = [line1, line2, line3]

    return CardBlock(lines=lines, bg_color=bg, accent_color=accent, line_height=19, pad_y=6)


def build_storyboard(demo: CapturedDemo) -> list[FrameSpec]:
    """Assemble ~27.5s storyboard from real captured CLI outputs."""
    frames: list[FrameSpec] = []

    # ------------------------------------------------------------------
    # SCENE 1: PreToolUse Hook blocks Read /app/.env (~6.3s)
    # ------------------------------------------------------------------
    s1_header: list[Span] = [
        ("# 1. PreToolUse Hook", CYAN, True),
        (" — agent attempts Read /app/.env", TEXT_MUTED, False),
    ]
    s1_cmd_1: list[Span] = [
        ("$ ", CYAN, True),
        ("echo ", TEXT_PRIMARY, False),
        ('\'{"hook_event_name":"PreToolUse","tool_name":"Read",', TEXT_MUTED, False),
    ]
    s1_cmd_2: list[Span] = [
        ('        "tool_input":{"file_path":', TEXT_MUTED, False),
        ('"/app/.env"', RED, True),
        ("}}' \\", TEXT_MUTED, False),
    ]
    s1_cmd_3: list[Span] = [
        ("  | ", TEXT_MUTED, False),
        ("pyveil hook pre-tool-use", VIOLET, True),
        (" --audit-log audit.jsonl", AMBER, False),
    ]

    hook_out = demo.hook_response["hookSpecificOutput"]
    decision = str(hook_out["permissionDecision"])
    reason = str(hook_out["permissionDecisionReason"])
    reason_prefix, sep, reason_tag = reason.partition("(")

    s1_card_lines: list[list[Span]] = [
        [
            ("✗ DENIED", RED, True),
            (f"  ·  exit {demo.hook_exit_code}  ·  blocked before file read", TEXT_MUTED, False),
        ],
        [("{", TEXT_MUTED, False)],
        [
            ('  "hookSpecificOutput"', VIOLET, False),
            (": {", TEXT_MUTED, False),
        ],
        [
            ('    "hookEventName"', VIOLET, False),
            (": ", TEXT_MUTED, False),
            (json.dumps(hook_out["hookEventName"]), TEXT_PRIMARY, False),
            (",", TEXT_MUTED, False),
        ],
        [
            ('    "permissionDecision"', VIOLET, False),
            (": ", TEXT_MUTED, False),
            (json.dumps(decision), RED, True),
            (",", TEXT_MUTED, False),
        ],
        [
            ('    "permissionDecisionReason"', VIOLET, False),
            (":", TEXT_MUTED, False),
        ],
        [
            ('      "', TEXT_MUTED, False),
            (reason_prefix, TEXT_PRIMARY, False),
            (f"{sep}{reason_tag}" if sep else "", AMBER, True),
            ('"', TEXT_MUTED, False),
        ],
        [("  }", TEXT_MUTED, False)],
        [("}", TEXT_MUTED, False)],
    ]
    s1_footer: list[Span] = [
        ("✓ ", GREEN, True),
        ("Raw path ", TEXT_MUTED, False),
        ("/app/.env", TEXT_PRIMARY, False),
        (" never echoed; secret never reaches LLM context.", TEXT_MUTED, False),
    ]

    # Scene 1 intro + typing command
    frames.append(
        FrameSpec(
            step_index=0,
            status_badge="RUNNING",
            status_color=CYAN,
            status_detail="Agent calls PreToolUse hook before reading /app/.env",
            items=[s1_header, 10, [("$ ", CYAN, True)]],
            duration_cs=30,
            cursor_at=(2, 0),
        )
    )
    for prefix in _typing_slices(s1_cmd_1, step_chars=12):
        frames.append(
            FrameSpec(
                step_index=0,
                status_badge="RUNNING",
                status_color=CYAN,
                status_detail="Agent calls PreToolUse hook before reading /app/.env",
                items=[s1_header, 10, prefix],
                duration_cs=8,
                cursor_at=(2, 0),
            )
        )
    for prefix in _typing_slices(s1_cmd_2, step_chars=12):
        frames.append(
            FrameSpec(
                step_index=0,
                status_badge="RUNNING",
                status_color=CYAN,
                status_detail="Agent calls PreToolUse hook before reading /app/.env",
                items=[s1_header, 10, s1_cmd_1, prefix],
                duration_cs=8,
                cursor_at=(3, 0),
            )
        )
    for prefix in _typing_slices(s1_cmd_3, step_chars=10):
        frames.append(
            FrameSpec(
                step_index=0,
                status_badge="RUNNING",
                status_color=CYAN,
                status_detail="Agent calls PreToolUse hook before reading /app/.env",
                items=[s1_header, 10, s1_cmd_1, s1_cmd_2, prefix],
                duration_cs=8,
                cursor_at=(4, 0),
            )
        )
    # Brief beat before output reveal
    frames.append(
        FrameSpec(
            step_index=0,
            status_badge="RUNNING",
            status_color=CYAN,
            status_detail="Evaluating path_guard policy locally...",
            items=[s1_header, 10, s1_cmd_1, s1_cmd_2, s1_cmd_3],
            duration_cs=24,
        )
    )
    # Output reveal (header -> JSON -> footer hold)
    frames.append(
        FrameSpec(
            step_index=0,
            status_badge="BLOCKED",
            status_color=RED,
            status_detail=f"permissionDecision=deny (exit {demo.hook_exit_code}) · dotenv_file blocked",
            items=[
                s1_header,
                10,
                s1_cmd_1,
                s1_cmd_2,
                s1_cmd_3,
                12,
                CardBlock(lines=s1_card_lines[:4], bg_color=BG_CARD_RED, accent_color=RED),
            ],
            duration_cs=16,
        )
    )
    frames.append(
        FrameSpec(
            step_index=0,
            status_badge="BLOCKED",
            status_color=RED,
            status_detail=f"permissionDecision=deny (exit {demo.hook_exit_code}) · dotenv_file blocked",
            items=[
                s1_header,
                10,
                s1_cmd_1,
                s1_cmd_2,
                s1_cmd_3,
                12,
                CardBlock(lines=s1_card_lines, bg_color=BG_CARD_RED, accent_color=RED),
            ],
            duration_cs=26,
        )
    )
    frames.append(
        FrameSpec(
            step_index=0,
            status_badge="BLOCKED",
            status_color=RED,
            status_detail=f"permissionDecision=deny (exit {demo.hook_exit_code}) · dotenv_file blocked",
            items=[
                s1_header,
                10,
                s1_cmd_1,
                s1_cmd_2,
                s1_cmd_3,
                12,
                CardBlock(lines=s1_card_lines, bg_color=BG_CARD_RED, accent_color=RED),
                12,
                s1_footer,
            ],
            duration_cs=410,
        )
    )

    # ------------------------------------------------------------------
    # SCENE 2: MCP Proxy Fail-Closed blocks OPENAI_API_KEY (~6.4s)
    # ------------------------------------------------------------------
    s2_header: list[Span] = [
        ("# 2. MCP Proxy (fail-closed)", CYAN, True),
        (" — block synthetic API key in tools/call", TEXT_MUTED, False),
    ]
    s2_cmd: list[Span] = [
        ("$ ", CYAN, True),
        ("pyveil proxy", VIOLET, True),
        (" --rulepack kr --audit-log audit.jsonl ", AMBER, False),
        ("-- mcp-server", TEXT_PRIMARY, False),
    ]
    s2_req_card = CardBlock(
        lines=[
            [
                ("-> Client MCP ", CYAN, True),
                ('tools/call "http_post"', TEXT_PRIMARY, True),
                ("  (id: 1)", TEXT_MUTED, False),
            ],
            [
                ('   arguments: {"body": "OPENAI_API_KEY=', TEXT_MUTED, False),
                (SYNTHETIC_API_KEY, RED, True),
                ('"}', TEXT_MUTED, False),
            ],
        ],
        bg_color=BG_CARD,
        accent_color=CYAN,
        line_height=20,
        pad_y=7,
    )

    err = demo.proxy_block_response["error"]
    err_code = int(err["code"])
    err_msg = str(err["message"])
    err_data = err["data"]
    counts_str = json.dumps(err_data["entity_counts"], separators=(",", ":"))
    rules_str = json.dumps(err_data["rule_ids"], separators=(",", ":"))

    s2_err_card = CardBlock(
        lines=[
            [
                (f"✗ BLOCKED ({err_code})", RED, True),
                ("  ·  0 requests forwarded to upstream MCP server", TEXT_MUTED, False),
            ],
            [("{", TEXT_MUTED, False)],
            [
                ('  "jsonrpc"', VIOLET, False),
                (': "2.0",  ', TEXT_PRIMARY, False),
                ('"id"', VIOLET, False),
                (": 1,", TEXT_PRIMARY, False),
            ],
            [
                ('  "error"', VIOLET, False),
                (": {", TEXT_MUTED, False),
            ],
            [
                ('    "code"', VIOLET, False),
                (": ", TEXT_MUTED, False),
                (str(err_code), RED, True),
                (",", TEXT_MUTED, False),
            ],
            [
                ('    "message"', VIOLET, False),
                (": ", TEXT_MUTED, False),
                (json.dumps(err_msg), TEXT_PRIMARY, False),
                (",", TEXT_MUTED, False),
            ],
            [
                ('    "data"', VIOLET, False),
                (': { "channel": ', TEXT_MUTED, False),
                (json.dumps(err_data["channel"]), CYAN, False),
                (",", TEXT_MUTED, False),
            ],
            [
                ('              "entity_counts": ', TEXT_MUTED, False),
                (counts_str, RED, True),
                (', "rule_ids": ', TEXT_MUTED, False),
                (rules_str, AMBER, True),
                (" }", TEXT_MUTED, False),
            ],
            [("  }", TEXT_MUTED, False)],
            [("}", TEXT_MUTED, False)],
        ],
        bg_color=BG_CARD_RED,
        accent_color=RED,
        line_height=20,
        pad_y=7,
    )

    frames.append(
        FrameSpec(
            step_index=1,
            status_badge="RUNNING",
            status_color=CYAN,
            status_detail="Starting local zero-dependency MCP stdio proxy...",
            items=[s2_header, 10, [("$ ", CYAN, True)]],
            duration_cs=26,
            cursor_at=(2, 0),
        )
    )
    for prefix in _typing_slices(s2_cmd, step_chars=9):
        frames.append(
            FrameSpec(
                step_index=1,
                status_badge="RUNNING",
                status_color=CYAN,
                status_detail="Starting local zero-dependency MCP stdio proxy...",
                items=[s2_header, 10, prefix],
                duration_cs=8,
                cursor_at=(2, 0),
            )
        )
    frames.append(
        FrameSpec(
            step_index=1,
            status_badge="INSPECTING",
            status_color=AMBER,
            status_detail="Scanning tools/call arguments on tool.call.arguments",
            items=[s2_header, 10, s2_cmd, 12, s2_req_card],
            duration_cs=65,
        )
    )
    frames.append(
        FrameSpec(
            step_index=1,
            status_badge="BLOCKED",
            status_color=RED,
            status_detail=f"JSON-RPC {err_code} · API_KEY blocked · 0 upstream calls",
            items=[
                s2_header,
                10,
                s2_cmd,
                12,
                s2_req_card,
                12,
                CardBlock(
                    lines=s2_err_card.lines[:5],
                    bg_color=BG_CARD_RED,
                    accent_color=RED,
                    line_height=20,
                    pad_y=7,
                ),
            ],
            duration_cs=18,
        )
    )
    frames.append(
        FrameSpec(
            step_index=1,
            status_badge="BLOCKED",
            status_color=RED,
            status_detail=f"JSON-RPC {err_code} · API_KEY blocked · 0 upstream calls",
            items=[s2_header, 10, s2_cmd, 12, s2_req_card, 12, s2_err_card],
            duration_cs=450,
        )
    )

    # ------------------------------------------------------------------
    # SCENE 3: MCP Proxy + --rulepack kr in-flight PII redaction (~7.6s)
    # ------------------------------------------------------------------
    s3_header: list[Span] = [
        ("# 3. MCP Proxy (--rulepack kr)", CYAN, True),
        (" — mask Korean & global PII in-flight", TEXT_MUTED, False),
    ]
    s3_before_card = CardBlock(
        lines=[
            [
                ("<- Upstream MCP ", AMBER, True),
                ('"get_customer"', TEXT_PRIMARY, True),
                ("  (raw synthetic payload — BEFORE pyveil)", TEXT_MUTED, False),
            ],
            [("   {", TEXT_MUTED, False)],
            [
                ('     "email"', VIOLET, False),
                (':   "', TEXT_MUTED, False),
                (SYNTHETIC_EMAIL, RED, True),
                ('",', TEXT_MUTED, False),
            ],
            [
                ('     "kr_rrn"', VIOLET, False),
                (':  "', TEXT_MUTED, False),
                (SYNTHETIC_KR_RRN, RED, True),
                ('",', TEXT_MUTED, False),
            ],
            [
                ('     "bank"', VIOLET, False),
                (':    "', TEXT_MUTED, False),
                (f"{SYNTHETIC_KR_BANK_LABEL} ", TEXT_PRIMARY, False),
                (SYNTHETIC_KR_BANK_NUMBER, RED, True),
                ('",', TEXT_MUTED, False),
            ],
            [
                ('     "api_key"', VIOLET, False),
                (': "', TEXT_MUTED, False),
                (SYNTHETIC_API_KEY, RED, True),
                ('"', TEXT_MUTED, False),
            ],
            [("   }", TEXT_MUTED, False)],
        ],
        bg_color=BG_CARD_AMBER,
        accent_color=AMBER,
        line_height=19,
        pad_y=7,
    )

    s3_arrow: list[Span] = [
        ("   ▼  ", CYAN, True),
        ("pyveil proxy --rulepack kr", VIOLET, True),
        ("  ·  channel: tool.call.result  ·  HMAC-SHA256", TEXT_MUTED, False),
    ]

    masked = demo.proxy_kr_response["result"]["structuredContent"]
    masked_bank = str(masked["bank"])
    bank_prefix = f"{SYNTHETIC_KR_BANK_LABEL} "
    bank_token = masked_bank[len(bank_prefix) :]

    s3_after_card = CardBlock(
        lines=[
            [
                ("<- Delivered to agent ", GREEN, True),
                ("(JSON structure preserved · 4/4 masked)", TEXT_MUTED, False),
            ],
            [("   {", TEXT_MUTED, False)],
            [
                ('     "email"', VIOLET, False),
                (':   "', TEXT_MUTED, False),
                (str(masked["email"]), GREEN, True),
                ('",', TEXT_MUTED, False),
            ],
            [
                ('     "kr_rrn"', VIOLET, False),
                (':  "', TEXT_MUTED, False),
                (str(masked["kr_rrn"]), GREEN, True),
                ('",', TEXT_MUTED, False),
            ],
            [
                ('     "bank"', VIOLET, False),
                (':    "', TEXT_MUTED, False),
                (bank_prefix, TEXT_PRIMARY, False),
                (bank_token, GREEN, True),
                ('",', TEXT_MUTED, False),
            ],
            [
                ('     "api_key"', VIOLET, False),
                (': "', TEXT_MUTED, False),
                (str(masked["api_key"]), GREEN, True),
                ('"', TEXT_MUTED, False),
            ],
            [("   }", TEXT_MUTED, False)],
        ],
        bg_color=BG_CARD_GREEN,
        accent_color=GREEN,
        line_height=19,
        pad_y=7,
    )

    frames.append(
        FrameSpec(
            step_index=2,
            status_badge="INSPECTING",
            status_color=AMBER,
            status_detail="Upstream tool get_customer returned Korean & global PII",
            items=[s3_header, 10, s3_before_card],
            duration_cs=140,
        )
    )
    frames.append(
        FrameSpec(
            step_index=2,
            status_badge="MASKING",
            status_color=CYAN,
            status_detail="Applying --rulepack kr + core detectors in-flight...",
            items=[s3_header, 10, s3_before_card, 10, s3_arrow],
            duration_cs=55,
        )
    )
    # Progressive field mask reveal for visual satisfaction
    for shown_lines in (3, 5, 7):
        frames.append(
            FrameSpec(
                step_index=2,
                status_badge="REDACTED",
                status_color=GREEN,
                status_detail="4/4 masked (EMAIL, KR_RRN, KR_BANK_ACCOUNT, API_KEY) · JSON intact",
                items=[
                    s3_header,
                    10,
                    s3_before_card,
                    10,
                    s3_arrow,
                    10,
                    CardBlock(
                        lines=s3_after_card.lines[:shown_lines],
                        bg_color=BG_CARD_GREEN,
                        accent_color=GREEN,
                        line_height=19,
                        pad_y=7,
                    ),
                ],
                duration_cs=22 if shown_lines < 7 else 520,
            )
        )

    # ------------------------------------------------------------------
    # SCENE 4: Structured Raw-Free JSONL Audit Log (~7.2s)
    # ------------------------------------------------------------------
    s4_header: list[Span] = [
        ("# 4. Structured Raw-Free JSONL Audit Log", CYAN, True),
        (" — metadata only, 0 raw values", TEXT_MUTED, False),
    ]
    s4_cmd: list[Span] = [
        ("$ ", CYAN, True),
        ("jq -c ", VIOLET, True),
        ("'{event,tool:.tool_name,action,entity_counts,latency_ms}'", AMBER, False),
        (" audit.jsonl", TEXT_PRIMARY, False),
    ]

    audit_card_1 = _styled_audit_card(demo.hook_audit)
    audit_card_2 = _styled_audit_card(demo.proxy_block_audit)
    audit_card_3 = _styled_audit_card(demo.proxy_kr_audit)

    s4_summary_card = CardBlock(
        lines=[
            [
                ("✓ ", GREEN, True),
                ("Audit integrity verified across 3 full JSONL records", TEXT_PRIMARY, True),
            ],
            [
                ("  raw_values_leaked: ", TEXT_MUTED, False),
                ("0", GREEN, True),
                ("  (/app/.env, email, KR_RRN, KR_BANK_ACCOUNT, API_KEY)", TEXT_MUTED, False),
            ],
            [
                (f"  pyveil v{demo.version}", CYAN, True),
                (
                    f"  ·  {demo.runtime_dependency_count} runtime deps"
                    f"  ·  {demo.median_ms_per_doc:.4f} ms/doc median"
                    "  ·  pip install pyveil",
                    TEXT_MUTED,
                    False,
                ),
            ],
        ],
        bg_color=BG_CARD,
        accent_color=CYAN,
        line_height=20,
        pad_y=7,
    )

    frames.append(
        FrameSpec(
            step_index=3,
            status_badge="AUDITING",
            status_color=CYAN,
            status_detail="Inspecting emitted raw-free JSONL audit records...",
            items=[s4_header, 10, [("$ ", CYAN, True)]],
            duration_cs=26,
            cursor_at=(2, 0),
        )
    )
    for prefix in _typing_slices(s4_cmd, step_chars=11):
        frames.append(
            FrameSpec(
                step_index=3,
                status_badge="AUDITING",
                status_color=CYAN,
                status_detail="Inspecting emitted raw-free JSONL audit records...",
                items=[s4_header, 10, prefix],
                duration_cs=8,
                cursor_at=(2, 0),
            )
        )
    frames.append(
        FrameSpec(
            step_index=3,
            status_badge="AUDITING",
            status_color=CYAN,
            status_detail="Event 1/3: hook.pre_tool_use -> blocked",
            items=[s4_header, 10, s4_cmd, 10, audit_card_1],
            duration_cs=26,
        )
    )
    frames.append(
        FrameSpec(
            step_index=3,
            status_badge="AUDITING",
            status_color=CYAN,
            status_detail="Event 2/3: proxy.request -> blocked",
            items=[s4_header, 10, s4_cmd, 10, audit_card_1, 8, audit_card_2],
            duration_cs=26,
        )
    )
    frames.append(
        FrameSpec(
            step_index=3,
            status_badge="AUDITING",
            status_color=CYAN,
            status_detail="Event 3/3: proxy.response -> redacted",
            items=[s4_header, 10, s4_cmd, 10, audit_card_1, 8, audit_card_2, 8, audit_card_3],
            duration_cs=34,
        )
    )
    frames.append(
        FrameSpec(
            step_index=3,
            status_badge="VERIFIED",
            status_color=GREEN,
            status_detail="3 audit events · 0 raw values leaked · local deterministic shield",
            items=[
                s4_header,
                10,
                s4_cmd,
                10,
                audit_card_1,
                8,
                audit_card_2,
                8,
                audit_card_3,
                12,
                s4_summary_card,
            ],
            duration_cs=520,
        )
    )

    return frames


def render_frame(
    spec: FrameSpec,
    fonts: FontBundle,
    demo: CapturedDemo,
    progress_ratio: float,
) -> Image.Image:
    """Render one crisp dark-terminal frame as a 900x520 RGB Pillow image."""
    img = Image.new("RGB", (CANVAS_WIDTH, CANVAS_HEIGHT), BG_OUTER)
    draw = ImageDraw.Draw(img)

    # Outer terminal window frame
    win_l, win_t, win_r, win_b = 12, 10, CANVAS_WIDTH - 12, CANVAS_HEIGHT - 10
    draw.rounded_rectangle(
        (win_l, win_t, win_r, win_b),
        radius=12,
        fill=BG_WINDOW,
        outline=BORDER_COLOR,
        width=1,
    )

    # Title bar (top rounded corners + flat bottom strip)
    title_b = 46
    draw.rounded_rectangle(
        (win_l + 1, win_t + 1, win_r - 1, title_b),
        radius=11,
        fill=BG_CHROME,
    )
    draw.rectangle((win_l + 1, title_b - 12, win_r - 1, title_b), fill=BG_CHROME)
    draw.line((win_l + 1, title_b, win_r - 1, title_b), fill=DIVIDER_COLOR, width=1)

    # macOS traffic light dots
    for cx, dot_color in ((32, TRAFFIC_RED), (50, TRAFFIC_YELLOW), (68, TRAFFIC_GREEN)):
        draw.ellipse((cx - 5, 23, cx + 5, 33), fill=dot_color)

    # Centered window title
    title_text = f"pyveil v{demo.version}  —  local agent privacy shield"
    title_w = fonts.mono_sm_bold.getlength(title_text)
    draw.text(
        ((CANVAS_WIDTH - title_w) / 2, 21),
        title_text,
        font=fonts.mono_sm_bold,
        fill=TEXT_PRIMARY,
    )

    # Right header pill badge
    pill_text = f"{demo.runtime_dependency_count} deps · offline"
    pill_w = fonts.mono_sm_bold.getlength(pill_text)
    pill_r = win_r - 14
    pill_l = int(pill_r - pill_w - 20)
    draw.rounded_rectangle((pill_l, 17, pill_r, 39), radius=9, fill=BG_PILL_ACTIVE)
    draw.text((pill_l + 10, 21), pill_text, font=fonts.mono_sm_bold, fill=CYAN)

    # Scene stepper bar
    step_t, step_b = title_b + 1, 80
    draw.rectangle((win_l + 1, step_t, win_r - 1, step_b), fill=BG_STEPPER)
    draw.line((win_l + 1, step_b, win_r - 1, step_b), fill=DIVIDER_COLOR, width=1)

    total_inner_w = (win_r - 14) - (win_l + 14)
    slot_w = total_inner_w / len(STEPS)
    for idx, label in enumerate(STEPS):
        sx1 = int(win_l + 14 + idx * slot_w)
        sx2 = int(sx1 + slot_w - 8)
        is_active = idx == spec.step_index
        is_done = idx < spec.step_index
        if is_active:
            draw.rounded_rectangle((sx1, step_t + 4, sx2, step_b - 4), radius=6, fill=BG_PILL_ACTIVE)
            draw.rectangle((sx1 + 8, step_b - 2, sx2 - 8, step_b), fill=CYAN)
            display_label = label
            txt_color = CYAN
            txt_font = fonts.mono_sm_bold
        elif is_done:
            display_label = "✓ " + label[3:]
            txt_color = GREEN
            txt_font = fonts.mono_sm
        else:
            display_label = label
            txt_color = TEXT_DIM
            txt_font = fonts.mono_sm

        lw = txt_font.getlength(display_label)
        draw.text(
            (sx1 + (sx2 - sx1 - lw) / 2, step_t + 9),
            display_label,
            font=txt_font,
            fill=txt_color,
        )

    # Terminal content body
    body_l = 30
    body_r = CANVAS_WIDTH - 30
    y = 92
    line_step = 22

    for item_idx, item in enumerate(spec.items):
        if isinstance(item, int):
            y += item
            continue
        if isinstance(item, CardBlock):
            card_h = item.pad_y * 2 + len(item.lines) * item.line_height
            draw.rounded_rectangle(
                (body_l, y, body_r, y + card_h),
                radius=7,
                fill=item.bg_color,
            )
            # Crisp 3px left accent strip
            draw.rounded_rectangle(
                (body_l, y + 2, body_l + 3, y + card_h - 2),
                radius=1,
                fill=item.accent_color,
            )
            cy = y + item.pad_y
            for line_spans in item.lines:
                fonts.draw_spans(draw, body_l + 14, cy, line_spans)
                cy += item.line_height
            y += card_h
        else:
            end_x = fonts.draw_spans(draw, body_l, y, item)
            if spec.cursor_at == (item_idx, 0):
                draw.rectangle((end_x + 2, y + 2, end_x + 10, y + 17), fill=CYAN)
            y += line_step

    # Bottom status bar
    status_t = win_b - 36
    draw.rounded_rectangle(
        (win_l + 1, status_t, win_r - 1, win_b - 1),
        radius=11,
        fill=BG_CHROME,
    )
    draw.rectangle((win_l + 1, status_t, win_r - 1, status_t + 12), fill=BG_CHROME)
    draw.line((win_l + 1, status_t, win_r - 1, status_t), fill=DIVIDER_COLOR, width=1)

    # Status dot + badge + detail
    dot_y = status_t + 17
    draw.ellipse((28, dot_y - 4, 36, dot_y + 4), fill=spec.status_color)
    badge_x = 44
    draw.text((badge_x, status_t + 10), spec.status_badge, font=fonts.mono_sm_bold, fill=spec.status_color)
    detail_x = badge_x + fonts.mono_sm_bold.getlength(spec.status_badge) + 12
    draw.text((detail_x, status_t + 10), spec.status_detail, font=fonts.mono_sm, fill=TEXT_PRIMARY)

    # Right synthetic disclosure note
    note = "synthetic demo · no live LLM call"
    note_w = fonts.mono_sm.getlength(note)
    draw.text((win_r - 16 - note_w, status_t + 10), note, font=fonts.mono_sm, fill=TEXT_MUTED)

    # Thin progress line along bottom edge
    prog_l = win_l + 12
    prog_r = win_r - 12
    prog_w = max(4, int((prog_r - prog_l) * max(0.0, min(1.0, progress_ratio))))
    draw.rectangle((prog_l, win_b - 3, prog_r, win_b - 1), fill=DIVIDER_COLOR)
    draw.rectangle((prog_l, win_b - 3, prog_l + prog_w, win_b - 1), fill=CYAN)

    return img


def _find_ffmpeg() -> str | None:
    preferred = Path("/opt/homebrew/bin/ffmpeg")
    if preferred.is_file():
        return str(preferred)
    return shutil.which("ffmpeg")


def _encode_ffmpeg_gif(
    frame_paths: Sequence[Path],
    durations_cs: Sequence[int],
    work_dir: Path,
    out_path: Path,
    ffmpeg_bin: str,
) -> None:
    concat_path = work_dir / "frames.ffconcat"
    lines = ["ffconcat version 1.0"]
    for path, dur_cs in zip(frame_paths, durations_cs):
        lines.append(f"file '{path.name}'")
        lines.append(f"duration {dur_cs / 100.0:.2f}")
    # Repeat final frame so ffmpeg applies its duration accurately.
    lines.append(f"file '{frame_paths[-1].name}'")
    concat_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    palette_path = work_dir / "palette.png"
    subprocess.run(
        [
            ffmpeg_bin,
            "-y",
            "-v",
            "error",
            "-f",
            "concat",
            "-safe",
            "0",
            "-i",
            str(concat_path),
            "-vf",
            "palettegen=max_colors=64:stats_mode=diff",
            str(palette_path),
        ],
        check=True,
    )
    subprocess.run(
        [
            ffmpeg_bin,
            "-y",
            "-v",
            "error",
            "-f",
            "concat",
            "-safe",
            "0",
            "-i",
            str(concat_path),
            "-i",
            str(palette_path),
            "-lavfi",
            "paletteuse=dither=bayer:bayer_scale=5:diff_mode=rectangle",
            "-fps_mode",
            "vfr",
            "-loop",
            "0",
            str(out_path),
        ],
        check=True,
    )


def _encode_pil_gif(
    images: Sequence[Image.Image],
    durations_cs: Sequence[int],
    out_path: Path,
) -> None:
    # Build a shared 64-color adaptive palette across key frames for consistent colors.
    sample_indices = sorted(
        {0, len(images) // 4, len(images) // 2, (3 * len(images)) // 4, len(images) - 1}
    )
    strip = Image.new("RGB", (CANVAS_WIDTH, CANVAS_HEIGHT * len(sample_indices)))
    for idx, frame_idx in enumerate(sample_indices):
        strip.paste(images[frame_idx], (0, idx * CANVAS_HEIGHT))
    palette_img = strip.quantize(colors=64, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE)

    quantized = [
        img.quantize(palette=palette_img, dither=Image.Dither.NONE) for img in images
    ]
    quantized[0].save(
        out_path,
        format="GIF",
        save_all=True,
        append_images=quantized[1:],
        duration=[dur_cs * 10 for dur_cs in durations_cs],
        loop=0,
        optimize=True,
        disposal=2,
    )


def generate_demo_gif(output_path: Path) -> dict[str, Any]:
    """Capture real pyveil execution, render frames, encode optimized GIF, clean up scratch files."""
    demo = capture_real_demo_outputs()
    storyboard = build_storyboard(demo)
    fonts = FontBundle()

    total_cs = sum(frame.duration_cs for frame in storyboard)
    elapsed_cs = 0
    images: list[Image.Image] = []
    durations_cs: list[int] = []
    for frame_spec in storyboard:
        elapsed_cs += frame_spec.duration_cs
        images.append(render_frame(frame_spec, fonts, demo, elapsed_cs / total_cs))
        durations_cs.append(frame_spec.duration_cs)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    # Keep intermediate frames inside the workspace (never /tmp) and always clean up.
    work_dir = output_path.parent / ".pyveil_demo_render_work"
    if work_dir.exists():
        shutil.rmtree(work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)

    try:
        frame_paths: list[Path] = []
        for idx, image in enumerate(images):
            frame_file = work_dir / f"frame_{idx:04d}.png"
            image.save(frame_file, format="PNG", optimize=True)
            frame_paths.append(frame_file)

        candidates: list[tuple[str, Path]] = []
        ffmpeg_bin = _find_ffmpeg()
        if ffmpeg_bin is not None:
            ffmpeg_gif = work_dir / "ffmpeg.gif"
            _encode_ffmpeg_gif(frame_paths, durations_cs, work_dir, ffmpeg_gif, ffmpeg_bin)
            candidates.append(("ffmpeg-two-pass", ffmpeg_gif))

        pil_gif = work_dir / "pil.gif"
        _encode_pil_gif(images, durations_cs, pil_gif)
        candidates.append(("pillow-palette", pil_gif))

        encoder_name, best_path = min(candidates, key=lambda item: item[1].stat().st_size)
        best_size = best_path.stat().st_size
        if best_size > MAX_GIF_BYTES:
            raise RuntimeError(
                f"Generated GIF ({best_size} bytes) exceeds strict budget ({MAX_GIF_BYTES} bytes)"
            )
        shutil.copyfile(best_path, output_path)
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)

    with Image.open(output_path) as final_gif:
        width, height = final_gif.size
        frame_count = getattr(final_gif, "n_frames", 1)
        total_ms = 0
        for idx in range(frame_count):
            final_gif.seek(idx)
            total_ms += int(final_gif.info.get("duration", 0))

    return {
        "output": str(output_path),
        "encoder": encoder_name,
        "width": width,
        "height": height,
        "frame_count": frame_count,
        "duration_seconds": round(total_ms / 1000.0, 2),
        "bytes": output_path.stat().st_size,
        "kib": round(output_path.stat().st_size / 1024.0, 2),
        "budget_bytes": MAX_GIF_BYTES,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Render reproducible pyveil v0.4.0 terminal demo GIF from live CLI outputs."
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT,
        help=f"Output GIF path (default: {DEFAULT_OUTPUT})",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)
    summary = generate_demo_gif(args.output.resolve())
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
