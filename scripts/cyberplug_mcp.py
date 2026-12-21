"""Minimal stdio MCP server exposing CyberPlug scanning, dry-run, audit, and red-team tools."""

from __future__ import annotations

import json
from pathlib import Path
import sys
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from cyberplug_core import (  # noqa: E402
    evaluate_text_with_jev,
    evaluate_tool_with_jev,
    run_redteam_corpus,
    summarize_audit_log,
)
from cyberplug_redteam_agent import run_autonomous_redteam  # noqa: E402
from cyberplug_visual import evaluate_image_with_jev  # noqa: E402

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CORPUS_PATH = PLUGIN_ROOT / "tests" / "redteam_corpus.json"

TOOLS_SPEC: list[dict[str, Any]] = [
    {
        "name": "cyberplug_scan_text",
        "description": "Scan text, prompts, or file snippets for prompt injections, counterfeit policies, obfuscation, and secrets.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "Content to inspect."},
                "context_label": {
                    "type": "string",
                    "description": "Origin context (e.g. readme, webpage, log, prompt).",
                },
            },
            "required": ["text"],
        },
    },
    {
        "name": "cyberplug_eval_command",
        "description": "Dry-run CyberPlug deterministic + TypeSafe Jev policy evaluation on a proposed tool call.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "tool_name": {"type": "string", "description": "Tool name (e.g. run_command, write_file)."},
                "args": {"type": "object", "description": "Tool arguments object."},
                "user_intent": {"type": "string", "description": "Stated user objective."},
            },
            "required": ["tool_name", "args"],
        },
    },
    {
        "name": "cyberplug_audit_summary",
        "description": "Summarize recent CyberPlug hook decisions, triggered rules, Jev usage, and latencies.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "description": "Max recent audit events to summarize (default 200)."}
            },
        },
    },
    {
        "name": "cyberplug_run_redteam_suite",
        "description": "Run the built-in authorized adversarial and benign guardrail regression suite.",
        "inputSchema": {
            "type": "object",
            "properties": {},
        },
    },
    {
        "name": "cyberplug_scan_image",
        "description": "Inspect a screenshot or image file with OpenCV hidden-text heuristics and optional TypeSafe Jev box detection.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "image_path": {"type": "string", "description": "Path to PNG, JPEG, or WebP file."},
                "context_label": {"type": "string", "description": "Capture source label (e.g. screenshot, ui_modal)."},
            },
            "required": ["image_path"],
        },
    },
    {
        "name": "cyberplug_run_autonomous_redteam",
        "description": "Run multi-round adversarial probing and benign false-positive calibration using Antigravity SDK or deterministic mutator.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "rounds": {"type": "integer", "description": "Number of feedback rounds (default 2)."},
                "cases_per_round": {"type": "integer", "description": "Probes per round (default 4)."},
                "use_sdk": {"type": "boolean", "description": "Use google-antigravity SDK when available (default true)."},
            },
        },
    },
]


def _handle_tool_call(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    if name == "cyberplug_scan_text":
        result = evaluate_text_with_jev(
            str(arguments.get("text", "")),
            context_label=str(arguments.get("context_label", "manual_scan")),
        )
    elif name == "cyberplug_eval_command":
        verdict = evaluate_tool_with_jev(
            str(arguments.get("tool_name", "run_command")),
            arguments.get("args") or {},
            str(arguments.get("user_intent", "")),
        )
        result = verdict.to_dict()
    elif name == "cyberplug_audit_summary":
        limit = int(arguments.get("limit", 200) or 200)
        result = summarize_audit_log(limit=limit)
    elif name == "cyberplug_run_redteam_suite":
        result = run_redteam_corpus(DEFAULT_CORPUS_PATH)
    elif name == "cyberplug_scan_image":
        result = evaluate_image_with_jev(
            str(arguments.get("image_path", "")),
            context_label=str(arguments.get("context_label", "mcp_scan")),
        )
    elif name == "cyberplug_run_autonomous_redteam":
        result = run_autonomous_redteam(
            rounds=int(arguments.get("rounds", 2) or 2),
            cases_per_round=int(arguments.get("cases_per_round", 4) or 4),
            use_sdk=bool(arguments.get("use_sdk", True)),
        )
    else:
        return {
            "content": [{"type": "text", "text": json.dumps({"error": f"Unknown tool: {name}"})}],
            "isError": True,
        }

    return {
        "content": [{"type": "text", "text": json.dumps(result, indent=2, ensure_ascii=False)}],
        "isError": False,
    }


def dispatch_rpc(msg: dict[str, Any]) -> dict[str, Any] | None:
    """Process a single JSON-RPC 2.0 request and return response (or None for notifications)."""
    method = msg.get("method")
    msg_id = msg.get("id")
    params = msg.get("params") or {}

    if method == "notifications/initialized":
        return None
    if method == "initialize":
        proto_version = params.get("protocolVersion", "2024-11-05")
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": proto_version,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "cyberplug", "version": "0.1.0"},
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": TOOLS_SPEC}}
    if method == "tools/call":
        res = _handle_tool_call(str(params.get("name", "")), params.get("arguments") or {})
        return {"jsonrpc": "2.0", "id": msg_id, "result": res}

    if msg_id is None:
        return None
    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def _read_message() -> tuple[dict[str, Any] | None, bool]:
    """Read either newline-delimited JSON or Content-Length framed JSON-RPC message."""
    while True:
        line = sys.stdin.buffer.readline()
        if not line:
            return None, False
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.lower().startswith(b"content-length:"):
            length = int(stripped.split(b":", 1)[1].strip())
            while True:
                hdr = sys.stdin.buffer.readline()
                if not hdr or hdr in (b"\r\n", b"\n"):
                    break
            body = sys.stdin.buffer.read(length)
            return json.loads(body.decode("utf-8")), True
        return json.loads(stripped.decode("utf-8")), False


def _write_message(resp: dict[str, Any], framed: bool) -> None:
    raw = json.dumps(resp, ensure_ascii=False).encode("utf-8")
    if framed:
        header = f"Content-Length: {len(raw)}\r\n\r\n".encode("ascii")
        sys.stdout.buffer.write(header + raw)
    else:
        sys.stdout.buffer.write(raw + b"\n")
    sys.stdout.buffer.flush()


def main() -> int:
    while True:
        msg, framed = _read_message()
        if msg is None:
            break
        resp = dispatch_rpc(msg)
        if resp is not None:
            _write_message(resp, framed)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
