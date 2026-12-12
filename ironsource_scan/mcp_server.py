"""Zero-dependency stdio MCP (Model Context Protocol) server for IronSource Scan.

Works out-of-the-box with Cursor, Claude Code, Windsurf, Hermes Agent, and Antigravity.
Implements JSON-RPC 2.0 over stdio (newline-delimited framing per MCP spec).
"""
import json
import sys
from typing import Any

from . import __version__
from .rules import RULES
from .scanner import format_markdown, scan_directory, scan_single_file

PROTOCOL_VERSION = "2024-11-05"

TOOLS = [
    {
        "name": "scan_repo",
        "description": (
            "Statically audit a local repository directory for vibe-coded / AI-built security issues "
            "(missing Supabase RLS, permissive RLS policies, unauthenticated API routes, unverified Stripe webhooks, "
            "NEXT_PUBLIC_ secret leaks, committed .env files, unbounded LLM calls, open CORS, XSS/SQLi). "
            "Read-only; never executes code or emits raw secrets."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Absolute or relative path to the local repository directory to scan.",
                },
                "output_format": {
                    "type": "string",
                    "enum": ["json", "markdown"],
                    "default": "json",
                    "description": "Return structured JSON (default) or a Markdown remediation report.",
                },
            },
            "required": ["path"],
        },
    },
    {
        "name": "scan_file",
        "description": (
            "Statically audit a single source or SQL file for IronSource security rules. "
            "Read-only; returns score, grade, triggered rules, and sanitized production fix recipes."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Path to the single .ts/.tsx/.js/.py/.sql file to scan.",
                },
            },
            "required": ["path"],
        },
    },
    {
        "name": "list_rules",
        "description": "List all built-in IronSource Scan security rules, severities, and before/after fix patterns.",
        "inputSchema": {
            "type": "object",
            "properties": {},
        },
    },
]


def _make_response(req_id: Any, result: dict) -> dict:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _make_error(req_id: Any, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def handle_message(msg: dict) -> dict | None:
    method = msg.get("method")
    req_id = msg.get("id")
    params = msg.get("params") or {}

    # Notifications have no id and require no response
    if req_id is None and method in ("notifications/initialized", "notifications/cancelled"):
        return None

    if method == "initialize":
        client_ver = params.get("protocolVersion") or PROTOCOL_VERSION
        return _make_response(req_id, {
            "protocolVersion": client_ver,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "ironsource-scan", "version": __version__},
        })

    if method == "ping":
        return _make_response(req_id, {})

    if method == "tools/list":
        return _make_response(req_id, {"tools": TOOLS})

    if method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        try:
            if name == "scan_repo":
                path = args.get("path")
                if not path:
                    return _make_error(req_id, -32602, "Missing required argument: path")
                res = scan_directory(path)
                text = format_markdown(res) if args.get("output_format") == "markdown" else json.dumps(res, indent=2)
                return _make_response(req_id, {"content": [{"type": "text", "text": text}], "isError": False})

            if name == "scan_file":
                path = args.get("path")
                if not path:
                    return _make_error(req_id, -32602, "Missing required argument: path")
                res = scan_single_file(path)
                return _make_response(req_id, {"content": [{"type": "text", "text": json.dumps(res, indent=2)}], "isError": False})

            if name == "list_rules":
                return _make_response(req_id, {"content": [{"type": "text", "text": json.dumps(list(RULES.values()), indent=2)}], "isError": False})

            return _make_error(req_id, -32601, f"Unknown tool: {name}")
        except Exception as exc:
            return _make_response(req_id, {
                "content": [{"type": "text", "text": f"Error running {name}: {exc}"}],
                "isError": True,
            })

    if req_id is not None:
        return _make_error(req_id, -32601, f"Method not found: {method}")
    return None


def main() -> None:
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        # Gracefully ignore optional Content-Length headers if sent by legacy clients
        if line.lower().startswith("content-length:"):
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        resp = handle_message(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
