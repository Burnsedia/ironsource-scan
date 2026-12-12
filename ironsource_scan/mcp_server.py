"""Zero-dependency stdio MCP (Model Context Protocol) server for IronSource Scan.

Works out-of-the-box with Cursor, Claude Code, Windsurf, Hermes Agent, and Antigravity.
Implements JSON-RPC 2.0 over stdio (newline-delimited framing per MCP spec).
"""
import json
import sys
from typing import Any

from . import __version__
from .rules import RULES
from .scanner import (
    extract_attack_surface,
    format_markdown,
    scan_directory,
    scan_single_file,
)

PROTOCOL_VERSION = "2024-11-05"

TOOLS = [
    {
        "name": "scan_repo",
        "description": (
            "Statically audit a local repository directory across 21 security and business-logic rules "
            "(Next.js, Supabase, Stripe, Django, FastAPI/Flask, Firebase, Rails/Laravel, Docker, LLMs, "
            "IDOR, billing tampering, mass assignment, webhook idempotency, balance race conditions). "
            "Read-only; returns score, grade, exact file:line locations, and fix recipes."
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
            "Statically audit a single source, SQL, Firebase rules, or Docker file for IronSource rules. "
            "Read-only; returns score, grade, exact line numbers, and sanitized production fix recipes."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Path to the single file to scan.",
                },
            },
            "required": ["path"],
        },
    },
    {
        "name": "extract_attack_surface",
        "description": (
            "Tier 2 deep business-logic audit helper: deterministically extracts only the highest-risk files "
            "(billing/webhooks, auth/middleware, DB schemas/RLS, Server Actions, mutating APIs) with secrets scrubbed, "
            "plus a structured IDOR/billing/state-machine threat checklist for focused LLM reasoning."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Path to the local repository directory.",
                },
                "max_files": {
                    "type": "integer",
                    "default": 15,
                    "description": "Maximum number of high-risk attack-surface files to return.",
                },
            },
            "required": ["path"],
        },
    },
    {
        "name": "list_rules",
        "description": "List all built-in IronSource Scan security and business-logic rules (IS001-IS024).",
        "inputSchema": {
            "type": "object",
            "properties": {},
        },
    },
]

PROMPTS = [
    {
        "name": "audit_before_launch",
        "description": "Run a full 2-tier IronSource pre-launch security and business-logic audit on a repository.",
        "arguments": [
            {
                "name": "path",
                "description": "Local path to the repository to audit (default: .)",
                "required": False,
            }
        ],
    }
]


def _make_response(req_id: Any, result: dict) -> dict:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _make_error(req_id: Any, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def handle_message(msg: dict) -> dict | None:
    method = msg.get("method")
    req_id = msg.get("id")
    params = msg.get("params") or {}

    if req_id is None and method in ("notifications/initialized", "notifications/cancelled"):
        return None

    if method == "initialize":
        client_ver = params.get("protocolVersion") or PROTOCOL_VERSION
        return _make_response(req_id, {
            "protocolVersion": client_ver,
            "capabilities": {"tools": {}, "prompts": {}},
            "serverInfo": {"name": "ironsource-scan", "version": __version__},
        })

    if method == "ping":
        return _make_response(req_id, {})

    if method == "tools/list":
        return _make_response(req_id, {"tools": TOOLS})

    if method == "prompts/list":
        return _make_response(req_id, {"prompts": PROMPTS})

    if method == "prompts/get":
        pname = params.get("name")
        pargs = params.get("arguments") or {}
        if pname == "audit_before_launch":
            repo_path = pargs.get("path") or "."
            prompt_text = (
                f"Perform a 2-tier IronSource pre-launch security and business-logic audit on `{repo_path}`:\n"
                f"1. Call `scan_repo(path=\"{repo_path}\")` to catch all deterministic static and Tier 1 logic findings.\n"
                f"2. Call `extract_attack_surface(path=\"{repo_path}\")` to inspect auth, middleware, billing/webhooks, Server Actions, and DB schemas.\n"
                f"3. Review every extracted file against the returned `logic_audit_checklist` (IDOR, client-trusted pricing, webhook replay, race conditions, privilege escalation).\n"
                f"4. Present findings prioritized strictly by P0 (Critical) -> P1 (High) -> P2 (Medium) with exact file:line references and minimal fixes."
            )
            return _make_response(req_id, {
                "description": "2-tier pre-launch security and business-logic audit workflow",
                "messages": [{"role": "user", "content": {"type": "text", "text": prompt_text}}],
            })
        return _make_error(req_id, -32602, f"Unknown prompt: {pname}")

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

            if name == "extract_attack_surface":
                path = args.get("path")
                if not path:
                    return _make_error(req_id, -32602, "Missing required argument: path")
                max_files = int(args.get("max_files") or 15)
                res = extract_attack_surface(path, max_files=max_files)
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
