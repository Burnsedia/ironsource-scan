---
name: ironsource-scan
description: Run a fast, read-only static security audit on any Next.js, Supabase, Stripe, or AI-built codebase before shipping. Catches missing RLS, permissive RLS policies, unauthenticated mutating API routes, unverified Stripe webhooks, NEXT_PUBLIC_ secret leaks, committed .env files, unbounded LLM calls, open CORS, and XSS/SQLi patterns.
---

# IronSource Scan Skill

Use this skill whenever the user asks to **audit a codebase before launch**, check a **vibe-coded MVP** (Lovable, Bolt.new, v0, Cursor, Replit), or verify **Supabase RLS, Stripe webhooks, API auth, and LLM spend caps**.

## Rules
1. Always run the static scanner read-only before suggesting security fixes so every finding is grounded in actual files.
2. Never print or copy raw API keys or `.env` values into output or commit messages.
3. Prioritize fixes strictly by severity: **Critical -> High -> Medium**.

## Commands
Run via CLI (if installed via `pip install git+https://github.com/Burnsedia/ironsource-scan.git`):
```bash
ironsource-scan scan /path/to/repo --format json
```

Or run via MCP (`ironsource-scan-mcp`) using the `scan_repo`, `scan_file`, or `list_rules` tools.

## Remediation Workflow
1. Run `ironsource-scan scan <repo_path> --format json`.
2. Report the numeric **Score (0-100)**, **Grade (A-F)**, and exact file paths for every triggered rule.
3. For each Critical/High finding, show the concrete production fix from `fix_after` tailored to the project's actual table names, schemas, and auth helper.
4. Re-run `ironsource-scan scan <repo_path> --fail-on high` after applying fixes to verify a clean pass.
