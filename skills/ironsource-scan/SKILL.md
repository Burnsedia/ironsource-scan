---
name: ironsource-scan
description: Run a 2-tier read-only static security and business-logic audit on any Next.js, Supabase, Stripe, Express, Django, FastAPI/Flask, Firebase, Rails/Laravel, Docker, or AI-built codebase before shipping.
---

# IronSource Scan Skill (2-Tier Security & Logic Audit)

Use this skill whenever the user asks to **audit a codebase before launch**, review a **vibe-coded MVP** (Lovable, Bolt.new, v0, Cursor, Replit), or hunt for **security and business-logic bugs** (RLS, auth, Stripe webhooks, IDOR, pricing tampering, mass assignment, race conditions, LLM spend caps).

## Rules
1. Always run the static scanner read-only before proposing fixes so findings are grounded in exact `file:line` locations.
2. Never print or copy raw API keys or `.env` values into output or commit messages.
3. Prioritize fixes strictly by severity: **Critical (P0) -> High (P1) -> Medium (P2)**.

## 2-Tier Workflow
1. **Tier 1 (Deterministic Static + Logic Heuristics)**:
   ```bash
   ironsource-scan scan /path/to/repo --format json
   ```
   (Or MCP tool `scan_repo`.)
2. **Tier 2 (Deep Business-Logic Review on High-Risk Attack Surface)**:
   ```bash
   ironsource-scan attack-surface /path/to/repo --max-files 15
   ```
   (Or MCP tool `extract_attack_surface` / prompt `audit_before_launch`.)
   Inspect every returned auth, middleware, billing/webhook, Server Action, and schema file against the `logic_audit_checklist` (IDOR, billing tampering, webhook idempotency, race conditions, privilege escalation).
3. **Remediate & Re-Verify**:
   Apply minimal fixes tailored to the codebase, then verify clean CI exit:
   ```bash
   ironsource-scan scan /path/to/repo --fail-on high
   ```
