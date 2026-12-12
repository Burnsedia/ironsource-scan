# IronSource Scan

**Fast, zero-dependency static security & business-logic scanner, MCP server, GitHub Action, and Hermes skill for AI-built (Lovable, Bolt.new, v0, Cursor, Replit) and indie-SaaS apps.**

Covers **Next.js, Supabase, Stripe, Express/Node, Django, FastAPI/Flask, Firebase, Rails/Laravel, Docker, and LLM SDKs** with **24 built-in rules**, exact `file:line` SARIF annotations, comment stripping, `.ironsourceignore`, and a **2-tier business-logic audit engine** without executing untrusted code.

## What It Catches (24 Rules)

### Multi-Stack Security Rules (`IS001`-`IS016`)
| ID | Severity | Stack | Rule |
| :--- | :--- | :--- | :--- |
| `IS001` | **Critical** | Supabase | SQL `CREATE TABLE` migrations missing `ENABLE ROW LEVEL SECURITY` |
| `IS002` | **High** | Supabase | Permissive RLS policies using `USING (true)` / `WITH CHECK (true)` |
| `IS003` | **Critical** | Next.js / Express | Mutating `/api/*` routes missing server-side auth checks |
| `IS004` | **Critical** | Stripe | Stripe webhook handlers missing `stripe.webhooks.constructEvent()` |
| `IS005` | **Critical** | Universal | `NEXT_PUBLIC_`/`VITE_` server secrets or hardcoded live API keys |
| `IS006` | **Critical** | Universal | Tracked `.env` / `.env.local` files committed to the repo |
| `IS007` | **High** | LLM SDKs | OpenAI / Anthropic / Vercel AI SDK calls missing `max_tokens` caps |
| `IS008` | **High** | Universal | Dynamic `dangerouslySetInnerHTML`, `$queryRawUnsafe`, or interpolated raw SQL |
| `IS009` | **Medium** | Universal | Mutating API routes reading raw `req.json()` without Zod/Pydantic validation |
| `IS010` | **Medium** | Universal | Wildcard `Access-Control-Allow-Origin: *` or bare `cors()` |
| `IS011` | **Critical** | Next.js | `'use server'` Server Actions mutating DB state without auth checks |
| `IS012` | **High** | Django | `DEBUG = True`, `ALLOWED_HOSTS = ['*']`, hardcoded `SECRET_KEY`, or `@csrf_exempt` |
| `IS013` | **High** | FastAPI / Flask | Wildcard CORS + `allow_credentials=True`, `debug=True`, or unauth mutations |
| `IS014` | **Critical** | Firebase | Firestore/Storage rules allowing `allow read, write: if true;` |
| `IS015` | **High** | Rails / Laravel | `permit!`, `skip_before_action :verify_authenticity_token`, `$guarded = []`, `$request->all()` |
| `IS016` | **High** | Docker | Copying `.env` into image layers or exposing Postgres/Redis/Mongo on `0.0.0.0` |

### Tier 1 Static Business-Logic Rules (`IS020`-`IS024`)
| ID | Severity | Rule | Logic Flaw Prevented |
| :--- | :--- | :--- | :--- |
| `IS020` | **Critical** | `logic_idor_missing_owner_filter` | IDOR: updating/deleting by `params.id` without `user_id`/`owner_id`/`org_id` scope |
| `IS021` | **Critical** | `logic_client_trusted_price` | Billing tampering: passing `body.amount`/`body.price` straight into Stripe |
| `IS022` | **High** | `logic_mass_assignment` | Privilege escalation: passing raw `req.json()`/`req.body` into DB update/create |
| `IS023` | **High** | `logic_non_idempotent_webhook` | Duplicate fulfillment: billing webhooks mutating state without `event.id` deduplication |
| `IS024` | **High** | `logic_non_atomic_balance_update` | Double-spend race condition: read-then-write credit/balance updates without DB transaction |
| `IS025` | **Critical** | `supabase_user_metadata_authz` | Privilege escalation: using client-mutable `user.user_metadata.role` for admin checks |
| `IS026` | **High** | `llm_prompt_injection_sink` | OWASP LLM01: concatenating untrusted user input directly into an LLM `system` prompt |
| `IS027` | **High** | `supabase_public_storage_bucket` | Public Supabase Storage bucket (`public = true`) exposing uploaded user documents |

### Tier 2 Deep Logic Audit (`extract_attack_surface`)
Instead of dumping 500 files into an LLM, `ironsource-scan attack-surface .` (and the `extract_attack_surface` MCP tool) deterministically extracts only the **5-15 security-critical files** (auth/middleware, billing/webhooks, DB schemas/RLS, Server Actions, mutating APIs) with secrets scrubbed, paired with a structured business-logic threat checklist.

---

## 1. Quick Start (CLI)

Requires Python 3.10+ (zero external dependencies):

```bash
pip install git+https://github.com/Burnsedia/ironsource-scan.git

# Scan current directory (with exact file:line locations)
ironsource-scan .

# JSON report (great for CI or web/micro-SaaS backends)
ironsource-scan scan . --format json

# SARIF 2.1.0 with inline line annotations for GitHub Code Scanning
ironsource-scan scan . --format sarif --fail-on high -o ironsource.sarif

# Extract high-risk attack surface for deep LLM logic auditing
ironsource-scan attack-surface . --max-files 15
```

### Ignoring Intentional Exceptions
- **Per-line**: add `// ironsource-ignore IS010` or `# ironsource-ignore IS007` on the flagged line (or the line directly above).
- **Per-path**: create a `.ironsourceignore` file at repo root with glob patterns (e.g., `app/api/health/*`, `scripts/*`).

## 2. Use as an MCP Server (Cursor, Claude Code, Windsurf, Hermes, Antigravity)

```json
{
  "mcpServers": {
    "ironsource-scan": {
      "command": "ironsource-scan-mcp",
      "args": []
    }
  }
}
```

Exposed MCP capabilities:
- **Tools**: `scan_repo`, `scan_file`, `extract_attack_surface`, `list_rules`
- **Prompt**: `audit_before_launch` (runs Tier 1 static + logic rules, then Tier 2 attack-surface deep review)

## 3. Use as a GitHub Action

```yaml
name: IronSource Security Gate
on: [push, pull_request]
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Burnsedia/ironsource-scan@v0.2.0
        with:
          path: "."
          format: "sarif"
          fail-on: "high"
          output: "ironsource.sarif"
```

## 4. Use as a Hermes / OpenClaw Skill

Copy [`skills/ironsource-scan/SKILL.md`](skills/ironsource-scan/SKILL.md) into `~/.hermes/skills/ironsource-scan/SKILL.md`.

## 5. Use as a Python Library (Micro-SaaS / API Engine)

```python
from ironsource_scan import extract_attack_surface, scan_directory

report = scan_directory("/path/to/repo")
surface = extract_attack_surface("/path/to/repo", max_files=12)
```

---

## Need a Deep Manual Security & Architecture Audit?

Static analysis catches repeatable structural and logic traps in seconds, while custom multi-tenant edge cases and production architecture decisions benefit from senior human review.

Book an async 48-72 hour **[IronSource Code Quality & Security Audit](https://baileyburnsed.dev/services/ironsource-audit/)** by Bailey Burnsed (`Burnsedia`).

## License

MIT
