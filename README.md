# IronSource Scan

**Fast, zero-dependency static security scanner, MCP server, GitHub Action, and Hermes skill for AI-built (Lovable, Bolt.new, v0, Cursor, Replit) Next.js, Supabase, Stripe, and LLM apps.**

Catch the top 10 production security and spend traps before launch in under a second, without executing a single line of untrusted code.

## What It Catches

| ID | Severity | Rule | What Breaks in Production |
| :--- | :--- | :--- | :--- |
| `IS001` | **Critical** | `supabase_missing_rls` | SQL `CREATE TABLE` migrations missing `ENABLE ROW LEVEL SECURITY` |
| `IS002` | **High** | `supabase_permissive_rls` | Blanket `USING (true)` / `WITH CHECK (true)` write policies |
| `IS003` | **Critical** | `unauth_api_routes` | `POST`/`PUT`/`PATCH`/`DELETE` `/api/*` handlers missing server-side auth checks |
| `IS004` | **Critical** | `unverified_stripe_webhook` | Stripe webhook handlers missing `stripe.webhooks.constructEvent()` |
| `IS005` | **Critical** | `client_exposed_secret_pattern` | `NEXT_PUBLIC_`/`VITE_` server secrets or hardcoded live API keys |
| `IS006` | **Critical** | `committed_env_file` | Tracked `.env` / `.env.local` files committed to the repo |
| `IS007` | **High** | `unbounded_llm_calls` | OpenAI / Anthropic / Vercel AI SDK calls missing `max_tokens` caps |
| `IS008` | **High** | `unsafe_html_or_sql` | Dynamic `dangerouslySetInnerHTML` or interpolated raw SQL strings |
| `IS009` | **Medium** | `missing_input_validation` | Mutating API routes reading raw `req.json()` without Zod/Pydantic validation |
| `IS010` | **Medium** | `open_cors_wildcard` | Wildcard `Access-Control-Allow-Origin: *` on backend API routes |

Every scan outputs a **0-100 Security Score**, **A-F Grade**, exact file paths, and sanitized before/after production fix code. Raw secret strings are **never** printed or stored.

---

## 1. Quick Start (CLI)

Requires Python 3.10+ (zero external dependencies):

```bash
pip install git+https://github.com/Burnsedia/ironsource-scan.git

# Scan current directory
ironsource-scan .

# JSON report (great for CI or web/micro-SaaS backends)
ironsource-scan scan . --format json

# Markdown remediation report
ironsource-scan scan . --format markdown -o SECURITY_AUDIT.md

# SARIF 2.1.0 for GitHub Code Scanning, failing CI on High/Critical issues
ironsource-scan scan . --format sarif --fail-on high -o ironsource.sarif
```

## 2. Use as an MCP Server (Cursor, Claude Code, Windsurf, Hermes, Antigravity)

Add `ironsource-scan-mcp` to your MCP configuration so your AI coding agent audits its own code before shipping:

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

Exposed MCP tools:
- `scan_repo(path, output_format="json"|"markdown")`
- `scan_file(path)`
- `list_rules()`

## 3. Use as a GitHub Action

```yaml
name: IronSource Security Gate
on: [push, pull_request]
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Burnsedia/ironsource-scan@main
        with:
          path: "."
          format: "markdown"
          fail-on: "high"
```

## 4. Use as a Hermes / OpenClaw Agent Skill

Copy [`skills/ironsource-scan/SKILL.md`](skills/ironsource-scan/SKILL.md) into your agent's skills directory (`~/.hermes/skills/ironsource-scan/SKILL.md`).

## 5. Use as a Python Library (Micro-SaaS / API Engine)

```python
from ironsource_scan import scan_directory

report = scan_directory("/path/to/repo")
print(report["score"], report["grade"], report["finding_codes"])
```

---

## Need a Deep Manual Security & Architecture Audit?

Static analysis catches repeatable structural bugs in seconds, but business-logic flaws, tenant isolation edge cases, and billing race conditions require senior human eyes.

Book an async 48-72 hour **[IronSource Code Quality & Security Audit](https://baileyburnsed.dev/services/ironsource-audit/)** by Bailey Burnsed (`Burnsedia`).

## License

MIT
