# IronSource Scan Specification (SDD)

## 1. Problem & Target User
Founders and developers shipping AI-generated MVPs (Lovable, Bolt.new, v0, Cursor, Replit) frequently deploy Next.js, Supabase, Stripe, and LLM apps with repeatable, high-impact security flaws: missing Row Level Security (RLS), unauthenticated mutating API routes, unverified Stripe webhooks, exposed `NEXT_PUBLIC_` secret keys, committed `.env` files, and unbounded LLM token spend.

Existing enterprise SAST suites are slow, noisy, and require heavy configuration. Builders need a sub-second, zero-dependency static check they can run locally, inside an IDE via MCP, inside Hermes Agent as a skill, in GitHub Actions CI, or as the core engine of a hosted pre-launch micro-SaaS.

## 2. Non-Negotiable Constraints
- **Zero external Python dependencies**: Must run on stock Python 3.10+ stdlib so installation never breaks in CI, MCP hosts, or minimal Linux VPS environments.
- **Strictly read-only**: Never execute scanned repository code, `npm` lifecycle scripts, or network probes.
- **Zero raw secret emission**: Detecting a leaked key or `.env` file must NEVER copy or print the secret value into stdout, JSON, Markdown, or SARIF output.
- **Multi-surface reuse**: One core scanner (`ironsource_scan.scanner`) powers the CLI, MCP stdio server, Hermes skill, GitHub Action, and future hosted web API.

## 3. Scope & Acceptance Criteria
- [x] Static rules `IS001` through `IS010` covering Supabase RLS, API auth, Stripe webhook signatures, secret exposure, `.env` tracking, LLM token caps, CORS, input validation, and XSS/SQLi.
- [x] Numeric `score` (0-100) and `grade` (`A`-`F`) plus sanitized before/after fix snippets per finding.
- [x] Output formats: `text`, `json`, `markdown`, and GitHub Code Scanning `sarif` (2.1.0), plus `--fail-on` CI exit codes.
- [x] Zero-dependency stdio JSON-RPC 2.0 MCP server (`ironsource-scan-mcp`) exposing `scan_repo`, `scan_file`, and `list_rules`.
- [x] Drop-in agent skill (`skills/ironsource-scan/SKILL.md`) and composite GitHub Action (`action.yml`).
- **Explicitly Out of Scope for v0.1**: Active DAST probing against live URLs, executing target repo tests, or auto-mutating user files without explicit review.

## 4. Verification & Shipped Result
- Verified via `python3 -m unittest discover -s tests -v` covering all 10 rules, clean-repo passes, SARIF schema output, CLI exit codes, and end-to-end MCP JSON-RPC stdio tool calls.
