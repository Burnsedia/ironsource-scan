# Architecture Decision Log (ADRs)

## ADR-001: Zero Third-Party Python Dependencies
- **Date:** 2026-12-12
- **Status:** Accepted
- **Context / Constraint:** The scanner needs to run instantaneously inside Cursor/Claude/Hermes MCP configs, minimal CI runners, and a $7/mo Linux VPS without dependency drift or virtualenv breakage.
- **Options Considered:**
  1. Wrap Semgrep + FastMCP (`mcp` SDK) (rejected for v0.1 due to heavy native binaries and package version friction across hosts).
  2. Pure Python 3.10+ standard library for the scanner, CLI, SARIF emitter, and stdio JSON-RPC 2.0 MCP server (chosen).
- **Decision:** Keep the core package 100% stdlib-only (`dependencies = []` in `pyproject.toml`).
- **Tradeoffs Accepted:** Pattern-based static checks can produce occasional heuristics compared to full cross-file taint analysis; mitigated by targeting high-precision patterns common in Next.js/Supabase/Stripe/LLM stacks.
- **Measured Outcome:** Sub-second scan times on typical SaaS repos and instant install anywhere Python 3.10+ exists.

## ADR-002: Strictly Read-Only Static Analysis & Zero Secret Storage
- **Date:** 2026-12-12
- **Status:** Accepted
- **Context / Constraint:** Scanning untrusted or AI-generated repos carries supply-chain risk if build scripts run, and logging matched API keys creates a secondary credential leak.
- **Options Considered:**
  1. Run `npm install` + `npm audit` + AST tooling inside target repos (rejected: untrusted code execution risk).
  2. Pure read-only file inspection with boolean/file-path secret reporting only (chosen).
- **Decision:** Never execute target code; never emit matched secret token strings in any output format.
- **Tradeoffs Accepted:** Does not evaluate runtime behavior or dynamic middleware chains.
- **Measured Outcome:** Safe to run in CI, local IDEs, and automated batch benchmark scans.

## ADR-003: Single Core Engine Across CLI, MCP, Skill, GitHub Action, and Micro-SaaS
- **Date:** 2026-12-12
- **Status:** Accepted
- **Context / Constraint:** Maintaining separate rule sets for a CLI, an MCP server, and a web scanner guarantees rule drift.
- **Options Considered:**
  1. Separate scripts for blog benchmarks, MCP, and CI (rejected: duplicated maintenance).
  2. One importable `ironsource_scan` Python package with thin adapters (`cli.py`, `mcp_server.py`, `action.yml`, `SKILL.md`) (chosen).
- **Decision:** All rules live in `ironsource_scan/rules.py` and all scanning/scoring lives in `ironsource_scan/scanner.py`.
- **Tradeoffs Accepted:** Slightly more upfront packaging structure than a single standalone script.
- **Measured Outcome:** Adding a new security rule updates the CLI, MCP server, GitHub Action, Hermes skill, and web API backend simultaneously.
