"""Read-only static security & business-logic analyzer engine (zero untrusted code execution)."""
import fnmatch
import json
import os
import re
from pathlib import Path

from . import __version__
from .rules import (
    API_MUTATION_RE,
    ATOMIC_TX_RE,
    AUTH_CHECK_RE,
    BALANCE_CHECK_RE,
    BALANCE_WRITE_RE,
    CLIENT_PRICE_RE,
    CLIENT_SECRET_ENV_RE,
    CORS_WILDCARD_RE,
    CREATE_TABLE_RE,
    DB_BY_ID_MUTATION_RE,
    DJANGO_INSECURE_RE,
    DOCKER_INSECURE_RE,
    ENABLE_RLS_RE,
    FASTAPI_FLASK_CORS_RE,
    FASTAPI_MUTATION_RE,
    FIREBASE_OPEN_RULES_RE,
    FLASK_DEBUG_RE,
    ID_PARAM_RE,
    LIVE_SECRET_PATTERNS,
    LLM_CALL_RE,
    LLM_CAP_RE,
    MASS_ASSIGN_SPREAD_RE,
    OWNER_SCOPE_RE,
    PERMISSIVE_RLS_RE,
    PUBLIC_STORAGE_BUCKET_RE,
    RAILS_LARAVEL_MASS_ASSIGN_RE,
    RAW_SQL_INTERP_RE,
    RULES,
    SERVER_ACTION_MUTATION_RE,
    SEVERITY_ORDER,
    SEVERITY_PENALTY,
    STRIPE_CHARGE_RE,
    STRIPE_SIG_RE,
    STRIPE_WEBHOOK_RE,
    SYSTEM_PROMPT_INJECTION_RE,
    UNSAFE_HTML_RE,
    USE_SERVER_RE,
    USER_METADATA_AUTHZ_RE,
    VALIDATION_RE,
    WEBHOOK_GRANT_RE,
    WEBHOOK_IDEMPOTENCY_RE,
)

SKIP_DIRS = {
    ".git", "node_modules", ".next", "dist", "build", ".vercel", ".nuxt",
    "coverage", "__pycache__", ".venv", "venv", "vendor", "public", ".turbo",
    "tests", "__tests__", "test", "fixtures", "__mocks__",
}
CODE_EXTS = {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".rb", ".php"}
SQL_EXTS = {".sql"}
RULES_EXTS = {".rules"}
DOCKER_NAMES = {"dockerfile", "docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"}
MAX_FILE_BYTES = 250_000

INLINE_IGNORE_RE = re.compile(r"ironsource-ignore(?:\s+([A-Za-z0-9_,\s]+))?", re.I)


def _score_to_grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 65:
        return "C"
    if score >= 45:
        return "D"
    return "F"


def _strip_comments_preserve_lines(text: str, ext: str) -> str:
    """Replace comments with spaces while keeping every newline so line numbers stay exact."""
    if ext in (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".php", ".rules"):
        # Block comments /* ... */
        def _blank(m: re.Match) -> str:
            return re.sub(r"[^\n]", " ", m.group(0))

        cleaned = re.sub(r"/\*[\s\S]*?\*/", _blank, text)
        # Single-line // comments (avoid stripping https:// or http://)
        cleaned = re.sub(r"(?<!:)//[^\n]*", _blank, cleaned)
        return cleaned

    if ext in (".py", ".rb", ".yml", ".yaml") or ext == "":
        def _blank_hash(m: re.Match) -> str:
            return " " * len(m.group(0))

        return re.sub(r"(?m)(?:^|\s)#[^\n]*", _blank_hash, text)

    if ext == ".sql":
        def _blank_sql(m: re.Match) -> str:
            return re.sub(r"[^\n]", " ", m.group(0))

        cleaned = re.sub(r"/\*[\s\S]*?\*/", _blank_sql, text)
        cleaned = re.sub(r"--[^\n]*", _blank_sql, cleaned)
        return cleaned

    return text


def _line_of_offset(text: str, offset: int) -> int:
    return text.count("\n", 0, max(0, offset)) + 1


def _is_line_ignored(raw_lines: list[str], line_no: int, rule_code: str) -> bool:
    """Check current line and line immediately above for `ironsource-ignore [IS003|code]`."""
    rule_id = RULES[rule_code]["id"].lower()
    code_low = rule_code.lower()
    for idx in (line_no - 1, line_no - 2):
        if 0 <= idx < len(raw_lines):
            m = INLINE_IGNORE_RE.search(raw_lines[idx])
            if m:
                spec = (m.group(1) or "").strip().lower()
                if not spec:
                    return True
                tokens = {t.strip() for t in re.split(r"[,\s]+", spec) if t.strip()}
                if rule_id in tokens or code_low in tokens or "all" in tokens:
                    return True
    return False


def _load_ignore_patterns(root_dir: Path) -> list[str]:
    ig = root_dir / ".ironsourceignore"
    if not ig.exists():
        return []
    pats = []
    for line in ig.read_text(encoding="utf-8", errors="ignore").splitlines():
        s = line.strip()
        if s and not s.startswith("#"):
            pats.append(s)
    return pats


def _matches_ignore(rel: str, patterns: list[str]) -> bool:
    for pat in patterns:
        if fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(f"/{rel}", pat) or rel.startswith(pat.rstrip("/") + "/"):
            return True
    return False


def _has_nextjs_middleware_api_auth(root_dir: Path) -> bool:
    for cand in ("middleware.ts", "middleware.js", "src/middleware.ts", "src/middleware.js"):
        p = root_dir / cand
        if p.exists():
            try:
                raw = p.read_text(encoding="utf-8", errors="ignore")[:MAX_FILE_BYTES]
                clean = _strip_comments_preserve_lines(raw, p.suffix.lower())
                if AUTH_CHECK_RE.search(clean) and ("/api" in clean or "api/" in clean):
                    return True
            except Exception:
                pass
    return False


def _analyze_text(
    rel_path: str,
    fname: str,
    ext: str,
    raw_text: str,
    has_middleware_api_auth: bool = False,
) -> tuple[list[tuple[str, int]], bool, bool, bool, int]:
    """Return ([(rule_code, line_no), ...], has_live_secret, has_create_table, has_enable_rls, first_create_table_line)."""
    hits: list[tuple[str, int]] = []
    has_live_secret = False
    has_create_table = False
    has_enable_rls = False
    first_create_table_line = 1

    if fname in (".env", ".env.local", ".env.production"):
        return [("committed_env_file", 1)], True, False, False, 1

    if "ironsource-ignore-file" in raw_text[:400]:
        return [], False, False, False, 1

    raw_lines = raw_text.splitlines()
    text = _strip_comments_preserve_lines(raw_text, ext)

    def add_hit(code: str, offset: int = 0):
        line_no = _line_of_offset(text, offset)
        if not _is_line_ignored(raw_lines, line_no, code):
            if not any(c == code and ln == line_no for c, ln in hits):
                hits.append((code, line_no))

    # Universal secret exposure checks (run against raw_text for keys, never emitting secret value)
    m_csec = CLIENT_SECRET_ENV_RE.search(text)
    if m_csec:
        add_hit("client_exposed_secret_pattern", m_csec.start())
    for srx in LIVE_SECRET_PATTERNS:
        m_live = srx.search(raw_text)
        if m_live:
            has_live_secret = True
            add_hit("client_exposed_secret_pattern", m_live.start())
            break

    # Docker / docker-compose
    if fname.lower() in DOCKER_NAMES or fname.lower().startswith("dockerfile"):
        m_doc = DOCKER_INSECURE_RE.search(text)
        if m_doc:
            add_hit("docker_insecure_config", m_doc.start())
        return hits, has_live_secret, False, False, 1

    # Firebase rules
    if ext in RULES_EXTS or fname.lower() in ("firestore.rules", "storage.rules"):
        m_fb = FIREBASE_OPEN_RULES_RE.search(text)
        if m_fb:
            add_hit("firebase_permissive_rules", m_fb.start())
        return hits, has_live_secret, False, False, 1

    # SQL / Supabase migrations
    if ext in SQL_EXTS:
        m_ct = CREATE_TABLE_RE.search(text)
        if m_ct:
            has_create_table = True
            first_create_table_line = _line_of_offset(text, m_ct.start())
        if ENABLE_RLS_RE.search(text):
            has_enable_rls = True
        m_prls = PERMISSIVE_RLS_RE.search(text)
        if m_prls:
            add_hit("supabase_permissive_rls", m_prls.start())
        m_psb = PUBLIC_STORAGE_BUCKET_RE.search(text)
        if m_psb:
            add_hit("supabase_public_storage_bucket", m_psb.start())
        return hits, has_live_secret, has_create_table, has_enable_rls, first_create_table_line

    rel_norm = rel_path.replace("\\", "/").lower()
    is_api = ("/api/" in f"/{rel_norm}") or rel_norm.startswith("api/") or ("/routes/" in f"/{rel_norm}")

    # Next.js / Express API routes
    m_mut = API_MUTATION_RE.search(text)
    if is_api and m_mut:
        if not AUTH_CHECK_RE.search(text) and not has_middleware_api_auth:
            add_hit("unauth_api_routes", m_mut.start())
        if ("req.json" in text or "request.json" in text or "req.body" in text) and not VALIDATION_RE.search(text):
            idx = max(text.find("req.json"), text.find("request.json"), text.find("req.body"), m_mut.start())
            add_hit("missing_input_validation", idx)
        if "webhook" in rel_norm and STRIPE_WEBHOOK_RE.search(text) and not STRIPE_SIG_RE.search(text):
            add_hit("unverified_stripe_webhook", m_mut.start())

    # Next.js Server Actions ('use server')
    m_us = USE_SERVER_RE.search(text)
    if m_us:
        m_sm = SERVER_ACTION_MUTATION_RE.search(text)
        if m_sm and not AUTH_CHECK_RE.search(text):
            add_hit("nextjs_unauth_server_action", m_sm.start())

    # Python: Django / FastAPI / Flask
    if ext == ".py":
        m_dj = DJANGO_INSECURE_RE.search(text)
        if m_dj and ("settings" in rel_norm or "views" in rel_norm or "django" in text.lower()):
            add_hit("django_insecure_settings", m_dj.start())
        m_fc = FASTAPI_FLASK_CORS_RE.search(text)
        if m_fc:
            add_hit("fastapi_flask_insecure_config", m_fc.start())
        m_fd = FLASK_DEBUG_RE.search(text)
        if m_fd:
            add_hit("fastapi_flask_insecure_config", m_fd.start())
        m_fm = FASTAPI_MUTATION_RE.search(text)
        if m_fm and not AUTH_CHECK_RE.search(text):
            add_hit("fastapi_flask_insecure_config", m_fm.start())

    # Ruby / PHP: Rails / Laravel
    if ext in (".rb", ".php"):
        m_rl = RAILS_LARAVEL_MASS_ASSIGN_RE.search(text)
        if m_rl:
            add_hit("rails_laravel_mass_assignment", m_rl.start())

    # LLM spend caps
    m_llm = LLM_CALL_RE.search(text)
    if m_llm and not LLM_CAP_RE.search(text):
        add_hit("unbounded_llm_calls", m_llm.start())

    # Open CORS
    m_cors = CORS_WILDCARD_RE.search(text)
    if m_cors:
        add_hit("open_cors_wildcard", m_cors.start())

    # XSS / SQL injection
    m_xss = UNSAFE_HTML_RE.search(text)
    if m_xss:
        add_hit("unsafe_html_or_sql", m_xss.start())
    else:
        m_sql = RAW_SQL_INTERP_RE.search(text)
        if m_sql:
            add_hit("unsafe_html_or_sql", m_sql.start())

    # --- Tier 1 Business-Logic Heuristics (IS020-IS024) ---
    # IS020: IDOR (record mutated by ID without owner/tenant scoping)
    if ID_PARAM_RE.search(text):
        m_idor = DB_BY_ID_MUTATION_RE.search(text)
        if m_idor and not OWNER_SCOPE_RE.search(text):
            add_hit("logic_idor_missing_owner_filter", m_idor.start())

    # IS021: Client-trusted pricing passed to Stripe
    if STRIPE_CHARGE_RE.search(text):
        m_pr = CLIENT_PRICE_RE.search(text)
        if m_pr:
            add_hit("logic_client_trusted_price", m_pr.start())

    # IS022: Mass assignment raw request payload spread into DB write
    m_ma = MASS_ASSIGN_SPREAD_RE.search(text)
    if m_ma:
        add_hit("logic_mass_assignment", m_ma.start())

    # IS023: Non-idempotent Stripe webhook granting credits/access
    m_wh = WEBHOOK_GRANT_RE.search(text)
    if m_wh and not WEBHOOK_IDEMPOTENCY_RE.search(text):
        add_hit("logic_non_idempotent_webhook", m_wh.start())

    # IS024: Non-atomic read-then-write balance/credit update
    m_bc = BALANCE_CHECK_RE.search(text)
    if m_bc and BALANCE_WRITE_RE.search(text) and not ATOMIC_TX_RE.search(text):
        add_hit("logic_non_atomic_balance_update", m_bc.start())

    # IS025: Supabase client-mutable user_metadata authorization bypass
    m_um = USER_METADATA_AUTHZ_RE.search(text)
    if m_um:
        add_hit("supabase_user_metadata_authz", m_um.start())

    # IS026: Direct user input concatenated into LLM system prompt
    m_pi = SYSTEM_PROMPT_INJECTION_RE.search(text)
    if m_pi:
        add_hit("llm_prompt_injection_sink", m_pi.start())

    # IS027: Public Supabase storage bucket creation in JS/TS
    m_sb = PUBLIC_STORAGE_BUCKET_RE.search(text)
    if m_sb:
        add_hit("supabase_public_storage_bucket", m_sb.start())

    return hits, has_live_secret, has_create_table, has_enable_rls, first_create_table_line


def _build_findings_list(finding_locs: dict[str, list[dict]]) -> list[dict]:
    items = []
    for code, locs in finding_locs.items():
        meta = RULES[code]
        files = list(dict.fromkeys(loc["file"] for loc in locs))
        items.append({
            "id": meta["id"],
            "code": code,
            "title": meta["title"],
            "severity": meta["severity"],
            "category": meta["category"],
            "stack": meta.get("stack", "universal"),
            "risk": meta["risk"],
            "files": files,
            "locations": locs,
            "file_count": len(files),
            "fix_before": meta["fix_before"],
            "fix_after": meta["fix_after"],
        })
    items.sort(key=lambda x: (-SEVERITY_ORDER.get(x["severity"].lower(), 0), x["id"]))
    return items


def _detect_stacks(root_dir: Path) -> list[str]:
    stacks: set[str] = set()
    pkg_path = root_dir / "package.json"
    if pkg_path.exists():
        try:
            pkg = json.loads(pkg_path.read_text(encoding="utf-8", errors="ignore"))
            deps = {**(pkg.get("dependencies") or {}), **(pkg.get("devDependencies") or {})}
            dep_keys = {k.lower() for k in deps.keys()}
            if "next" in dep_keys:
                stacks.add("nextjs")
            if any("supabase" in k for k in dep_keys):
                stacks.add("supabase")
            if any("stripe" in k for k in dep_keys):
                stacks.add("stripe")
            if any(k in dep_keys for k in ("openai", "@anthropic-ai/sdk", "ai", "@google/generative-ai")):
                stacks.add("llm_sdk")
            if "express" in dep_keys or "fastify" in dep_keys or "hono" in dep_keys:
                stacks.add("node_api")
            if "firebase" in dep_keys or "firebase-admin" in dep_keys:
                stacks.add("firebase")
            if "prisma" in dep_keys or "@prisma/client" in dep_keys or "drizzle-orm" in dep_keys:
                stacks.add("orm")
            if "vite" in dep_keys or "react" in dep_keys or "vue" in dep_keys:
                stacks.add("react_vite")
        except Exception:
            pass

    for py_dep in ("requirements.txt", "pyproject.toml"):
        p = root_dir / py_dep
        if p.exists():
            txt = p.read_text(encoding="utf-8", errors="ignore").lower()
            if "django" in txt:
                stacks.add("django")
            if "fastapi" in txt:
                stacks.add("fastapi")
            if "flask" in txt:
                stacks.add("flask")

    if (root_dir / "Gemfile").exists():
        stacks.add("rails")
    if (root_dir / "composer.json").exists():
        stacks.add("laravel")
    if (root_dir / "firestore.rules").exists() or (root_dir / "firebase.json").exists():
        stacks.add("firebase")
    if (root_dir / "Dockerfile").exists() or (root_dir / "docker-compose.yml").exists():
        stacks.add("docker")
    return sorted(stacks)


def scan_single_file(path: str | Path) -> dict:
    """Statically scan a single source, SQL, Firebase rules, or Docker file (read-only)."""
    fpath = Path(path).resolve()
    if not fpath.exists() or not fpath.is_file():
        raise FileNotFoundError(f"File not found: {fpath}")

    fname = fpath.name
    ext = fpath.suffix.lower()
    raw_text = ""
    if fname not in (".env", ".env.local", ".env.production"):
        raw_text = fpath.read_text(encoding="utf-8", errors="ignore")[:MAX_FILE_BYTES]

    hits, has_live_secret, has_create_table, has_enable_rls, first_ct_line = _analyze_text(
        str(fpath), fname, ext, raw_text
    )
    if has_create_table and not has_enable_rls:
        hits.append(("supabase_missing_rls", first_ct_line))

    finding_locs: dict[str, list[dict]] = {}
    for code, line_no in hits:
        finding_locs.setdefault(code, []).append({"file": fpath.name, "line": line_no})

    findings = _build_findings_list(finding_locs)
    score = max(0, 100 - sum(SEVERITY_PENALTY.get(f["severity"], 5) for f in findings))
    return {
        "tool": "ironsource-scan",
        "version": __version__,
        "target": str(fpath),
        "files_analyzed": 1,
        "total_loc": raw_text.count("\n") + 1 if raw_text else 0,
        "score": score,
        "grade": _score_to_grade(score),
        "has_live_secret": has_live_secret,
        "finding_codes": [f["code"] for f in findings],
        "findings": findings,
    }


def scan_directory(path: str | Path) -> dict:
    """Statically scan a repository directory (read-only; never executes code or stores raw secrets)."""
    root_dir = Path(path).resolve()
    if not root_dir.exists() or not root_dir.is_dir():
        raise FileNotFoundError(f"Directory not found: {root_dir}")

    ignore_pats = _load_ignore_patterns(root_dir)
    has_mw_auth = _has_nextjs_middleware_api_auth(root_dir)
    stacks = _detect_stacks(root_dir)

    finding_locs: dict[str, list[dict]] = {}
    files_analyzed = 0
    total_loc = 0
    has_live_secret = False
    has_create_table = False
    has_enable_rls = False
    first_sql_missing_rls = ("supabase/migrations/", 1)

    def record(code: str, rel_path: str, line_no: int):
        lst = finding_locs.setdefault(code, [])
        loc = {"file": rel_path, "line": line_no}
        if loc not in lst and len(lst) < 15:
            lst.append(loc)

    for root, dirs, files in os.walk(root_dir):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for fname in files:
            fpath = Path(root) / fname
            rel = str(fpath.relative_to(root_dir)).replace("\\", "/")
            if ignore_pats and _matches_ignore(rel, ignore_pats):
                continue

            if fname in (".env", ".env.local", ".env.production"):
                has_live_secret = True
                record("committed_env_file", rel, 1)
                continue

            ext = fpath.suffix.lower()
            is_special = (
                fname.lower() in DOCKER_NAMES
                or fname.lower().startswith("dockerfile")
                or fname.lower() in ("firestore.rules", "storage.rules")
            )
            if ext not in CODE_EXTS and ext not in SQL_EXTS and ext not in RULES_EXTS and not is_special:
                continue
            try:
                if fpath.stat().st_size > MAX_FILE_BYTES:
                    continue
                raw_text = fpath.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue

            files_analyzed += 1
            total_loc += raw_text.count("\n") + 1
            hits, secret_hit, tbl_hit, rls_hit, ct_line = _analyze_text(
                rel, fname, ext, raw_text, has_middleware_api_auth=has_mw_auth
            )
            if secret_hit:
                has_live_secret = True
            if tbl_hit:
                has_create_table = True
                if not rls_hit and first_sql_missing_rls[0] == "supabase/migrations/":
                    first_sql_missing_rls = (rel, ct_line)
            if rls_hit:
                has_enable_rls = True
            for code, line_no in hits:
                record(code, rel, line_no)

    if has_create_table and not has_enable_rls:
        record("supabase_missing_rls", first_sql_missing_rls[0], first_sql_missing_rls[1])

    findings = _build_findings_list(finding_locs)
    score = max(0, 100 - sum(SEVERITY_PENALTY.get(f["severity"], 5) for f in findings))
    return {
        "tool": "ironsource-scan",
        "version": __version__,
        "target": str(root_dir),
        "stacks": stacks,
        "middleware_api_auth_detected": has_mw_auth,
        "files_analyzed": files_analyzed,
        "total_loc": total_loc,
        "score": score,
        "grade": _score_to_grade(score),
        "has_live_secret": has_live_secret,
        "finding_codes": [f["code"] for f in findings],
        "finding_files": {f["code"]: f["files"] for f in findings},
        "findings": findings,
    }


def _scrub_secrets(text: str) -> str:
    out = text
    for srx in LIVE_SECRET_PATTERNS:
        out = srx.sub("[REDACTED_SECRET]", out)
    return out


def extract_attack_surface(path: str | Path, max_files: int = 15, max_chars_per_file: int = 3500) -> dict:
    """Tier 2 Logic Audit helper: deterministically extract the high-risk attack surface
    (auth/middleware, mutating APIs, Server Actions, billing/webhooks, DB schemas/rules)
    so an IDE LLM (via MCP) or paid auditor can hunt deep business-logic bugs cleanly."""
    root_dir = Path(path).resolve()
    static_report = scan_directory(root_dir)
    ignore_pats = _load_ignore_patterns(root_dir)

    candidates: list[tuple[int, str, str, str]] = []
    for root, dirs, files in os.walk(root_dir):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for fname in files:
            if fname in (".env", ".env.local", ".env.production"):
                continue
            fpath = Path(root) / fname
            rel = str(fpath.relative_to(root_dir)).replace("\\", "/")
            if ignore_pats and _matches_ignore(rel, ignore_pats):
                continue
            ext = fpath.suffix.lower()
            rel_low = rel.lower()
            if ext not in CODE_EXTS and ext not in SQL_EXTS and ext not in RULES_EXTS:
                continue
            try:
                if fpath.stat().st_size > MAX_FILE_BYTES:
                    continue
                raw = fpath.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue

            weight = 0
            surface = ""
            if "webhook" in rel_low or "stripe" in rel_low or "checkout" in rel_low or "billing" in rel_low:
                weight, surface = 100, "billing_and_webhooks"
            elif "middleware" in rel_low or "auth" in rel_low or "session" in rel_low:
                weight, surface = 90, "auth_and_middleware"
            elif ext in SQL_EXTS or ext in RULES_EXTS or "schema.prisma" in rel_low:
                weight, surface = 85, "database_schema_and_rls"
            elif USE_SERVER_RE.search(raw):
                weight, surface = 80, "server_actions"
            elif ("/api/" in f"/{rel_low}" or rel_low.startswith("api/")) and API_MUTATION_RE.search(raw):
                weight, surface = 75, "mutating_api_routes"
            elif "settings.py" in rel_low or "views.py" in rel_low:
                weight, surface = 70, "backend_config_and_views"

            if weight > 0:
                candidates.append((weight, surface, rel, _scrub_secrets(raw[:max_chars_per_file])))

    candidates.sort(key=lambda x: (-x[0], x[2]))
    selected = [
        {"surface": s, "file": rel, "priority": w, "snippet": snip}
        for w, s, rel, snip in candidates[:max_files]
    ]

    return {
        "tool": "ironsource-scan",
        "version": __version__,
        "target": str(root_dir),
        "static_summary": {
            "score": static_report["score"],
            "grade": static_report["grade"],
            "stacks": static_report["stacks"],
            "finding_codes": static_report["finding_codes"],
            "findings_count": len(static_report["findings"]),
        },
        "attack_surface_files": selected,
        "logic_audit_checklist": [
            "IDOR & Multi-Tenant Isolation: Does every read/update/delete verify the authenticated user owns the target record or organization?",
            "Billing & Pricing Integrity: Are prices, plan IDs, discounts, and credit amounts resolved strictly server-side?",
            "Webhook Replay & Idempotency: Are Stripe/payment webhooks signature-verified AND deduplicated by event.id?",
            "State-Machine & Race Conditions: Are credit deductions, quota limits, and one-time coupons enforced atomically in the DB?",
            "Privilege Escalation & Mass Assignment: Can a user submit role/plan/admin fields on profile or signup endpoints?",
            "Cost & Abuse Controls: Are LLM calls, email sends, and expensive routes rate-limited with hard max_tokens/budget caps?",
        ],
    }


def format_text(result: dict) -> str:
    lines = [
        f"IronSource Scan v{result['version']} | Score: {result['score']}/100 (Grade {result['grade']})",
        f"Target: {result['target']} | Files: {result['files_analyzed']} | LOC: {result['total_loc']}",
    ]
    if result.get("stacks"):
        lines.append(f"Detected stack: {', '.join(result['stacks'])}")
    lines.append("")
    if not result["findings"]:
        lines.append("PASS: Zero static security or business-logic issues detected.")
        return "\n".join(lines)

    for f in result["findings"]:
        locs = ", ".join(f"{l['file']}:{l['line']}" for l in f["locations"][:5])
        lines.append(f"[{f['severity'].upper()}] {f['id']} {f['title']} ({f['code']})")
        lines.append(f"  Risk:      {f['risk']}")
        lines.append(f"  Locations: {locs}")
    lines.append("")
    lines.append("Need a deep manual architecture & logic review in 48 hours? https://baileyburnsed.dev/services/ironsource-audit/")
    return "\n".join(lines)


def format_markdown(result: dict) -> str:
    lines = [
        f"# IronSource Scan Report (Grade {result['grade']} | {result['score']}/100)",
        "",
        f"- **Files analyzed:** {result['files_analyzed']} ({result['total_loc']} LOC)",
        f"- **Detected stack:** {', '.join(result.get('stacks') or ['generic'])}",
        f"- **Findings:** {len(result['findings'])}",
        "",
    ]
    if not result["findings"]:
        lines.append("No static security or business-logic issues detected.")
        return "\n".join(lines)

    lines.append("| ID | Severity | Category | Finding | Locations |")
    lines.append("| :--- | :--- | :--- | :--- | :--- |")
    for f in result["findings"]:
        lstr = ", ".join(f"`{l['file']}:{l['line']}`" for l in f["locations"][:3])
        lines.append(f"| {f['id']} | **{f['severity']}** | {f['category']} | {f['title']} | {lstr} |")
    lines.append("")
    for f in result["findings"]:
        lines.extend([
            f"## {f['id']}: {f['title']} ({f['severity']})",
            f"{f['risk']}",
            "",
            "```",
            f["fix_after"],
            "```",
            "",
        ])
    return "\n".join(lines)


def format_sarif(result: dict) -> dict:
    """Return SARIF 2.1.0 dict with exact line annotations compatible with GitHub Code Scanning."""
    level_map = {"Critical": "error", "High": "error", "Medium": "warning", "Low": "note"}
    rules_sarif = []
    results_sarif = []
    for f in result["findings"]:
        rules_sarif.append({
            "id": f["id"],
            "name": f["code"],
            "shortDescription": {"text": f["title"]},
            "fullDescription": {"text": f["risk"]},
            "defaultConfiguration": {"level": level_map.get(f["severity"], "warning")},
        })
        for loc in f["locations"]:
            results_sarif.append({
                "ruleId": f["id"],
                "level": level_map.get(f["severity"], "warning"),
                "message": {"text": f"{f['title']}. {f['risk']}"},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": loc["file"]},
                        "region": {"startLine": int(loc["line"])},
                    }
                }],
            })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "ironsource-scan",
                    "version": result["version"],
                    "informationUri": "https://github.com/Burnsedia/ironsource-scan",
                    "rules": rules_sarif,
                }
            },
            "results": results_sarif,
        }],
    }
