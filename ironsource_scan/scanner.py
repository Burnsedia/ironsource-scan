"""Read-only static security analyzer engine (zero untrusted code execution)."""
import json
import os
from pathlib import Path

from . import __version__
from .rules import (
    API_MUTATION_RE,
    AUTH_CHECK_RE,
    CLIENT_SECRET_ENV_RE,
    CORS_WILDCARD_RE,
    CREATE_TABLE_RE,
    ENABLE_RLS_RE,
    LIVE_SECRET_PATTERNS,
    LLM_CALL_RE,
    LLM_CAP_RE,
    PERMISSIVE_RLS_RE,
    RAW_SQL_INTERP_RE,
    RULES,
    SEVERITY_ORDER,
    SEVERITY_PENALTY,
    STRIPE_SIG_RE,
    STRIPE_WEBHOOK_RE,
    UNSAFE_HTML_RE,
    VALIDATION_RE,
)

SKIP_DIRS = {
    ".git", "node_modules", ".next", "dist", "build", ".vercel", ".nuxt",
    "coverage", "__pycache__", ".venv", "venv", "vendor", "public", ".turbo",
    "tests", "__tests__", "test", "fixtures", "__mocks__",
}
CODE_EXTS = {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py"}
SQL_EXTS = {".sql"}
MAX_FILE_BYTES = 250_000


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


def _analyze_text(rel_path: str, fname: str, ext: str, text: str) -> tuple[list[str], bool, bool, bool]:
    """Return (triggered_rule_codes, has_live_secret, has_create_table, has_enable_rls)."""
    hits: list[str] = []
    has_live_secret = False
    has_create_table = False
    has_enable_rls = False

    if fname in (".env", ".env.local", ".env.production"):
        return ["committed_env_file"], True, False, False

    if "ironsource-ignore-file" in text[:400]:
        return [], False, False, False

    if CLIENT_SECRET_ENV_RE.search(text):
        hits.append("client_exposed_secret_pattern")
    for srx in LIVE_SECRET_PATTERNS:
        if srx.search(text):
            has_live_secret = True
            if "client_exposed_secret_pattern" not in hits:
                hits.append("client_exposed_secret_pattern")
            break

    if ext in SQL_EXTS:
        if CREATE_TABLE_RE.search(text):
            has_create_table = True
        if ENABLE_RLS_RE.search(text):
            has_enable_rls = True
        if PERMISSIVE_RLS_RE.search(text):
            hits.append("supabase_permissive_rls")
        return hits, has_live_secret, has_create_table, has_enable_rls

    rel_norm = rel_path.replace("\\", "/").lower()
    is_api = ("/api/" in f"/{rel_norm}") or rel_norm.startswith("api/")
    if is_api and API_MUTATION_RE.search(text):
        if not AUTH_CHECK_RE.search(text):
            hits.append("unauth_api_routes")
        if ("req.json" in text or "request.json" in text or "req.body" in text) and not VALIDATION_RE.search(text):
            hits.append("missing_input_validation")
        if "webhook" in rel_norm and STRIPE_WEBHOOK_RE.search(text) and not STRIPE_SIG_RE.search(text):
            hits.append("unverified_stripe_webhook")

    if LLM_CALL_RE.search(text) and not LLM_CAP_RE.search(text):
        hits.append("unbounded_llm_calls")

    if CORS_WILDCARD_RE.search(text):
        hits.append("open_cors_wildcard")

    if UNSAFE_HTML_RE.search(text) or RAW_SQL_INTERP_RE.search(text):
        hits.append("unsafe_html_or_sql")

    return hits, has_live_secret, has_create_table, has_enable_rls


def _build_findings_list(finding_files: dict[str, list[str]]) -> list[dict]:
    items = []
    for code, files in finding_files.items():
        meta = RULES[code]
        items.append({
            "id": meta["id"],
            "code": code,
            "title": meta["title"],
            "severity": meta["severity"],
            "category": meta["category"],
            "risk": meta["risk"],
            "files": files,
            "file_count": len(files),
            "fix_before": meta["fix_before"],
            "fix_after": meta["fix_after"],
        })
    items.sort(key=lambda x: (-SEVERITY_ORDER.get(x["severity"].lower(), 0), x["id"]))
    return items


def scan_single_file(path: str | Path) -> dict:
    """Statically scan a single source or SQL file (read-only; never emits raw secrets)."""
    fpath = Path(path).resolve()
    if not fpath.exists() or not fpath.is_file():
        raise FileNotFoundError(f"File not found: {fpath}")

    fname = fpath.name
    ext = fpath.suffix.lower()
    text = ""
    if fname not in (".env", ".env.local", ".env.production"):
        text = fpath.read_text(encoding="utf-8", errors="ignore")[:MAX_FILE_BYTES]

    hits, has_live_secret, has_create_table, has_enable_rls = _analyze_text(str(fpath), fname, ext, text)
    if has_create_table and not has_enable_rls:
        hits.append("supabase_missing_rls")

    finding_files = {c: [str(fpath.name)] for c in dict.fromkeys(hits)}
    findings = _build_findings_list(finding_files)
    score = max(0, 100 - sum(SEVERITY_PENALTY.get(f["severity"], 5) for f in findings))
    return {
        "tool": "ironsource-scan",
        "version": __version__,
        "target": str(fpath),
        "files_analyzed": 1,
        "total_loc": text.count("\n") + 1 if text else 0,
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

    finding_files: dict[str, list[str]] = {}
    stacks: set[str] = set()
    files_analyzed = 0
    total_loc = 0
    has_live_secret = False
    has_create_table = False
    has_enable_rls = False
    first_sql_missing_rls = ""

    def record(code: str, rel_path: str):
        lst = finding_files.setdefault(code, [])
        if rel_path and rel_path not in lst and len(lst) < 10:
            lst.append(rel_path)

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
            if "vite" in dep_keys or "react" in dep_keys:
                stacks.add("react_vite")
        except Exception:
            pass

    for root, dirs, files in os.walk(root_dir):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for fname in files:
            fpath = Path(root) / fname
            rel = str(fpath.relative_to(root_dir)).replace("\\", "/")

            if fname in (".env", ".env.local", ".env.production"):
                has_live_secret = True
                record("committed_env_file", rel)
                continue

            ext = fpath.suffix.lower()
            if ext not in CODE_EXTS and ext not in SQL_EXTS:
                continue
            try:
                if fpath.stat().st_size > MAX_FILE_BYTES:
                    continue
                text = fpath.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue

            files_analyzed += 1
            total_loc += text.count("\n") + 1
            hits, secret_hit, tbl_hit, rls_hit = _analyze_text(rel, fname, ext, text)
            if secret_hit:
                has_live_secret = True
            if tbl_hit:
                has_create_table = True
                if not rls_hit and not first_sql_missing_rls:
                    first_sql_missing_rls = rel
            if rls_hit:
                has_enable_rls = True
            for code in hits:
                record(code, rel)

    if has_create_table and not has_enable_rls:
        record("supabase_missing_rls", first_sql_missing_rls or "supabase/migrations/")

    findings = _build_findings_list(finding_files)
    score = max(0, 100 - sum(SEVERITY_PENALTY.get(f["severity"], 5) for f in findings))
    return {
        "tool": "ironsource-scan",
        "version": __version__,
        "target": str(root_dir),
        "stacks": sorted(stacks),
        "files_analyzed": files_analyzed,
        "total_loc": total_loc,
        "score": score,
        "grade": _score_to_grade(score),
        "has_live_secret": has_live_secret,
        "finding_codes": [f["code"] for f in findings],
        "finding_files": finding_files,
        "findings": findings,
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
        lines.append("PASS: Zero static security issues detected.")
        return "\n".join(lines)

    for f in result["findings"]:
        lines.append(f"[{f['severity'].upper()}] {f['id']} {f['title']} ({f['code']})")
        lines.append(f"  Risk:  {f['risk']}")
        lines.append(f"  Files: {', '.join(f['files'][:5])}")
    lines.append("")
    lines.append("Need a deep manual architecture & security review in 48 hours? https://baileyburnsed.dev/services/ironsource-audit/")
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
        lines.append("No static security issues detected.")
        return "\n".join(lines)

    lines.append("| ID | Severity | Finding | Files |")
    lines.append("| :--- | :--- | :--- | :--- |")
    for f in result["findings"]:
        fstr = ", ".join(f"`{x}`" for x in f["files"][:3])
        lines.append(f"| {f['id']} | **{f['severity']}** | {f['title']} | {fstr} |")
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
    """Return SARIF 2.1.0 dict compatible with GitHub Code Scanning."""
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
        for rel in f["files"]:
            results_sarif.append({
                "ruleId": f["id"],
                "level": level_map.get(f["severity"], "warning"),
                "message": {"text": f"{f['title']}. {f['risk']}"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": rel}}}],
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
