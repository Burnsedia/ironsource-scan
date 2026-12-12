"""CLI entrypoint for ironsource-scan."""
import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .rules import RULES, SEVERITY_ORDER
from .scanner import (
    extract_attack_surface,
    format_markdown,
    format_sarif,
    format_text,
    scan_directory,
    scan_single_file,
)


def _should_fail(result: dict, fail_on: str | None) -> bool:
    if not fail_on or fail_on == "none":
        return False
    threshold = SEVERITY_ORDER.get(fail_on.lower(), 4)
    return any(
        SEVERITY_ORDER.get(f["severity"].lower(), 0) >= threshold
        for f in result.get("findings", [])
    )


def cmd_scan(args: argparse.Namespace) -> int:
    target = Path(args.path).resolve()
    if target.is_file():
        res = scan_single_file(target)
    elif target.is_dir():
        res = scan_directory(target)
    else:
        print(f"Error: path does not exist: {target}", file=sys.stderr)
        return 1

    if args.format == "json":
        out = json.dumps(res, indent=2)
    elif args.format == "markdown":
        out = format_markdown(res)
    elif args.format == "sarif":
        out = json.dumps(format_sarif(res), indent=2)
    else:
        out = format_text(res)

    if args.output:
        Path(args.output).write_text(out + "\n", encoding="utf-8")
    else:
        print(out)

    return 2 if _should_fail(res, args.fail_on) else 0


def cmd_attack_surface(args: argparse.Namespace) -> int:
    target = Path(args.path).resolve()
    if not target.is_dir():
        print(f"Error: directory does not exist: {target}", file=sys.stderr)
        return 1
    res = extract_attack_surface(target, max_files=args.max_files)
    print(json.dumps(res, indent=2))
    return 0


def cmd_rules(args: argparse.Namespace) -> int:
    if args.format == "json":
        print(json.dumps(list(RULES.values()), indent=2))
        return 0
    for rule in RULES.values():
        print(f"{rule['id']} [{rule['severity'].upper():8s}] ({rule['category']}) {rule['code']}: {rule['title']}")
    return 0


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        prog="ironsource-scan",
        description="Read-only static security & business-logic scanner for AI-built and indie-SaaS repos.",
    )
    parser.add_argument("--version", action="version", version=f"ironsource-scan {__version__}")
    sub = parser.add_subparsers(dest="cmd")

    ps = sub.add_parser("scan", help="Scan a directory or single file")
    ps.add_argument("path", nargs="?", default=".", help="Directory or file to scan (default: .)")
    ps.add_argument("--format", choices=["text", "json", "markdown", "sarif"], default="text")
    ps.add_argument("--fail-on", choices=["none", "critical", "high", "medium", "low"], default="none")
    ps.add_argument("--output", "-o", default="", help="Optional output file path")

    pa = sub.add_parser("attack-surface", help="Extract high-risk auth/billing/schema files for deep logic auditing")
    pa.add_argument("path", nargs="?", default=".", help="Repository directory path (default: .)")
    pa.add_argument("--max-files", type=int, default=15)

    pr = sub.add_parser("rules", help="List all built-in security & business-logic rules")
    pr.add_argument("--format", choices=["text", "json"], default="text")

    # Allow shorthand: `ironsource-scan .` -> `ironsource-scan scan .`
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv and raw_argv[0] not in ("scan", "attack-surface", "rules", "-h", "--help", "--version"):
        raw_argv = ["scan"] + raw_argv
    elif not raw_argv:
        raw_argv = ["scan", "."]

    args = parser.parse_args(raw_argv)
    if args.cmd == "rules":
        sys.exit(cmd_rules(args))
    if args.cmd == "attack-surface":
        sys.exit(cmd_attack_surface(args))
    sys.exit(cmd_scan(args))


if __name__ == "__main__":
    main()
