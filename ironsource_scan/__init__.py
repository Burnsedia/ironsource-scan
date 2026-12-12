"""IronSource Scan: zero-dependency static security scanner, MCP server, and skill."""

__version__ = "0.1.0"

from .rules import RULES, SEVERITY_ORDER
from .scanner import (
    format_markdown,
    format_sarif,
    format_text,
    scan_directory,
    scan_single_file,
)

__all__ = [
    "__version__",
    "RULES",
    "SEVERITY_ORDER",
    "scan_directory",
    "scan_single_file",
    "format_text",
    "format_markdown",
    "format_sarif",
]
