"""Auto-detect which MCP client config to scan.

Walks up from the current directory looking for project-scoped configs,
then falls back to user-scoped configs in standard locations.
"""

from __future__ import annotations

import sys
from pathlib import Path

from tessen.parsers.claude_code import find_claude_code_config, parse_claude_code
from tessen.parsers.claude_desktop import parse_claude_desktop
from tessen.parsers.common import ParseError
from tessen.parsers.cursor import find_cursor_config, parse_cursor
from tessen.models import ParseResult


def find_claude_desktop_config() -> Path | None:
    """Find the user-scoped Claude Desktop config based on the OS."""
    home = Path.home()
    if sys.platform == "darwin":
        candidate = (
            home
            / "Library"
            / "Application Support"
            / "Claude"
            / "claude_desktop_config.json"
        )
    elif sys.platform == "win32":
        import os

        appdata = os.environ.get("APPDATA")
        if not appdata:
            return None
        candidate = Path(appdata) / "Claude" / "claude_desktop_config.json"
    else:  # linux and friends
        candidate = home / ".config" / "Claude" / "claude_desktop_config.json"
    return candidate if candidate.is_file() else None


def auto_detect_and_parse(start: Path | None = None) -> list[ParseResult]:
    """Find all MCP configs reachable from `start` and parse them.

    Searches in this order:
      1. Project-scoped Claude Code (.mcp.json, walking up from start)
      2. Project-scoped Cursor (.cursor/mcp.json, walking up from start)
      3. User-scoped Claude Desktop (OS-specific location)

    Returns a list of ParseResults for everything found. Empty list if
    nothing was found. Individual parse errors propagate (we don't silently
    skip malformed configs).

    Args:
        start: Directory to begin the project-scoped search from.
            Defaults to current working directory.
    """
    if start is None:
        start = Path.cwd()

    results: list[ParseResult] = []

    claude_code_path = find_claude_code_config(start)
    if claude_code_path is not None:
        results.append(parse_claude_code(claude_code_path))

    cursor_path = find_cursor_config(start)
    if cursor_path is not None:
        results.append(parse_cursor(cursor_path))

    desktop_path = find_claude_desktop_config()
    if desktop_path is not None:
        results.append(parse_claude_desktop(desktop_path))

    return results


__all__ = ["auto_detect_and_parse", "find_claude_desktop_config"]
