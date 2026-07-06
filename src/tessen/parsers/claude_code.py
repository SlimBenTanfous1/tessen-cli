"""Parser for Claude Code MCP configurations.

Config locations:
  - Project-scoped: <project_root>/.mcp.json
  - User-scoped:    ~/.claude.json (contains both user settings and MCP servers)

For V1 we focus on .mcp.json (project-scoped) — the most common case
for security audits.
"""

from __future__ import annotations

from pathlib import Path

from tessen.parsers.common import ParseError, parse_mcp_json_file
from tessen.models import ParseResult


PROJECT_CONFIG_NAME = ".mcp.json"


def parse_claude_code(path: Path) -> ParseResult:
    """Parse a Claude Code .mcp.json file."""
    return parse_mcp_json_file(path, client_type="claude_code")


def find_claude_code_config(start: Path) -> Path | None:
    """Walk up from `start` looking for a .mcp.json file.

    Returns the path if found, None otherwise. Used by auto-detection.
    """
    current = start.resolve()
    while True:
        candidate = current / PROJECT_CONFIG_NAME
        if candidate.is_file():
            return candidate
        if current.parent == current:  # reached filesystem root
            return None
        current = current.parent


__all__ = ["parse_claude_code", "find_claude_code_config", "ParseError"]
