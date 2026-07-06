"""Parser for Cursor MCP configurations.

Config locations:
  - Project-scoped: <project_root>/.cursor/mcp.json
  - Global:         ~/.cursor/mcp.json

Cursor uses the same schema as Claude Desktop, just at a different path.
"""

from __future__ import annotations

from pathlib import Path

from tessen.parsers.common import ParseError, parse_mcp_json_file
from tessen.models import ParseResult


PROJECT_CONFIG_PATH = Path(".cursor") / "mcp.json"


def parse_cursor(path: Path) -> ParseResult:
    """Parse a Cursor MCP config file."""
    return parse_mcp_json_file(path, client_type="cursor")


def find_cursor_config(start: Path) -> Path | None:
    """Walk up from `start` looking for a .cursor/mcp.json file."""
    current = start.resolve()
    while True:
        candidate = current / PROJECT_CONFIG_PATH
        if candidate.is_file():
            return candidate
        if current.parent == current:
            return None
        current = current.parent


__all__ = ["parse_cursor", "find_cursor_config", "ParseError"]
