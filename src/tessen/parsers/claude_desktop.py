"""Parser for Claude Desktop MCP configurations.

Config locations:
  - macOS:   ~/Library/Application Support/Claude/claude_desktop_config.json
  - Linux:   ~/.config/Claude/claude_desktop_config.json
  - Windows: %APPDATA%\\Claude\\claude_desktop_config.json
"""

from __future__ import annotations

from pathlib import Path

from tessen.parsers.common import ParseError, parse_mcp_json_file
from tessen.models import ParseResult


def parse_claude_desktop(path: Path) -> ParseResult:
    """Parse a Claude Desktop config file."""
    return parse_mcp_json_file(path, client_type="claude_desktop")


__all__ = ["parse_claude_desktop", "ParseError"]
