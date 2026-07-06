"""Shared parsing logic across MCP-format clients.

Claude Desktop, Claude Code, and Cursor all use the same JSON shape
under different filenames. This module holds the actual parsing work.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import get_args

from pydantic import ValidationError

from tessen.models import ClientType, MCPConfig, ParseResult


class ParseError(Exception):
    """Raised when a config file cannot be parsed."""


def parse_mcp_json_file(path: Path, *, client_type: ClientType) -> ParseResult:
    """Parse a JSON file using the standard MCP config schema.

    Args:
        path: Path to the config file.
        client_type: Which client the file came from. Affects rules later.

    Returns:
        ParseResult containing the parsed config and metadata.

    Raises:
        ParseError: If the file doesn't exist, isn't valid JSON, or doesn't
            match the expected schema.
    """
    if client_type not in get_args(ClientType):
        raise ValueError(f"Unknown client_type: {client_type!r}")

    if not path.exists():
        raise ParseError(f"Config file not found: {path}")

    if not path.is_file():
        raise ParseError(f"Path is not a file: {path}")

    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as e:
        raise ParseError(f"Could not read {path}: {e}") from e

    try:
        raw_json = json.loads(raw_text)
    except json.JSONDecodeError as e:
        raise ParseError(
            f"Invalid JSON in {path} at line {e.lineno}, col {e.colno}: {e.msg}"
        ) from e

    try:
        config = MCPConfig.model_validate(raw_json)
    except ValidationError as e:
        raise ParseError(f"Config schema validation failed for {path}:\n{e}") from e

    return ParseResult(
        source_path=path,
        client_type=client_type,
        config=config,
    )
