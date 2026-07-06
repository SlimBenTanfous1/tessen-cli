"""Tests for Claude Code and Cursor parsers, plus auto-detection."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tessen.parsers.auto import auto_detect_and_parse
from tessen.parsers.claude_code import find_claude_code_config, parse_claude_code
from tessen.parsers.common import ParseError
from tessen.parsers.cursor import find_cursor_config, parse_cursor


FIXTURES = Path(__file__).parent / "fixtures"


def test_parse_claude_code():
    result = parse_claude_code(FIXTURES / "claude_code_clean.json")
    assert result.client_type == "claude_code"
    assert result.server_count == 1
    assert "filesystem" in result.config.mcpServers


def test_parse_cursor():
    result = parse_cursor(FIXTURES / "cursor_clean.json")
    assert result.client_type == "cursor"
    assert result.server_count == 1
    linear = result.config.mcpServers["linear"]
    assert "LINEAR_API_KEY" in linear.env


def test_find_claude_code_config_walks_up(tmp_path):
    # Set up: <tmp>/.mcp.json + <tmp>/deeply/nested/dir/
    (tmp_path / ".mcp.json").write_text(json.dumps({"mcpServers": {}}))
    deep = tmp_path / "deeply" / "nested" / "dir"
    deep.mkdir(parents=True)

    found = find_claude_code_config(deep)
    assert found is not None
    assert found == tmp_path / ".mcp.json"


def test_find_claude_code_config_missing(tmp_path):
    found = find_claude_code_config(tmp_path)
    assert found is None


def test_find_cursor_config_walks_up(tmp_path):
    cursor_dir = tmp_path / ".cursor"
    cursor_dir.mkdir()
    (cursor_dir / "mcp.json").write_text(json.dumps({"mcpServers": {}}))
    deep = tmp_path / "src" / "components"
    deep.mkdir(parents=True)

    found = find_cursor_config(deep)
    assert found is not None
    assert found == cursor_dir / "mcp.json"


def test_auto_detect_finds_project_configs(tmp_path):
    # Create both .mcp.json and .cursor/mcp.json
    (tmp_path / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"a": {"command": "echo"}}})
    )
    cursor_dir = tmp_path / ".cursor"
    cursor_dir.mkdir()
    (cursor_dir / "mcp.json").write_text(
        json.dumps({"mcpServers": {"b": {"command": "echo"}}})
    )

    results = auto_detect_and_parse(start=tmp_path)
    client_types = {r.client_type for r in results}
    assert "claude_code" in client_types
    assert "cursor" in client_types


def test_auto_detect_returns_empty_when_nothing_found(tmp_path):
    results = auto_detect_and_parse(start=tmp_path)
    # Note: may still find user-scoped Claude Desktop config on the dev's machine.
    # Filter that out.
    project_results = [r for r in results if r.client_type != "claude_desktop"]
    assert project_results == []


def test_parse_claude_code_malformed_propagates(tmp_path):
    bad = tmp_path / ".mcp.json"
    bad.write_text("{ broken")
    with pytest.raises(ParseError):
        parse_claude_code(bad)
