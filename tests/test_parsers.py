"""Tests for config parsers."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tessen.parsers.claude_desktop import ParseError, parse_claude_desktop


FIXTURES = Path(__file__).parent / "fixtures"


def test_parse_clean_config():
    result = parse_claude_desktop(FIXTURES / "claude_desktop_clean.json")
    assert result.server_count == 3
    assert "filesystem" in result.config.mcpServers
    assert "github" in result.config.mcpServers
    assert "postgres" in result.config.mcpServers
    assert result.client_type == "claude_desktop"


def test_parse_github_server_has_env():
    result = parse_claude_desktop(FIXTURES / "claude_desktop_clean.json")
    github = result.config.mcpServers["github"]
    assert "GITHUB_PERSONAL_ACCESS_TOKEN" in github.env
    assert github.command == "npx"


def test_parse_missing_file(tmp_path):
    nonexistent = tmp_path / "does-not-exist.json"
    with pytest.raises(ParseError, match="not found"):
        parse_claude_desktop(nonexistent)


def test_parse_invalid_json(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("{ this is not json")
    with pytest.raises(ParseError, match="Invalid JSON"):
        parse_claude_desktop(bad)


def test_parse_directory_not_file(tmp_path):
    with pytest.raises(ParseError, match="not a file"):
        parse_claude_desktop(tmp_path)


def test_parse_empty_servers(tmp_path):
    empty = tmp_path / "empty.json"
    empty.write_text(json.dumps({"mcpServers": {}}))
    result = parse_claude_desktop(empty)
    assert result.server_count == 0


def test_parse_no_servers_key(tmp_path):
    """A config with no mcpServers key is valid \u2014 just empty."""
    empty = tmp_path / "no_key.json"
    empty.write_text(json.dumps({"someOtherField": "value"}))
    result = parse_claude_desktop(empty)
    assert result.server_count == 0
