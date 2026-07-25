"""Data models for MCP configurations.

These models represent the parsed shape of MCP config files.
Security-relevant fields are annotated with `# SECURITY:` comments.
"""

from __future__ import annotations

from pathlib import Path
from typing import Literal

# pyrefly: ignore [missing-import]
from pydantic import BaseModel, ConfigDict, Field

ClientType = Literal["claude_desktop", "claude_code", "cursor"]


class MCPServerEntry(BaseModel):
    """A single MCP server definition within a client config."""

    model_config = ConfigDict(extra="allow")

    # SECURITY: command itself can be malicious (typosquatted packages).
    # Optional because remote HTTP servers use url instead of command.
    command: str | None = None

    # SECURITY: arg injection, attacker-controlled paths, dangerous flags.
    args: list[str] = Field(default_factory=list)

    # SECURITY: secrets in cleartext (API keys, tokens, passwords).
    env: dict[str, str] = Field(default_factory=dict)

    # Transport type — stdio for local, http/sse for remote.
    # SECURITY: HTTP transport without auth = remote access risk.
    transport: Literal["stdio", "http", "sse"] | None = None

    # For remote servers using the newer format
    type: Literal["stdio", "http", "sse"] | None = None

    url: str | None = None


class MCPConfig(BaseModel):
    """Generic MCP configuration shared across Claude Desktop, Claude Code, Cursor.

    All three clients use the same `mcpServers` shape, so one model fits all.
    """

    model_config = ConfigDict(extra="allow")

    mcpServers: dict[str, MCPServerEntry] = Field(default_factory=dict)


class ParseResult(BaseModel):
    """The output of parsing a config file."""

    source_path: Path
    client_type: ClientType
    config: MCPConfig

    @property
    def server_count(self) -> int:
        return len(self.config.mcpServers)
