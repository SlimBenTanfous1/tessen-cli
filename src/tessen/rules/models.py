"""Data models for detection rules and findings."""

from __future__ import annotations

from enum import Enum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class Severity(str, Enum):
    """Finding severity levels."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @property
    def rank(self) -> int:
        """Numeric rank for sorting (higher = more severe)."""
        return {"critical": 4, "high": 3, "medium": 2, "low": 1}[self.value]


class Finding(BaseModel):
    """A single security finding produced by a rule."""

    model_config = ConfigDict(frozen=True)

    rule_id: str = Field(..., description="Unique identifier of the rule that fired")
    severity: Severity
    title: str = Field(..., description="Short human-readable title")
    message: str = Field(..., description="Detailed description of what was found")
    location: str = Field(
        ...,
        description="Where in the config the issue lives (e.g. 'mcpServers.github.env.GITHUB_PAT')",
    )
    remediation: str | None = Field(None, description="How to fix it, in one sentence")
    references: list[str] = Field(
        default_factory=list, description="URLs to CVEs, advisories, or docs"
    )


class RuleMetadata(BaseModel):
    """Metadata every rule must define."""

    id: str = Field(
        ..., pattern=r"^tessen-[a-z0-9-]+$", description="e.g. 'tessen-secrets-in-env'"
    )
    name: str
    description: str
    severity: Severity
    references: list[str] = Field(default_factory=list)
