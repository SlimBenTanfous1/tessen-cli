"""Base classes for detection rules."""

from __future__ import annotations

from abc import ABC, abstractmethod

from tessen.models import ParseResult
from tessen.rules.models import Finding, RuleMetadata


class Rule(ABC):
    """Base class for all detection rules.

    Concrete rules inherit from this, define METADATA, and implement check().
    """

    METADATA: RuleMetadata

    @abstractmethod
    def check(self, result: ParseResult) -> list[Finding]:
        """Analyze a parsed config and return any findings.

        Rules should be pure: no I/O, no state, no side effects.
        Same input -> same output. Makes testing trivial.
        """

    @property
    def id(self) -> str:
        return self.METADATA.id
