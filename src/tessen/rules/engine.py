"""The rule engine — runs a set of rules against a ParseResult."""

from __future__ import annotations

from tessen.models import ParseResult
from tessen.rules.base import Rule
from tessen.rules.models import Finding


class RuleEngine:
    """Runs rules against parse results and collects findings."""

    def __init__(self, rules: list[Rule]) -> None:
        self.rules = rules

    def run(self, result: ParseResult) -> list[Finding]:
        """Run all rules against a single parse result. Returns sorted findings."""
        findings: list[Finding] = []
        for rule in self.rules:
            try:
                findings.extend(rule.check(result))
            except Exception as e:
                # A buggy rule should never crash the whole scan.
                # Log and continue — but re-raise in dev mode later.
                import warnings
                warnings.warn(f"Rule '{rule.id}' raised {type(e).__name__}: {e}")
                continue

        # Sort: highest severity first, then by rule_id, then by location.
        findings.sort(
            key=lambda f: (-f.severity.rank, f.rule_id, f.location)
        )
        return findings

    def run_many(self, results: list[ParseResult]) -> dict[str, list[Finding]]:
        """Run rules against multiple parse results. Keyed by source_path."""
        return {str(r.source_path): self.run(r) for r in results}