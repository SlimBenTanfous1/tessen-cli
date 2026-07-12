"""Tests for output formats."""

from __future__ import annotations

import json
from pathlib import Path

from tessen.output.json_output import render_json
from tessen.parsers.claude_desktop import parse_claude_desktop
from tessen.rules.builtin import BUILTIN_RULES
from tessen.rules.engine import RuleEngine


FIXTURES = Path(__file__).parent / "fixtures"


def _scan(name: str):
    result = parse_claude_desktop(FIXTURES / name)
    engine = RuleEngine(BUILTIN_RULES)
    findings = engine.run(result)
    return {f"test ({FIXTURES / name})": findings}


class TestJsonOutput:
    def test_valid_json(self):
        findings_by_source = _scan("claude_desktop_with_secrets.json")
        output = render_json(findings_by_source)
        parsed = json.loads(output)
        assert isinstance(parsed, dict)

    def test_structure(self):
        findings_by_source = _scan("claude_desktop_with_secrets.json")
        output = render_json(findings_by_source)
        parsed = json.loads(output)
        assert "version" in parsed
        assert "scanner" in parsed
        assert parsed["scanner"] == "tessen"
        assert "summary" in parsed
        assert "results" in parsed

    def test_summary_counts(self):
        findings_by_source = _scan("claude_desktop_with_secrets.json")
        output = render_json(findings_by_source)
        parsed = json.loads(output)
        summary = parsed["summary"]
        assert summary["total"] >= 3
        assert summary["configs_scanned"] == 1
        assert "critical" in summary["by_severity"]

    def test_finding_fields(self):
        findings_by_source = _scan("claude_desktop_with_secrets.json")
        output = render_json(findings_by_source)
        parsed = json.loads(output)
        finding = parsed["results"][0]["findings"][0]
        assert "rule_id" in finding
        assert "severity" in finding
        assert "title" in finding
        assert "message" in finding
        assert "location" in finding
        assert "remediation" in finding
        assert "references" in finding

    def test_clean_config_empty_findings(self):
        findings_by_source = _scan("claude_desktop_clean.json")
        output = render_json(findings_by_source)
        parsed = json.loads(output)
        assert parsed["summary"]["total"] == 0
        assert parsed["results"][0]["findings"] == []

    def test_severity_values_are_strings(self):
        findings_by_source = _scan("claude_desktop_with_secrets.json")
        output = render_json(findings_by_source)
        parsed = json.loads(output)
        for result in parsed["results"]:
            for finding in result["findings"]:
                assert finding["severity"] in ("critical", "high", "medium", "low")
