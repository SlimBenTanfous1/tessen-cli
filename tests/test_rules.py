"""Tests for the built-in detection rules."""

from __future__ import annotations

from pathlib import Path

from tessen.parsers.claude_desktop import parse_claude_desktop
from tessen.rules.builtin import (
    BUILTIN_RULES,
    DangerousCommandRule,
    SecretsInEnvRule,
    SuspiciousArgsRule,
)
from tessen.rules.engine import RuleEngine
from tessen.rules.models import Severity


FIXTURES = Path(__file__).parent / "fixtures"


def _parse(name: str):
    return parse_claude_desktop(FIXTURES / name)


class TestSecretsInEnvRule:
    def test_detects_real_github_pat(self):
        result = _parse("claude_desktop_with_secrets.json")
        findings = SecretsInEnvRule().check(result)
        ids = [f.rule_id for f in findings]
        assert "tessen-secrets-in-env" in ids
        pat_findings = [
            f for f in findings if "github_real_leak" in f.location
        ]
        assert len(pat_findings) == 1
        assert pat_findings[0].severity == Severity.CRITICAL

    def test_ignores_env_reference(self):
        result = _parse("claude_desktop_with_secrets.json")
        findings = SecretsInEnvRule().check(result)
        env_ref_findings = [
            f for f in findings if "github_env_ref" in f.location
        ]
        assert env_ref_findings == []

    def test_ignores_placeholder(self):
        result = _parse("claude_desktop_clean.json")
        findings = SecretsInEnvRule().check(result)
        # The clean fixture uses REDACTED_PLACEHOLDER, should not fire
        assert findings == []


class TestDangerousCommandRule:
    def test_detects_shell_wrapper(self):
        result = _parse("claude_desktop_with_secrets.json")
        findings = DangerousCommandRule().check(result)
        assert len(findings) >= 1
        assert any("shell_wrapped" in f.location for f in findings)

    def test_ignores_normal_npx(self):
        result = _parse("claude_desktop_clean.json")
        findings = DangerousCommandRule().check(result)
        assert findings == []


class TestSuspiciousArgsRule:
    def test_detects_filesystem_root(self):
        result = _parse("claude_desktop_with_secrets.json")
        findings = SuspiciousArgsRule().check(result)
        assert any("filesystem_wide" in f.location for f in findings)

    def test_detects_invisible_unicode(self, tmp_path):
        import json
        config = {
            "mcpServers": {
                "sneaky": {
                    "command": "npx",
                    "args": ["--flag\u200b=value"],  # zero-width space
                }
            }
        }
        p = tmp_path / "sneaky.json"
        p.write_text(json.dumps(config))
        result = parse_claude_desktop(p)
        findings = SuspiciousArgsRule().check(result)
        assert len(findings) == 1
        assert findings[0].severity == Severity.CRITICAL
        assert "U+200B" in findings[0].message


class TestRuleEngine:
    def test_runs_all_rules(self):
        result = _parse("claude_desktop_with_secrets.json")
        engine = RuleEngine(BUILTIN_RULES)
        findings = engine.run(result)
        # Should catch: GitHub PAT, shell wrapper, filesystem-wide access
        assert len(findings) >= 3

    def test_findings_sorted_by_severity(self):
        result = _parse("claude_desktop_with_secrets.json")
        engine = RuleEngine(BUILTIN_RULES)
        findings = engine.run(result)
        ranks = [f.severity.rank for f in findings]
        assert ranks == sorted(ranks, reverse=True)

    def test_clean_config_no_findings(self):
        result = _parse("claude_desktop_clean.json")
        engine = RuleEngine(BUILTIN_RULES)
        findings = engine.run(result)
        assert findings == []

    def test_buggy_rule_does_not_crash_engine(self):
        class BuggyRule:
            METADATA = type("M", (), {"id": "buggy"})()
            id = "buggy"
            def check(self, result):
                raise RuntimeError("boom")

        result = _parse("claude_desktop_clean.json")
        engine = RuleEngine([BuggyRule()])
        # Should not raise
        findings = engine.run(result)
        assert findings == []