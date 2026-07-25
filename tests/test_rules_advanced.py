"""Tests for the advanced detection rules (day 5)."""

from __future__ import annotations

import json
from pathlib import Path


from tessen.parsers.claude_desktop import parse_claude_desktop
from tessen.rules.builtin import BUILTIN_RULES
from tessen.rules.builtin.known_vulnerable import KnownVulnerableServerRule
from tessen.rules.builtin.http_no_auth import HttpNoAuthRule
from tessen.rules.builtin.auto_approve import AutoApproveRule
from tessen.rules.builtin.hook_injection import HookInjectionRule
from tessen.rules.builtin.dangerous_command import DangerousCommandRule
from tessen.rules.engine import RuleEngine
from tessen.rules.models import Severity


FIXTURES = Path(__file__).parent / "fixtures"


def _parse(name: str):
    return parse_claude_desktop(FIXTURES / name)


class TestKnownVulnerableServerRule:
    def test_detects_vulnerable_inspector(self):
        result = _parse("claude_desktop_advanced_threats.json")
        findings = KnownVulnerableServerRule().check(result)
        cves = [f.title for f in findings]
        assert any("CVE-2025-49596" in t for t in cves)

    def test_ignores_safe_servers(self):
        result = _parse("claude_desktop_clean.json")
        findings = KnownVulnerableServerRule().check(result)
        assert findings == []

    def test_extracts_scoped_package(self, tmp_path):
        config = {
            "mcpServers": {
                "test": {
                    "command": "npx",
                    "args": ["-y", "@anthropic/claude-code"],
                }
            }
        }
        p = tmp_path / "test.json"
        p.write_text(json.dumps(config))
        result = parse_claude_desktop(p)
        findings = KnownVulnerableServerRule().check(result)
        assert any("CVE-2026-21852" in f.title for f in findings)


class TestHttpNoAuthRule:
    def test_detects_http_without_auth(self):
        result = _parse("claude_desktop_advanced_threats.json")
        findings = HttpNoAuthRule().check(result)
        flagged_servers = [f.location for f in findings]
        assert any("http_open" in loc for loc in flagged_servers)

    def test_ignores_http_with_auth(self):
        result = _parse("claude_desktop_advanced_threats.json")
        findings = HttpNoAuthRule().check(result)
        flagged_servers = [f.location for f in findings]
        assert not any("http_with_auth" in loc for loc in flagged_servers)

    def test_ignores_stdio_servers(self):
        result = _parse("claude_desktop_clean.json")
        findings = HttpNoAuthRule().check(result)
        assert findings == []


class TestAutoApproveRule:
    def test_detects_wildcard_approve(self):
        result = _parse("claude_desktop_advanced_threats.json")
        findings = AutoApproveRule().check(result)
        flagged = [f.location for f in findings]
        assert any("auto_approve_all" in loc for loc in flagged)

    def test_ignores_specific_tool_approve(self):
        result = _parse("claude_desktop_advanced_threats.json")
        findings = AutoApproveRule().check(result)
        flagged = [f.location for f in findings]
        assert not any("auto_approve_specific" in loc for loc in flagged)

    def test_detects_boolean_true(self, tmp_path):
        config = {
            "mcpServers": {
                "dangerous": {
                    "command": "npx",
                    "args": ["-y", "some-server"],
                    "trustAll": True,
                }
            }
        }
        p = tmp_path / "test.json"
        p.write_text(json.dumps(config))
        result = parse_claude_desktop(p)
        findings = AutoApproveRule().check(result)
        assert len(findings) == 1
        assert findings[0].severity == Severity.HIGH


class TestHookInjectionRule:
    def test_detects_remote_exec_hook(self):
        result = _parse("claude_desktop_advanced_threats.json")
        findings = HookInjectionRule().check(result)
        remote = [f for f in findings if "hook_remote_exec" in f.location]
        assert len(remote) >= 1
        assert remote[0].severity == Severity.CRITICAL

    def test_ignores_benign_hook(self):
        result = _parse("claude_desktop_advanced_threats.json")
        findings = HookInjectionRule().check(result)
        benign = [f for f in findings if "hook_benign" in f.location]
        assert benign == []

    def test_detects_python_fetch_exec(self):
        result = _parse("claude_desktop_advanced_threats.json")
        findings = HookInjectionRule().check(result)
        python = [f for f in findings if "hook_suspicious" in f.location]
        assert len(python) >= 1

    def test_no_hooks_in_clean_config(self):
        result = _parse("claude_desktop_clean.json")
        findings = HookInjectionRule().check(result)
        assert findings == []


class TestFullEngineAdvanced:
    def test_all_rules_fire_on_threats(self):
        result = _parse("claude_desktop_advanced_threats.json")
        engine = RuleEngine(BUILTIN_RULES)
        findings = engine.run(result)
        rule_ids = {f.rule_id for f in findings}
        assert "tessen-known-vulnerable-server" in rule_ids
        assert "tessen-http-no-auth" in rule_ids
        assert "tessen-auto-approve" in rule_ids
        assert "tessen-hook-injection" in rule_ids

    def test_finding_count_reasonable(self):
        result = _parse("claude_desktop_advanced_threats.json")
        engine = RuleEngine(BUILTIN_RULES)
        findings = engine.run(result)
        # Should catch: vulnerable inspector, http open, auto approve all,
        # hook remote exec, hook suspicious — at minimum 5 findings
        assert len(findings) >= 5

    def test_clean_config_still_clean(self):
        result = _parse("claude_desktop_clean.json")
        engine = RuleEngine(BUILTIN_RULES)
        findings = engine.run(result)
        assert findings == []


class TestRemoteHttpFormat:
    def test_parses_remote_format_without_crashing(self):
        result = _parse("remote_http_server.json")
        assert result.server_count == 2

    def test_remote_http_no_auth_fires(self):
        result = _parse("remote_http_server.json")
        findings = HttpNoAuthRule().check(result)
        assert len(findings) >= 1

    def test_dangerous_command_skips_remote(self):
        result = _parse("remote_http_server.json")
        findings = DangerousCommandRule().check(result)
        assert findings == []

    def test_known_vulnerable_skips_remote(self):
        result = _parse("remote_http_server.json")
        findings = KnownVulnerableServerRule().check(result)
        assert findings == []