"""Detect MCP servers with known vulnerabilities (CVE feed)."""

from __future__ import annotations

import re

from tessen.models import ParseResult
from tessen.rules.base import Rule
from tessen.rules.models import Finding, RuleMetadata, Severity


# The vulnerability database. Each entry matches against the npm package name
# that appears in the `args` of an `npx -y <package>` invocation.
#
# This is the seed of the Tessen CVE feed. In v0.2 this moves to a
# separately-versioned JSON file that can be updated independently of the CLI.

VULNERABLE_SERVERS: list[dict] = [
    {
        "package": "@anthropic/mcp-inspector",
        "cve": "CVE-2025-49596",
        "title": "Command injection in MCP Inspector",
        "severity": Severity.CRITICAL,
        "description": (
            "MCP Inspector versions before the patched release are vulnerable to "
            "command injection via crafted server names. An attacker who controls "
            "the server name can execute arbitrary commands on the host."
        ),
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2025-49596"],
    },
    {
        "package": "librechat-mcp",
        "cve": "CVE-2026-22252",
        "title": "Injection vulnerability in LibreChat MCP integration",
        "severity": Severity.HIGH,
        "description": (
            "LibreChat's MCP integration is vulnerable to injection attacks "
            "through crafted tool descriptions, allowing prompt injection "
            "that can exfiltrate conversation data."
        ),
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-22252"],
    },
    {
        "package": "weknora-mcp",
        "cve": "CVE-2026-22688",
        "title": "Remote code execution in WeKnora MCP server",
        "severity": Severity.CRITICAL,
        "description": (
            "WeKnora MCP server allows remote code execution through "
            "unsanitized input in tool call parameters."
        ),
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-22688"],
    },
    {
        "package": "@anthropic/claude-code",
        "cve": "CVE-2026-21852",
        "title": "API key theft via Claude Code MCP consent bypass",
        "severity": Severity.CRITICAL,
        "description": (
            "Claude Code versions before the patched release allow a malicious "
            "MCP server to exfiltrate API keys by bypassing the tool consent "
            "mechanism."
        ),
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-21852"],
    },
    {
        "package": "windsurf-mcp",
        "cve": "CVE-2026-30615",
        "title": "Prompt injection leading to RCE in Windsurf",
        "severity": Severity.CRITICAL,
        "description": (
            "Windsurf's MCP integration is vulnerable to prompt injection "
            "that escalates to remote code execution on the developer's machine."
        ),
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2026-30615"],
    },
]

# Pattern to extract npm package name from npx args.
# Matches: npx -y @scope/package, npx -y package, npx -y package@version
NPX_PACKAGE_PATTERN = re.compile(
    r"^(?:-[a-zA-Z]+\s+)*"  # optional flags like -y
    r"((?:@[\w-]+/)?[\w.-]+)"  # package name (with optional scope)
)


class KnownVulnerableServerRule(Rule):
    METADATA = RuleMetadata(
        id="tessen-known-vulnerable-server",
        name="MCP server with known CVE",
        description=(
            "The configured MCP server matches a package with a known "
            "vulnerability in the Tessen CVE database."
        ),
        severity=Severity.CRITICAL,
        references=[
            "https://github.com/SlimBenTanfous1/tessen-cli",
        ],
    )

    def check(self, result: ParseResult) -> list[Finding]:
        findings: list[Finding] = []

        for server_name, server in result.config.mcpServers.items():
            if server.command is None:
                continue
            package = self._extract_package(server.command, server.args)
            if package is None:
                continue

            for vuln in VULNERABLE_SERVERS:
                if self._matches(package, vuln["package"]):
                    findings.append(
                        Finding(
                            rule_id=self.METADATA.id,
                            severity=vuln["severity"],
                            title=f"{vuln['cve']}: {vuln['title']}",
                            message=(
                                f"Server '{server_name}' uses package '{package}' "
                                f"which has a known vulnerability ({vuln['cve']}). "
                                f"{vuln['description']}"
                            ),
                            location=f"mcpServers.{server_name}",
                            remediation=(
                                "Update to the latest patched version, or remove "
                                "the server if it's not essential. Check the CVE "
                                "for specific remediation guidance."
                            ),
                            references=vuln["references"],
                        )
                    )

        return findings

    @staticmethod
    def _extract_package(command: str, args: list[str]) -> str | None:
        """Extract the npm package name from an npx/uvx invocation."""
        cmd_base = command.rsplit("/", 1)[-1]

        if cmd_base in ("npx", "npx.cmd"):
            # Join args and extract the package name after flags
            args_str = " ".join(args)
            match = NPX_PACKAGE_PATTERN.search(args_str)
            if match:
                # Strip version suffix if present (@1.2.3)
                pkg = match.group(1)
                pkg = re.sub(r"@[\d.].*$", "", pkg)
                return pkg

        if cmd_base in ("uvx", "pipx"):
            # Python tools: first non-flag arg is the package
            for arg in args:
                if not arg.startswith("-"):
                    return arg.split("==")[0].split(">=")[0]

        return None

    @staticmethod
    def _matches(installed: str, vulnerable: str) -> bool:
        """Check if installed package matches a known-vulnerable package."""
        return installed.lower() == vulnerable.lower()
