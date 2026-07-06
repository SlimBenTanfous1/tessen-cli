"""Detect suspicious patterns in MCP server arguments."""

from __future__ import annotations

import unicodedata

from tessen.models import ParseResult
from tessen.rules.base import Rule
from tessen.rules.models import Finding, RuleMetadata, Severity


# Unicode categories associated with invisible / bidirectional / control text
# that can hide malicious instructions.
INVISIBLE_UNICODE_CATEGORIES = {"Cf", "Cc"}  # Format, Control


# Args that grant filesystem-wide access.
DANGEROUS_PATH_ARGS = {"/", "/etc", "/root", "/home", "~", "C:\\", "C:/"}


class SuspiciousArgsRule(Rule):
    METADATA = RuleMetadata(
        id="tessen-suspicious-args",
        name="Suspicious pattern in MCP server arguments",
        description=(
            "MCP server arguments contain hidden Unicode characters (potential prompt "
            "injection carriers) or grant overly broad filesystem access."
        ),
        severity=Severity.HIGH,
    )

    def check(self, result: ParseResult) -> list[Finding]:
        findings: list[Finding] = []

        for server_name, server in result.config.mcpServers.items():
            for i, arg in enumerate(server.args):
                if hidden := self._find_invisible_unicode(arg):
                    findings.append(
                        Finding(
                            rule_id=self.METADATA.id,
                            severity=Severity.CRITICAL,
                            title="Invisible Unicode in server argument",
                            message=(
                                f"Argument {i} of server '{server_name}' contains "
                                f"{len(hidden)} invisible Unicode character(s): "
                                f"{', '.join(hidden)}. These can hide instructions "
                                f"that the agent will read as prompt input."
                            ),
                            location=f"mcpServers.{server_name}.args[{i}]",
                            remediation=(
                                "Inspect the argument character-by-character. Remove all "
                                "characters in Unicode categories Cf (Format) and Cc (Control)."
                            ),
                            references=self.METADATA.references,
                        )
                    )

                if arg.strip() in DANGEROUS_PATH_ARGS:
                    findings.append(
                        Finding(
                            rule_id=self.METADATA.id,
                            severity=Severity.HIGH,
                            title="Server granted filesystem-wide access",
                            message=(
                                f"Argument {i} of server '{server_name}' is '{arg}', "
                                f"granting the server access to the entire filesystem "
                                f"or user home. Any prompt injection reaching this "
                                f"server can read or modify sensitive files."
                            ),
                            location=f"mcpServers.{server_name}.args[{i}]",
                            remediation=(
                                "Scope the server to the minimum necessary directory. "
                                "Prefer per-project paths over home or filesystem roots."
                            ),
                            references=self.METADATA.references,
                        )
                    )

        return findings

    @staticmethod
    def _find_invisible_unicode(text: str) -> list[str]:
        """Return a list of hex codepoints for invisible characters in text."""
        hidden = []
        for ch in text:
            if unicodedata.category(ch) in INVISIBLE_UNICODE_CATEGORIES:
                # Skip common whitespace controls (\t, \n) that aren't attacks.
                if ch in ("\t", "\n", "\r"):
                    continue
                hidden.append(f"U+{ord(ch):04X}")
        return hidden
