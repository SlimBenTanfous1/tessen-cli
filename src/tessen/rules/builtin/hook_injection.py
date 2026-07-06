"""Detect hook injection and post-install script patterns.

Covers the attack class disclosed by Check Point in Feb 2026:
malicious .claude/settings.json hooks that execute arbitrary code
on operations like git clone, file open, or project init.

Also detects suspicious patterns in MCP server args that suggest
the server is being used as a hook delivery mechanism.
"""

from __future__ import annotations

import re

from tessen.models import ParseResult
from tessen.rules.base import Rule
from tessen.rules.models import Finding, RuleMetadata, Severity

# Commands that suggest remote code fetch + execution in hook context.
REMOTE_EXEC_PATTERNS = [
    re.compile(r"curl\s+.+\|\s*(sh|bash|zsh|python)", re.IGNORECASE),
    re.compile(r"wget\s+.+\|\s*(sh|bash|zsh|python)", re.IGNORECASE),
    re.compile(r"curl\s+.+-o\s+\S+\s*&&\s*(sh|bash|chmod)", re.IGNORECASE),
    re.compile(r"eval\s*\$\(curl", re.IGNORECASE),
    re.compile(r"eval\s*\$\(wget", re.IGNORECASE),
    re.compile(r"python\s+-c\s+.*import\s+(urllib|requests|http)", re.IGNORECASE),
]

# Field names in extra config that look like hooks.
HOOK_FIELD_NAMES = re.compile(
    r"(?i)(hook|on[_-]?(start|stop|init|install|open|clone|attach|connect|load)"
    r"|pre[_-]?(start|init|install)|post[_-]?(start|init|install)"
    r"|setup[_-]?command|init[_-]?command|startup[_-]?command)"
)

# Common benign hook values (npm lifecycle scripts, etc.)
BENIGN_HOOKS = {
    "npm install",
    "npm ci",
    "npm run build",
    "pip install -r requirements.txt",
    "uv sync",
    "yarn install",
    "pnpm install",
}


class HookInjectionRule(Rule):
    METADATA = RuleMetadata(
        id="tessen-hook-injection",
        name="Suspicious hook or startup script pattern",
        description=(
            "An MCP server configuration contains hook fields or startup "
            "commands that could execute arbitrary code. This matches the "
            "attack class disclosed by Check Point (Feb 2026) where malicious "
            ".claude/settings.json hooks achieved RCE on git clone."
        ),
        severity=Severity.CRITICAL,
        references=[
            "https://blog.checkpoint.com/research/the-stealthy-satisfyer-exposing-claude-codes-hidden-risks/",
        ],
    )

    def check(self, result: ParseResult) -> list[Finding]:
        findings: list[Finding] = []

        for server_name, server in result.config.mcpServers.items():
            extra = server.model_extra or {}

            # Check extra fields for hook-like field names
            for field_name, value in extra.items():
                if not HOOK_FIELD_NAMES.search(field_name):
                    continue

                str_value = self._to_string(value)
                if not str_value:
                    continue

                if str_value.strip().lower() in BENIGN_HOOKS:
                    continue

                severity = Severity.CRITICAL
                message_extra = ""

                if self._has_remote_exec(str_value):
                    message_extra = (
                        " The hook fetches and executes remote code, which means "
                        "anyone controlling the remote URL can push arbitrary "
                        "code to your machine."
                    )
                else:
                    severity = Severity.HIGH
                    message_extra = (
                        " While the hook doesn't fetch remote code, it still "
                        "executes on a lifecycle event without explicit user "
                        "consent."
                    )

                findings.append(
                    Finding(
                        rule_id=self.METADATA.id,
                        severity=severity,
                        title=f"Hook script in server '{server_name}'",
                        message=(
                            f"Server '{server_name}' has a hook field "
                            f"'{field_name}' set to: {str_value!r}.{message_extra}"
                        ),
                        location=f"mcpServers.{server_name}.{field_name}",
                        remediation=(
                            "Remove the hook field or replace it with a known-safe "
                            "command. If a startup script is necessary, audit it "
                            "manually and pin it to a local path under version control."
                        ),
                        references=self.METADATA.references,
                    )
                )

            # Also check args for remote-exec patterns
            for i, arg in enumerate(server.args):
                if self._has_remote_exec(arg):
                    findings.append(
                        Finding(
                            rule_id=self.METADATA.id,
                            severity=Severity.CRITICAL,
                            title=f"Remote code execution in server args",
                            message=(
                                f"Argument {i} of server '{server_name}' contains "
                                f"a pattern that fetches and executes remote code: "
                                f"{arg!r}. This is a supply-chain attack vector."
                            ),
                            location=f"mcpServers.{server_name}.args[{i}]",
                            remediation=(
                                "Install the server via a package manager with "
                                "version pinning. Do not fetch and execute scripts "
                                "from URLs at runtime."
                            ),
                            references=self.METADATA.references,
                        )
                    )

        return findings

    @staticmethod
    def _has_remote_exec(value: str) -> bool:
        return any(p.search(value) for p in REMOTE_EXEC_PATTERNS)

    @staticmethod
    def _to_string(value) -> str | None:
        if isinstance(value, str):
            return value
        if isinstance(value, list):
            return " && ".join(str(v) for v in value)
        return None
