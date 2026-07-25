"""Detect commands known to be dangerous or a common attack vector."""

from __future__ import annotations

from tessen.models import ParseResult
from tessen.rules.base import Rule
from tessen.rules.models import Finding, RuleMetadata, Severity


# Commands that indicate direct shell access — an MCP server should almost
# never need this.
SHELL_COMMANDS = {"sh", "bash", "zsh", "fish", "cmd", "cmd.exe", "powershell", "pwsh"}

# Commands that pull remote code without pinning or verification.
UNVERIFIED_REMOTE_EXEC = {
    ("curl", "|", "sh"),
    ("curl", "|", "bash"),
    ("wget", "|", "sh"),
    ("wget", "|", "bash"),
}


class DangerousCommandRule(Rule):
    METADATA = RuleMetadata(
        id="tessen-dangerous-command",
        name="MCP server invoked via dangerous command",
        description=(
            "The MCP server is invoked using a shell interpreter or a curl-pipe-shell "
            "pattern. Either grants the server arbitrary code execution and blocks "
            "any pretense of sandboxing."
        ),
        severity=Severity.HIGH,
    )

    def check(self, result: ParseResult) -> list[Finding]:
        findings: list[Finding] = []

        for server_name, server in result.config.mcpServers.items():
            # Skip remote servers that use 'url' instead of 'command'
            if server.command is None:
                continue

            cmd = server.command.strip()
            cmd_base = cmd.rsplit("/", 1)[-1]  # e.g. /bin/bash -> bash

            if cmd_base in SHELL_COMMANDS:
                findings.append(
                    Finding(
                        rule_id=self.METADATA.id,
                        severity=self.METADATA.severity,
                        title="Shell interpreter used as MCP server command",
                        message=(
                            f"Server '{server_name}' is launched with '{cmd}', a shell "
                            f"interpreter. The MCP client will execute whatever this "
                            f"shell decides to run. Any prompt injection reaching this "
                            f"server can achieve arbitrary command execution on the host."
                        ),
                        location=f"mcpServers.{server_name}.command",
                        remediation=(
                            "Invoke the MCP server binary directly (e.g. via npx, uvx, "
                            "or the absolute path to the installed binary) instead of "
                            "wrapping it in a shell."
                        ),
                        references=self.METADATA.references,
                    )
                )

            # Check for curl-pipe-shell in args
            full_command = " ".join([cmd] + server.args).lower()
            for pattern in UNVERIFIED_REMOTE_EXEC:
                if all(p in full_command for p in pattern):
                    findings.append(
                        Finding(
                            rule_id=self.METADATA.id,
                            severity=Severity.CRITICAL,
                            title="curl-pipe-shell pattern in server command",
                            message=(
                                f"Server '{server_name}' fetches and executes remote code "
                                f"without verification. This is a supply-chain attack "
                                f"waiting to happen — anyone controlling the remote URL "
                                f"can push arbitrary code to your machine at any time."
                            ),
                            location=f"mcpServers.{server_name}",
                            remediation=(
                                "Pin the server to a specific verified version and install "
                                "it via a package manager with signature verification."
                            ),
                            references=self.METADATA.references,
                        )
                    )
                    break

        return findings
