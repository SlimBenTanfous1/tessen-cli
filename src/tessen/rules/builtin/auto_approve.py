"""Detect dangerous auto-approve and trust-all configurations."""

from __future__ import annotations

from tessen.models import ParseResult
from tessen.rules.base import Rule
from tessen.rules.models import Finding, RuleMetadata, Severity

# Fields (in server extra data) that indicate blanket auto-approval.
AUTO_APPROVE_FIELDS = {
    "autoApprove",
    "auto_approve",
    "autoApproveAll",
    "auto_approve_all",
    "trustAll",
    "trust_all",
    "skipConfirmation",
    "skip_confirmation",
    "alwaysAllow",
    "always_allow",
}


class AutoApproveRule(Rule):
    METADATA = RuleMetadata(
        id="tessen-auto-approve",
        name="Dangerous auto-approve configuration",
        description=(
            "An MCP server is configured to auto-approve all tool calls, "
            "bypassing the human-in-the-loop consent mechanism. This means "
            "any prompt injection reaching this server can execute tools "
            "without user confirmation."
        ),
        severity=Severity.HIGH,
    )

    def check(self, result: ParseResult) -> list[Finding]:
        findings: list[Finding] = []

        for server_name, server in result.config.mcpServers.items():
            extra = server.model_extra or {}

            for field_name, value in extra.items():
                if field_name not in AUTO_APPROVE_FIELDS:
                    continue

                is_dangerous = self._is_dangerous_value(value)
                if not is_dangerous:
                    continue

                findings.append(
                    Finding(
                        rule_id=self.METADATA.id,
                        severity=self.METADATA.severity,
                        title=f"Auto-approve enabled on server '{server_name}'",
                        message=(
                            f"Server '{server_name}' has '{field_name}' set to "
                            f"{self._format_value(value)}. This bypasses the consent "
                            f"mechanism that normally requires user approval before "
                            f"tool execution. Any prompt injection reaching this "
                            f"server will execute without a confirmation step."
                        ),
                        location=f"mcpServers.{server_name}.{field_name}",
                        remediation=(
                            "Remove the auto-approve flag or scope it to specific "
                            "low-risk tools instead of granting blanket approval. "
                            "Use an allowlist of specific tool names rather than "
                            "wildcards or boolean true."
                        ),
                        references=self.METADATA.references,
                    )
                )

        return findings

    @staticmethod
    def _is_dangerous_value(value) -> bool:
        """Check if the value represents blanket approval."""
        if isinstance(value, bool):
            return value is True

        if isinstance(value, str):
            return value.lower() in ("true", "yes", "1", "*", "all")

        if isinstance(value, list):
            # ["*"] or ["all"] = blanket approval
            if any(str(v).strip() in ("*", "all") for v in value):
                return True
            # A list with 10+ tools is suspicious but not auto-flagged.
            # That's a judgment call for the user.

        return False

    @staticmethod
    def _format_value(value) -> str:
        if isinstance(value, list):
            return str(value)
        return repr(value)
