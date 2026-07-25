"""Detect MCP servers using HTTP/SSE transport without authentication."""

from __future__ import annotations

from tessen.models import ParseResult
from tessen.rules.base import Rule
from tessen.rules.models import Finding, RuleMetadata, Severity

# Fields that suggest auth is configured — checked in the server's extra fields
# and env vars.
AUTH_SIGNALS = {
    "authorization",
    "auth",
    "token",
    "api_key",
    "apikey",
    "api-key",
    "bearer",
    "secret",
    "password",
    "credentials",
}


class HttpNoAuthRule(Rule):
    METADATA = RuleMetadata(
        id="tessen-http-no-auth",
        name="HTTP/SSE transport without authentication",
        description=(
            "An MCP server is configured with HTTP or SSE transport but no "
            "authentication mechanism is apparent. Anyone who can reach the "
            "server's URL can invoke its tools."
        ),
        severity=Severity.HIGH,
        references=[
            "https://spec.modelcontextprotocol.io/specification/2024-11-05/basic/transports/",
        ],
    )

    def check(self, result: ParseResult) -> list[Finding]:
        findings: list[Finding] = []

        for server_name, server in result.config.mcpServers.items():
            extra = server.model_extra or {}
            # Only applies to HTTP/SSE transports
            transport = getattr(server, "transport", None)
            url = getattr(server, "url", None)

            # Also check extra fields (Pydantic extra="allow") for transport/url
            extra = server.model_extra or {}
            if transport is None:
                transport = server.type or extra.get("transport") or extra.get("type")
            if url is None:
                url = extra.get("url")

            if transport not in ("http", "sse") and url is None:
                continue

            # Check if there's any auth signal in env vars or extra fields
            has_auth = self._has_auth_signal(server.env, extra)

            if not has_auth:
                display_url = url or "(no URL specified)"
                findings.append(
                    Finding(
                        rule_id=self.METADATA.id,
                        severity=self.METADATA.severity,
                        title=f"Unauthenticated {transport or 'HTTP'} transport",
                        message=(
                            f"Server '{server_name}' uses {transport or 'HTTP'} transport "
                            f"at {display_url} with no visible authentication. "
                            f"Any network-adjacent attacker can invoke this server's tools, "
                            f"read its resources, and potentially pivot to the host."
                        ),
                        location=f"mcpServers.{server_name}",
                        remediation=(
                            "Add authentication to the transport layer. Use an API key "
                            "in an Authorization header (via env var reference), or "
                            "restrict the server to localhost with a firewall rule."
                        ),
                        references=self.METADATA.references,
                    )
                )

        return findings

    @staticmethod
    def _has_auth_signal(env: dict[str, str], extra: dict) -> bool:
        """Check if any field name suggests auth is configured."""
        # Check env var names
        for name in env:
            if any(signal in name.lower() for signal in AUTH_SIGNALS):
                return True

        # Check extra config fields
        for key in extra:
            if any(signal in key.lower() for signal in AUTH_SIGNALS):
                return True

        return False
