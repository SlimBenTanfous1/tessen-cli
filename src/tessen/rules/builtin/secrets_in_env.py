"""Detect plaintext secrets in MCP server environment variables."""

from __future__ import annotations

import re

from tessen.models import ParseResult
from tessen.rules.base import Rule
from tessen.rules.models import Finding, RuleMetadata, Severity


# Known secret prefixes/patterns from real-world providers.
# Each entry: (pattern, provider_name, example)
SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"^ghp_[A-Za-z0-9]{36,}$"), "GitHub Personal Access Token"),
    (re.compile(r"^github_pat_[A-Za-z0-9_]{80,}$"), "GitHub Fine-Grained PAT"),
    (re.compile(r"^gho_[A-Za-z0-9]{36,}$"), "GitHub OAuth Token"),
    (re.compile(r"^sk-[A-Za-z0-9]{20,}$"), "OpenAI/Anthropic-style API key"),
    (re.compile(r"^sk-ant-api03-[A-Za-z0-9_-]{80,}$"), "Anthropic API key"),
    (re.compile(r"^AIza[A-Za-z0-9_-]{35}$"), "Google API key"),
    (re.compile(r"^AKIA[A-Z0-9]{16}$"), "AWS Access Key ID"),
    (re.compile(r"^xox[baprs]-[A-Za-z0-9-]{10,}$"), "Slack token"),
    (re.compile(r"^lin_api_[A-Za-z0-9]{40,}$"), "Linear API key"),
    (re.compile(r"^SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}$"), "SendGrid API key"),
]

# Env var names that suggest a secret, even if the value doesn't match a known pattern.
SUSPICIOUS_NAMES = re.compile(
    r"(?i)(api[_-]?key|token|secret|password|passwd|auth|credential|private[_-]?key)"
)

# Values obviously safe (placeholders, references, empty).
SAFE_VALUE_PATTERNS = [
    re.compile(r"^\$\{.+\}$"),  # ${VAR_NAME} substitution
    re.compile(r"^\$[A-Z_][A-Z0-9_]*$"),  # $VAR_NAME
    re.compile(r"^<.*>$"),  # <YOUR_TOKEN>
    re.compile(r"REDACTED|PLACEHOLDER|EXAMPLE|CHANGEME|TODO", re.IGNORECASE),
]


class SecretsInEnvRule(Rule):
    METADATA = RuleMetadata(
        id="tessen-secrets-in-env",
        name="Plaintext secret in environment variable",
        description=(
            "MCP server configuration contains what appears to be a plaintext "
            "credential (API key, token, or password) in an env var. Anyone with "
            "read access to this config file can extract the secret."
        ),
        severity=Severity.CRITICAL,
        references=[
            "https://owasp.org/www-community/vulnerabilities/Insufficient_Session-ID_Length",
            "https://docs.anthropic.com/en/docs/build-with-claude/mcp",
        ],
    )

    def check(self, result: ParseResult) -> list[Finding]:
        findings: list[Finding] = []

        for server_name, server in result.config.mcpServers.items():
            for env_name, env_value in server.env.items():
                if not env_value or self._is_safe_value(env_value):
                    continue

                matched_provider = self._match_known_pattern(env_value)
                is_suspicious_name = bool(SUSPICIOUS_NAMES.search(env_name))

                if matched_provider is None and not is_suspicious_name:
                    continue

                if matched_provider is not None:
                    title = f"{matched_provider} exposed in plaintext"
                    message = (
                        f"The env var '{env_name}' in server '{server_name}' contains "
                        f"a value matching a {matched_provider} pattern. Anyone reading "
                        f"this config can use it."
                    )
                else:
                    title = f"Possible secret in env var '{env_name}'"
                    message = (
                        f"The env var '{env_name}' in server '{server_name}' has a name "
                        f"suggesting it holds a credential, and the value is not a "
                        f"placeholder or variable reference."
                    )

                findings.append(
                    Finding(
                        rule_id=self.METADATA.id,
                        severity=self.METADATA.severity,
                        title=title,
                        message=message,
                        location=f"mcpServers.{server_name}.env.{env_name}",
                        remediation=(
                            "Move the secret to a secure store (1Password, Vault, "
                            "or OS keychain) and reference it via ${VAR_NAME} substitution."
                        ),
                        references=self.METADATA.references,
                    )
                )

        return findings

    @staticmethod
    def _is_safe_value(value: str) -> bool:
        return any(p.search(value) for p in SAFE_VALUE_PATTERNS)

    @staticmethod
    def _match_known_pattern(value: str) -> str | None:
        for pattern, provider in SECRET_PATTERNS:
            if pattern.match(value):
                return provider
        return None
