"""Built-in detection rules shipped with Tessen."""

from tessen.rules.builtin.secrets_in_env import SecretsInEnvRule
from tessen.rules.builtin.dangerous_command import DangerousCommandRule
from tessen.rules.builtin.suspicious_args import SuspiciousArgsRule
from tessen.rules.builtin.known_vulnerable import KnownVulnerableServerRule
from tessen.rules.builtin.http_no_auth import HttpNoAuthRule
from tessen.rules.builtin.auto_approve import AutoApproveRule
from tessen.rules.builtin.hook_injection import HookInjectionRule

BUILTIN_RULES = [
    SecretsInEnvRule(),
    DangerousCommandRule(),
    SuspiciousArgsRule(),
    KnownVulnerableServerRule(),
    HttpNoAuthRule(),
    AutoApproveRule(),
    HookInjectionRule(),
]

__all__ = [
    "BUILTIN_RULES",
    "SecretsInEnvRule",
    "DangerousCommandRule",
    "SuspiciousArgsRule",
    "KnownVulnerableServerRule",
    "HttpNoAuthRule",
    "AutoApproveRule",
    "HookInjectionRule",
]
