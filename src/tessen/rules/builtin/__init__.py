"""Built-in detection rules shipped with Tessen."""

from tessen.rules.builtin.secrets_in_env import SecretsInEnvRule
from tessen.rules.builtin.dangerous_command import DangerousCommandRule
from tessen.rules.builtin.suspicious_args import SuspiciousArgsRule

BUILTIN_RULES = [
    SecretsInEnvRule(),
    DangerousCommandRule(),
    SuspiciousArgsRule(),
]

__all__ = ["BUILTIN_RULES", "SecretsInEnvRule", "DangerousCommandRule", "SuspiciousArgsRule"]