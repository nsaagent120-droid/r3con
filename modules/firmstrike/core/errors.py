"""Typed exception hierarchy for FIRMSTRIKE.

Every module raises subclasses of :class:`FirmstrikeError`; bare
``except: pass`` blocks are forbidden (see CONTRIBUTING.md).
"""

from __future__ import annotations


class FirmstrikeError(Exception):
    """Base class for all FIRMSTRIKE errors."""


class PolicyDeniedError(FirmstrikeError):
    """An action was denied by the PolicyEngine (out of scope, expired, ...)."""

    def __init__(self, action: str, target: str, reason: str) -> None:
        """Record the denied action, its target and the decision reason."""
        self.action = action
        self.target = target
        self.reason = reason
        super().__init__(f"policy denied {action!r} on {target!r}: {reason}")


class ScopeError(FirmstrikeError):
    """The requested target is outside the signed ``authorized.yaml`` scope."""


class ToolNotFoundError(FirmstrikeError):
    """A required external OSS binary is missing from ``PATH``."""

    def __init__(self, tool: str, hint: str = "bash scripts/install_tools.sh") -> None:
        """Name the missing tool and how to install it."""
        self.tool = tool
        self.hint = hint
        super().__init__(f"external tool {tool!r} not found — {hint}")


class ToolLicenseError(FirmstrikeError):
    """A tool would be linked against a copyleft licence (must be SUB)."""


class LicenseViolationError(FirmstrikeError):
    """``scripts/audit_licenses.py`` detected a copyleft violation."""


class AuditIntegrityError(FirmstrikeError):
    """The audit hash chain or its GPG signature failed verification."""


class SignatureError(FirmstrikeError):
    """A signature operation failed (gpg error, missing key, ...)."""


class ConfigurationError(FirmstrikeError):
    """A configuration file (policy, scope, tools registry) is invalid."""


class EvidenceIntegrityError(FirmstrikeError):
    """Stored evidence hash does not match its content (tamper detected)."""


class BudgetExceededError(FirmstrikeError):
    """The AI budget or iteration cap for this scan has been exhausted."""


class AIProviderError(FirmstrikeError):
    """An AI provider call failed (transport, protocol, or refusal)."""

    def __init__(self, provider: str, detail: str) -> None:
        """Name the provider and the failure detail."""
        self.provider = provider
        self.detail = detail
        super().__init__(f"AI provider {provider!r} failed: {detail}")


class KillSwitchError(FirmstrikeError):
    """A validation run hit its deadline or lost operator confirmation."""


class NotImplementedInPhaseError(FirmstrikeError):
    """A CLI feature exists in the interface but not yet in this phase."""

    def __init__(self, feature: str, phase: str) -> None:
        """Report which feature is pending and which phase delivers it."""
        self.feature = feature
        self.phase = phase
        super().__init__(f"{feature!r} is not implemented yet — planned for {phase}")
