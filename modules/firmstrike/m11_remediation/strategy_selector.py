"""Remediation strategy selection (M11).

Maps a finding's kind/title to a concrete, testable remediation strategy
and the generators that can produce candidate patches for it. Unknown
shapes degrade to an honest ``manual_review`` strategy — the tool never
pretends it can auto-fix what it does not recognise.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class RemediationStrategy:
    """A chosen remediation path and why."""

    strategy: str  # slug, e.g. "harden_config"
    generators: tuple[str, ...]  # generator names to invoke, in order
    rationale: str
    risk: str  # low | medium | high

    def as_dict(self) -> dict[str, object]:
        """JSON-serializable view (report contract)."""
        return {
            "strategy": self.strategy,
            "generators": list(self.generators),
            "rationale": self.rationale,
            "risk": self.risk,
        }


def _risk(severity: str) -> str:
    sev = severity.lower()
    if sev == "critical":
        return "high"
    if sev == "high":
        return "high"
    if sev == "medium":
        return "medium"
    return "low"


def select_strategy(
    *, kind: str, title: str, severity: str = "info", description: str = ""
) -> RemediationStrategy:
    """Pick a remediation strategy from the finding's shape (deterministic).

    Ordered rules — first match wins; anything unrecognised becomes
    ``manual_review`` with no generators (honest, no fake patches).
    """
    text = f"{kind} {title} {description}".lower()
    risk = _risk(severity)

    if kind == "secret" or any(
        needle in text for needle in ("credential", "password", "psk", "hardcoded")
    ):
        return RemediationStrategy(
            strategy="rotate_and_remove",
            generators=("kms_fix", "config_fix"),
            rationale="hard-coded secret: rotate it, then remove it from the image",
            risk=risk,
        )
    if any(
        needle in text
        for needle in (
            "crypto", "md5", "sha1", "des", "ecb", "rc4", "weak cipher",
            "tls", "ssl", "sslv", "cipher suite", "chiffrement",
        )
    ):
        return RemediationStrategy(
            strategy="crypto_migration",
            generators=("crypto_migration", "config_fix"),
            rationale="weak primitives: migrate to modern algorithms with a written plan",
            risk=risk,
        )
    if kind == "weak_config" or any(
        needle in text
        for needle in ("telnet", "permissive", "permitroot", "passwordauthentication")
    ):
        return RemediationStrategy(
            strategy="harden_config",
            generators=("config_fix",),
            rationale="insecure configuration lines: rewrite them to hardened values",
            risk=risk,
        )
    if kind in {"rce", "auth_bypass"} or any(
        needle in text
        for needle in ("injection", " rce", "command execution", "os.execute", "bypass")
    ):
        # r3con étend les types amont : une injection de commande ou un
        # contournement d'authentification n'est pas un « manual_review ».
        return RemediationStrategy(
            strategy="harden_config",
            generators=("config_fix",),
            rationale="code/command injection: remove the sink, validate input, then retest",
            risk=risk,
        )
    if any(needle in text for needle in ("elf", "binary", "stack", "canary", "relro", "nx", "pie")):
        return RemediationStrategy(
            strategy="rebuild_hardened",
            generators=("binary_patch", "sandbox_build"),
            rationale="binary hardening gap: patch the ELF and rebuild in the sandbox",
            risk=risk,
        )
    if kind in {"vuln", "component"} or any(
        needle in text for needle in ("cve-", "firmware", "component", "outdated")
    ):
        return RemediationStrategy(
            strategy="ota_update",
            generators=("ota_checklist",),
            rationale="vulnerable component: plan a signed OTA update with rollback",
            risk=risk,
        )
    if kind == "exposed_service" or any(
        needle in text for needle in ("mqtt", "ftp", "exposed", "service")
    ):
        return RemediationStrategy(
            strategy="disable_service",
            generators=("config_fix",),
            rationale="exposed service: disable or bind it to a safe interface",
            risk=risk,
        )
    return RemediationStrategy(
        strategy="manual_review",
        generators=(),
        rationale="finding shape not recognised — operator must design the fix",
        risk=risk,
    )
