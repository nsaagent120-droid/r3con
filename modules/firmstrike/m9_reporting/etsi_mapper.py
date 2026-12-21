"""ETSI EN 303 645 compliance mapping (M9, Phase 2).

Maps FIRMSTRIKE findings onto the standard's **13 provision groups
(5.1-5.13)** and produces a pass/fail/na matrix per provision.
Provision titles follow ETSI EN 303 645 V3.1.3 (2024-09).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from modules.firmstrike.core.errors import ConfigurationError
from modules.firmstrike.core.findings import FindingDraft

PROVISION_TITLES: dict[str, str] = {
    "5.1": "No universal default passwords",
    "5.2": "Implement a means to manage reports of vulnerabilities",
    "5.3": "Keep software updated",
    "5.4": "Securely store sensitive security parameters",
    "5.5": "Communicate securely",
    "5.6": "Minimize exposed attack surfaces",
    "5.7": "Ensure software integrity",
    "5.8": "Ensure that personal data is secure",
    "5.9": "Make systems resilient to outages",
    "5.10": "Examine system telemetry data",
    "5.11": "Make it easy for users to delete user data",
    "5.12": "Make installation and maintenance of devices easy",
    "5.13": "Validate input data",
}

# Provision groups this static pipeline can actually assess (others = na).
SUPPORTED_PROFILES: tuple[str, ...] = ("etsi-303-645",)

ASSESSABLE = ("5.1", "5.3", "5.4", "5.5", "5.6", "5.7", "5.13")

# (kind, cwe) -> provision
_KIND_MAP: dict[str, str] = {
    "secret": "5.1",  # hardcoded passwords/credentials -> default-password family
    "weak_config": "5.1",
    "exposed_service": "5.6",
    "weak_binary_protection": "5.6",  # 5.6-9 memory protection
    "weak_crypto": "5.5",
    "cleartext_protocol": "5.5",
    "missing_update": "5.3",
    "outdated_component": "5.3",
    "hardcoded_key": "5.4",
    "input_validation": "5.13",
    "unsigned_update": "5.7",
}

_CWE_MAP: dict[str, str] = {
    "CWE-798": "5.1",
    "CWE-1392": "5.1",
    "CWE-321": "5.4",
    "CWE-327": "5.5",
    "CWE-319": "5.5",
    "CWE-284": "5.6",
    "CWE-306": "5.6",
    "CWE-489": "5.6",
    "CWE-693": "5.6",
    "CWE-20": "5.13",
    "CWE-1104": "5.3",
}


@dataclass(frozen=True)
class ProvisionResult:
    """Compliance status for one provision group."""

    provision: str
    title: str
    status: str  # "pass" | "fail" | "na"
    findings: list[str] = field(default_factory=list)


@dataclass
class ComplianceMatrix:
    """ETSI EN 303 645 matrix for one scan."""

    profile: str
    results: list[ProvisionResult] = field(default_factory=list)

    @property
    def failed(self) -> list[ProvisionResult]:
        """Provisions with at least one failing finding."""
        return [r for r in self.results if r.status == "fail"]

    def as_rows(self) -> list[dict[str, Any]]:
        """JSON-friendly rows (report rendering)."""
        return [
            {
                "provision": r.provision,
                "title": r.title,
                "status": r.status,
                "findings": r.findings,
            }
            for r in self.results
        ]


def provision_for(finding: FindingDraft) -> str | None:
    """Return the provision id a finding maps to (None = unmapped)."""
    if finding.cwe and finding.cwe in _CWE_MAP:
        return _CWE_MAP[finding.cwe]
    return _KIND_MAP.get(finding.kind)


def build_matrix(
    findings: list[FindingDraft], *, profile: str = "etsi-303-645"
) -> ComplianceMatrix:
    """Build the pass/fail/na matrix from findings (fail-closed on profile)."""
    if profile not in SUPPORTED_PROFILES:
        raise ConfigurationError(
            f"unsupported compliance profile {profile!r} "
            f"(supported: {', '.join(SUPPORTED_PROFILES)})"
        )
    by_provision: dict[str, list[str]] = {}
    for finding in findings:
        provision = provision_for(finding)
        if provision is None:
            continue
        by_provision.setdefault(provision, []).append(finding.title)

    results: list[ProvisionResult] = []
    for provision, title in PROVISION_TITLES.items():
        hits = by_provision.get(provision, [])
        if provision not in ASSESSABLE:
            status = "na"
        elif hits:
            status = "fail"
        else:
            status = "pass"
        results.append(
            ProvisionResult(provision=provision, title=title, status=status, findings=hits)
        )
    return ComplianceMatrix(profile=profile, results=results)
