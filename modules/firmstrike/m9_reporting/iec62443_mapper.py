"""IEC 62443-4-2 mapping (M9, Phase 2 — optional profile).

Maps findings onto IEC 62443-4-2 security requirement families (SR). Used
when the scan profile requests ``iec-62443-4-2`` alongside ETSI.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from modules.firmstrike.core.findings import FindingDraft

SR_TITLES: dict[str, str] = {
    "SR 1.1": "Use of a deny-by-default approach",
    "SR 1.2": "Prevent unauthorized access",
    "SR 1.3": "Separate security domains",
    "SR 2.1": "Identify and authenticate users",
    "SR 2.2": "Perform vulnerability assessment",
    "SR 3.1": "Confidentiality protection",
    "SR 3.2": "Integrity protection",
    "SR 3.3": "Timely response to events",
    "SR 4.1": "Restrict data flow",
    "SR 7.1": "Binary integrity",
    "SR 7.2": "Software and firmware update",
}

_KIND_TO_SR: dict[str, str] = {
    "secret": "SR 2.1",
    "weak_config": "SR 1.2",
    "exposed_service": "SR 4.1",
    "weak_binary_protection": "SR 7.1",
    "weak_crypto": "SR 3.1",
    "cleartext_protocol": "SR 3.1",
    "missing_update": "SR 7.2",
    "outdated_component": "SR 2.2",
    "hardcoded_key": "SR 3.2",
    "input_validation": "SR 1.2",
    "unsigned_update": "SR 7.1",
}


@dataclass
class IecResult:
    """One SR with its matching findings."""

    sr: str
    title: str
    status: str  # fail | na | pass
    findings: list[str] = field(default_factory=list)


def build_iec_matrix(findings: list[FindingDraft]) -> list[IecResult]:
    """Return IEC 62443-4-2 SR statuses derived from findings."""
    by_sr: dict[str, list[str]] = {}
    for finding in findings:
        sr = _KIND_TO_SR.get(finding.kind)
        if sr:
            by_sr.setdefault(sr, []).append(finding.title)
    results: list[IecResult] = []
    for sr, title in SR_TITLES.items():
        hits = by_sr.get(sr, [])
        # Only SRs we can observe from static analysis get pass/fail;
        # the rest are na (no telemetry / no runtime data in Phase 2).
        assessable = sr in {"SR 2.1", "SR 4.1", "SR 7.1", "SR 7.2", "SR 3.1", "SR 2.2"}
        status = "fail" if hits else ("pass" if assessable else "na")
        results.append(IecResult(sr=sr, title=title, status=status, findings=hits))
    return results
