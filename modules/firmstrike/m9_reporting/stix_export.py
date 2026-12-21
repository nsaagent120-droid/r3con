"""STIX 2.1 export (M9, Phase 2 — optional).

Minimal, dependency-free STIX 2.1 bundle: one ``indicator`` SDO per
finding with a deterministic id (stable across re-export of the same scan).
"""

from __future__ import annotations

import uuid
from typing import Any

from modules.firmstrike.core.findings import FindingDraft

_NAMESPACE = uuid.UUID("6f9619ff-8b86-d011-b42d-00c04fc964ff")

_SEVERITY_TO_CONFIDENCE = {
    "critical": 95,
    "high": 85,
    "medium": 65,
    "low": 45,
    "info": 25,
}


def _stix_type(finding: FindingDraft) -> str:
    if finding.kind == "secret":
        return "malicious-activity"
    if finding.kind in {"exposed_service", "weak_config"}:
        return "anomalous-activity"
    return "anomalous-activity"


def build_bundle(findings: list[FindingDraft], *, scan_id: str) -> dict[str, Any]:
    """Build a STIX 2.1 bundle for one scan."""
    objects: list[dict[str, Any]] = [
        {
            "type": "identity",
            "spec_version": "2.1",
            "id": f"identity--{uuid.uuid5(_NAMESPACE, 'firmstrike')}",
            "name": "FIRMSTRIKE",
            "identity_class": "organization",
        }
    ]
    for finding in findings:
        indicator_id = uuid.uuid5(
            _NAMESPACE, f"{scan_id}:{finding.kind}:{finding.title}:{finding.module}"
        )
        pattern = (
            f"[firmstrike:finding_kind = '{finding.kind}' AND "
            f"firmstrike:title = '{finding.title.replace(chr(39), '')}']"
        )
        objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": f"indicator--{indicator_id}",
                "created": "2026-01-01T00:00:00.000Z",
                "name": finding.title,
                "description": finding.description,
                "pattern": pattern,
                "pattern_type": "stix",
                "valid_from": "2026-01-01T00:00:00.000Z",
                "confidence": _SEVERITY_TO_CONFIDENCE.get(finding.severity, 50),
                "labels": [finding.kind, finding.severity],
                "created_by_ref": f"identity--{uuid.uuid5(_NAMESPACE, 'firmstrike')}",
            }
        )
    return {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid5(_NAMESPACE, scan_id)}",
        "objects": objects,
    }
