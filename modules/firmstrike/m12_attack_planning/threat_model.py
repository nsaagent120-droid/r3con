"""STRIDE threat model derived from findings, feeding M12 (Feature 11).

Every threat is grounded in an observed finding — the model never
invents speculative threats. Categories with no supporting evidence are
listed as *empty* with an honest coverage note, so a consumer can tell
"nothing found" from "not analysed".
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from modules.firmstrike.core.errors import ConfigurationError

STRIDE_CATEGORIES: tuple[str, ...] = (
    "spoofing",
    "tampering",
    "repudiation",
    "information_disclosure",
    "denial_of_service",
    "elevation_of_privilege",
)

_SEVERITY_ORDER = ("info", "low", "medium", "high", "critical")

# kind-level default mappings (a finding may hit several categories)
_KIND_MAP: dict[str, tuple[str, ...]] = {
    "secret": ("spoofing", "information_disclosure"),
    "auth_bypass": ("spoofing", "elevation_of_privilege"),
    "rce": ("elevation_of_privilege", "tampering"),
    "vuln": ("tampering", "elevation_of_privilege"),
    "exposed_service": ("information_disclosure", "denial_of_service"),
    "weak_config": ("tampering",),
    "hardening": ("tampering",),
}

# title/description keyword refinements (case-insensitive)
_KEYWORD_MAP: dict[str, tuple[str, ...]] = {
    "telnet": ("information_disclosure",),
    "ftp": ("information_disclosure",),
    "upnp": ("information_disclosure",),
    "password": ("spoofing",),
    "credential": ("spoofing",),
    "default": ("spoofing",),
    "aslr": ("tampering",),
    "nx": ("tampering",),
    "stack": ("tampering",),
    "signature": ("tampering",),
    "update": ("tampering",),
    "log": ("repudiation",),
    "syslog": ("repudiation",),
    "ntp": ("repudiation",),
    "flood": ("denial_of_service",),
    "memory": ("denial_of_service",),
}


@dataclass(frozen=True)
class Threat:
    """One STRIDE threat tied to concrete evidence."""

    id: str
    stride: str
    title: str
    evidence: tuple[str, ...]
    severity: str
    targets: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "stride": self.stride,
            "title": self.title,
            "evidence": list(self.evidence),
            "severity": self.severity,
            "targets": list(self.targets),
        }


@dataclass(frozen=True)
class ThreatModel:
    """Full STRIDE model for one firmware — evidence-linked only."""

    firmware: str
    generated_at: str
    threats: tuple[Threat, ...] = ()
    coverage_note: str = ""
    version: int = 1

    def by_category(self) -> dict[str, list[Threat]]:
        grouped: dict[str, list[Threat]] = {c: [] for c in STRIDE_CATEGORIES}
        for threat in self.threats:
            grouped.setdefault(threat.stride, []).append(threat)
        return grouped

    def as_dict(self) -> dict[str, Any]:
        grouped = self.by_category()
        return {
            "version": self.version,
            "firmware": self.firmware,
            "generated_at": self.generated_at,
            "stride": {
                category: [t.as_dict() for t in grouped.get(category, [])]
                for category in STRIDE_CATEGORIES
            },
            "coverage_note": self.coverage_note,
        }

    def save(self, path: Path) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.as_dict(), indent=2) + "\n", encoding="utf-8")
        return path

    @classmethod
    def load(cls, path: Path) -> ThreatModel:
        if not path.is_file():
            raise ConfigurationError(f"threat model not found: {path}")
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ConfigurationError(f"threat model unreadable: {exc}") from exc
        if not isinstance(payload, dict) or payload.get("version") != 1:
            raise ConfigurationError("threat model has unsupported version")
        stride = payload.get("stride")
        if not isinstance(stride, dict):
            raise ConfigurationError("threat model stride section missing")
        threats: list[Threat] = []
        for category, entries in stride.items():
            if category not in STRIDE_CATEGORIES:
                raise ConfigurationError(f"unknown STRIDE category {category!r}")
            if not isinstance(entries, list):
                raise ConfigurationError("stride entries must be a list")
            for entry in entries:
                if not isinstance(entry, dict):
                    raise ConfigurationError("threat entry must be an object")
                threats.append(
                    Threat(
                        id=str(entry.get("id", "")),
                        stride=category,
                        title=str(entry.get("title", "")),
                        evidence=tuple(str(e) for e in entry.get("evidence", [])),
                        severity=str(entry.get("severity", "info")),
                        targets=tuple(str(t) for t in entry.get("targets", [])),
                    )
                )
        return cls(
            firmware=str(payload.get("firmware", "")),
            generated_at=str(payload.get("generated_at", "")),
            threats=tuple(threats),
            coverage_note=str(payload.get("coverage_note", "")),
        )


def _max_severity(severities: list[str]) -> str:
    best = "info"
    for severity in severities:
        if severity in _SEVERITY_ORDER and _SEVERITY_ORDER.index(severity) > _SEVERITY_ORDER.index(
            best
        ):
            best = severity
    return best


def _categories_for(finding: dict[str, Any]) -> tuple[str, ...]:
    kind = str(finding.get("kind", "")).lower()
    text = " ".join(
        str(finding.get(field_name, "") or "") for field_name in ("title", "description")
    ).lower()
    categories: list[str] = list(_KIND_MAP.get(kind, ()))
    for keyword, mapped in _KEYWORD_MAP.items():
        if keyword in text:
            for category in mapped:
                if category not in categories:
                    categories.append(category)
    if kind == "hardening" and not categories:
        categories.append("tampering")
    return tuple(c for c in STRIDE_CATEGORIES if c in categories)


def derive_threat_model(firmware: str, findings: list[dict[str, Any]]) -> ThreatModel:
    """Derive an evidence-linked STRIDE model from finding rows."""
    generated = datetime.now(UTC).isoformat(timespec="seconds")
    if not findings:
        return ThreatModel(
            firmware=firmware,
            generated_at=generated,
            threats=(),
            coverage_note=(
                "no findings supplied — every STRIDE category is empty because "
                "nothing was observed (not because it was analysed clean)"
            ),
        )
    threats: list[Threat] = []
    for finding in findings:
        finding_id = str(finding.get("id") or finding.get("finding_id") or "?")
        title = str(finding.get("title", finding_id))
        severity = str(finding.get("severity", "info"))
        component = str(finding.get("component") or finding.get("target") or "")
        for category in _categories_for(finding):
            digest = hashlib.sha256(f"{category}|{finding_id}|{title}".encode()).hexdigest()[:8]
            threats.append(
                Threat(
                    id=f"TM-{digest}",
                    stride=category,
                    title=f"{category.replace('_', ' ')}: {title}",
                    evidence=(finding_id,),
                    severity=severity,
                    targets=(component,) if component else (),
                )
            )
    empty = [
        category for category in STRIDE_CATEGORIES if not any(t.stride == category for t in threats)
    ]
    note = "all threats are linked to observed findings"
    if empty:
        note += "; no evidence for: " + ", ".join(empty) + " (empty, not cleared)"
    return ThreatModel(
        firmware=firmware,
        generated_at=generated,
        threats=tuple(threats),
        coverage_note=note,
    )
