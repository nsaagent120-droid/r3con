"""Security regression gate (Phase 9, Feature 2).

Compares two scans by *stable content keys* so that a new scan session
(fs-ids regenerated every run) can still answer the CI question:
**did this release make security worse?**

A regression = a new finding, a re-appeared finding, or a severity
increase. Everything else (fixes, unchanged) is reported but never
fails the gate unless asked.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from modules.firmstrike.core.errors import ConfigurationError
from modules.firmstrike.core.findings import FindingDraft

_SEVERITY_RANK: dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

BASELINE_VERSION = 1


def stable_key(
    *,
    kind: str,
    title: str,
    cwe: str | None = None,
    cve: str | None = None,
    component: str | None = None,
    secret_id: str | None = None,
) -> str:
    """Content-derived identity that survives scan sessions/releases.

    Session ids (``FS-YYYY-NNNN``) change on every run — the key must
    not. Uses kind/title/CWE/CVE/component plus the redacted ``secret_id``
    (distinct secrets sharing a generic title stay distinct).
    """
    material = "|".join(
        [
            kind.strip().lower(),
            title.strip().lower(),
            (cwe or "").strip().lower(),
            (cve or "").strip().lower(),
            (component or "").strip().lower(),
            (secret_id or "").strip().lower(),
        ]
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:16]


@dataclass(frozen=True)
class FindingRecord:
    """One baseline-comparable finding."""

    key: str
    title: str
    kind: str
    severity: str
    cwe: str | None = None
    cve: str | None = None
    component: str | None = None
    secret_id: str | None = None  # redacted value identity (secrets)
    finding_id: str | None = None  # session id (informational only)

    @property
    def rank(self) -> int:
        """Numeric severity rank (unknown severities rank as info)."""
        return _SEVERITY_RANK.get(self.severity, 0)

    def as_dict(self) -> dict[str, object]:
        """JSON view (baseline format entry)."""
        return {
            "key": self.key,
            "title": self.title,
            "kind": self.kind,
            "severity": self.severity,
            "cwe": self.cwe,
            "cve": self.cve,
            "component": self.component,
            "secret_id": self.secret_id,
            "finding_id": self.finding_id,
        }

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> FindingRecord:
        """Rebuild a record from JSON (key recomputed when absent)."""
        kind = str(payload.get("kind", "generic"))
        title = str(payload.get("title", ""))
        cwe = payload.get("cwe")
        cve = payload.get("cve")
        component = payload.get("component")
        secret_id = payload.get("secret_id")
        key = str(payload.get("key") or "") or stable_key(
            kind=kind,
            title=title,
            cwe=(str(cwe) if cwe else None),
            cve=(str(cve) if cve else None),
            component=(str(component) if component else None),
            secret_id=(str(secret_id) if secret_id else None),
        )
        return cls(
            key=key,
            title=title,
            kind=kind,
            severity=str(payload.get("severity", "info")),
            cwe=(str(cwe) if cwe else None),
            cve=(str(cve) if cve else None),
            component=(str(component) if component else None),
            secret_id=(str(secret_id) if secret_id else None),
            finding_id=(str(payload["finding_id"]) if payload.get("finding_id") else None),
        )

    @classmethod
    def from_draft(cls, finding_id: str, draft: FindingDraft) -> FindingRecord:
        """Build from a scan draft (pulls CVE/component out of details)."""
        details = draft.details or {}
        cve = details.get("cve")
        component = details.get("component") or details.get("package")
        cwe = draft.cwe
        # CWE sometimes lives in details for rule-based findings
        if cwe is None and isinstance(details.get("cwe"), str):
            cwe = str(details["cwe"])
        return cls(
            key=stable_key(
                kind=draft.kind,
                title=draft.title,
                cwe=cwe,
                cve=(str(cve) if cve else None),
                component=(str(component) if component else None),
                secret_id=draft.secret_id,
            ),
            title=draft.title,
            kind=draft.kind,
            severity=draft.severity,
            cwe=cwe,
            cve=(str(cve) if cve else None),
            component=(str(component) if component else None),
            secret_id=draft.secret_id,
            finding_id=finding_id,
        )


def findings_from_scan(findings: list[tuple[str, FindingDraft]]) -> list[FindingRecord]:
    """Convert ``ScanOutcome.findings`` into comparable records."""
    return [FindingRecord.from_draft(fid, draft) for fid, draft in findings]


@dataclass(frozen=True)
class SetDelta:
    """Raw comparison of two finding sets keyed by stable key."""

    new: tuple[FindingRecord, ...]  # in current, not baseline
    fixed: tuple[FindingRecord, ...]  # in baseline, not current
    unchanged: tuple[FindingRecord, ...]  # same key, same severity
    severity_up: tuple[tuple[FindingRecord, FindingRecord], ...]  # (base, cur)
    severity_down: tuple[tuple[FindingRecord, FindingRecord], ...]

    @property
    def has_regression(self) -> bool:
        """New findings or severity increases are regressions."""
        return bool(self.new or self.severity_up)


def compare_finding_sets(baseline: list[FindingRecord], current: list[FindingRecord]) -> SetDelta:
    """Compare two releases (order-independent, key-based)."""
    base_by_key = {record.key: record for record in baseline}
    cur_by_key = {record.key: record for record in current}

    new = tuple(cur_by_key[key] for key in sorted(cur_by_key.keys() - base_by_key.keys()))
    fixed = tuple(base_by_key[key] for key in sorted(base_by_key.keys() - cur_by_key.keys()))
    unchanged: list[FindingRecord] = []
    up: list[tuple[FindingRecord, FindingRecord]] = []
    down: list[tuple[FindingRecord, FindingRecord]] = []
    for key in sorted(base_by_key.keys() & cur_by_key.keys()):
        base_rec, cur_rec = base_by_key[key], cur_by_key[key]
        if cur_rec.rank > base_rec.rank:
            up.append((base_rec, cur_rec))
        elif cur_rec.rank < base_rec.rank:
            down.append((base_rec, cur_rec))
        else:
            unchanged.append(cur_rec)
    return SetDelta(
        new=new,
        fixed=fixed,
        unchanged=tuple(unchanged),
        severity_up=tuple(up),
        severity_down=tuple(down),
    )


@dataclass
class RegressionGate:
    """CI verdict on a ``SetDelta`` (Feature 2)."""

    delta: SetDelta
    fail_on: tuple[str, ...] = ("new", "regressed")
    notes: list[str] = field(default_factory=list)

    @property
    def failed(self) -> bool:
        """True when the gate must fail the build (honest, policy-driven)."""
        failed = False
        if "new" in self.fail_on and self.delta.new:
            failed = True
        if "regressed" in self.fail_on and self.delta.severity_up:
            failed = True
        if "fixed" in self.fail_on and self.delta.fixed:
            failed = True
        return failed

    def summary(self) -> str:
        """One-line human summary for CI logs."""
        d = self.delta
        parts = [
            f"{len(d.new)} new",
            f"{len(d.fixed)} fixed",
            f"{len(d.severity_up)} severity-up",
            f"{len(d.severity_down)} severity-down",
            f"{len(d.unchanged)} unchanged",
        ]
        verdict = "REGRESSION" if self.failed else "ok"
        return f"{verdict}: " + ", ".join(parts)

    def as_dict(self) -> dict[str, object]:
        """JSON view (artefact for CI + lifecycle hooks)."""
        d = self.delta
        return {
            "failed": self.failed,
            "fail_on": list(self.fail_on),
            "summary": self.summary(),
            "new": [record.as_dict() for record in d.new],
            "fixed": [record.as_dict() for record in d.fixed],
            "severity_up": [
                {"from": base.as_dict(), "to": cur.as_dict()} for base, cur in d.severity_up
            ],
            "severity_down": [
                {"from": base.as_dict(), "to": cur.as_dict()} for base, cur in d.severity_down
            ],
            "unchanged_count": len(d.unchanged),
            "notes": list(self.notes),
        }


def save_baseline(findings: list[FindingRecord], path: Path, *, firmware: str = "") -> Path:
    """Persist a baseline (what CI compares future releases against)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "version": BASELINE_VERSION,
        "firmware": firmware,
        "findings": [record.as_dict() for record in findings],
    }
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return path


def load_baseline(path: Path) -> list[FindingRecord]:
    """Load a baseline; missing/corrupt file → typed error (fail-closed).

    A CI gate must never silently pass because its baseline is broken.
    """
    if not path.is_file():
        raise ConfigurationError(f"baseline not found: {path}")
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ConfigurationError(f"baseline unreadable: {path} ({exc})") from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("findings"), list):
        raise ConfigurationError(f"baseline has no findings list: {path}")
    version = payload.get("version")
    if version != BASELINE_VERSION:
        raise ConfigurationError(
            f"unsupported baseline version {version!r} (expected {BASELINE_VERSION})"
        )
    return [
        FindingRecord.from_dict(entry) for entry in payload["findings"] if isinstance(entry, dict)
    ]
