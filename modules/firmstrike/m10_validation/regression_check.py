"""Validation regression tracking across runs (M10, Phase 5).

Compares the current set of validation verdicts with a previous snapshot
(JSON) and classifies every finding: ``stable``, ``new``, ``fixed``
(previously confirmed, now refuted/inconclusive) or ``regressed``
(previously clean, now confirmed-bad). Deterministic, offline.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from modules.firmstrike.m10_validation.validator import ValidationReport


@dataclass
class RegressionEntry:
    """Classification of one finding between two runs."""

    finding_id: str
    status: str  # "stable" | "new" | "fixed" | "regressed" | "changed"
    previous: str
    current: str

    def as_dict(self) -> dict[str, str]:
        """JSON-friendly view."""
        return {
            "finding_id": self.finding_id,
            "status": self.status,
            "previous": self.previous,
            "current": self.current,
        }


@dataclass
class RegressionReport:
    """Diff of two validation snapshots."""

    entries: list[RegressionEntry] = field(default_factory=list)
    baseline_path: str = ""

    @property
    def has_regression(self) -> bool:
        """True when something got worse (new or regressed)."""
        return any(entry.status in {"new", "regressed"} for entry in self.entries)

    @property
    def fixed_count(self) -> int:
        """Number of findings that improved."""
        return sum(1 for entry in self.entries if entry.status == "fixed")

    def as_dict(self) -> dict[str, object]:
        """JSON-friendly view."""
        return {
            "baseline": self.baseline_path,
            "entries": [entry.as_dict() for entry in self.entries],
            "has_regression": self.has_regression,
            "fixed_count": self.fixed_count,
        }

    def save(self, path: Path) -> Path:
        """Persist this report as the next baseline snapshot."""
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {entry.finding_id: entry.current for entry in self.entries}
        path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        return path


def load_baseline(path: Path) -> dict[str, str]:
    """Read a previous snapshot (finding_id → verdict); missing file = {}."""
    if not path.is_file():
        return {}
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    if not isinstance(payload, dict):
        return {}
    return {str(k): str(v) for k, v in payload.items()}


def _classify(previous: str | None, current: str) -> str:
    """Classify one finding's verdict transition."""
    if previous is None:
        return "new"
    if previous == current:
        return "stable"
    # worse: clean/refuted → confirmed
    if previous in {"refuted", "inconclusive", "skipped"} and current == "confirmed":
        return "regressed"
    # better: confirmed → something else
    if previous == "confirmed" and current in {"refuted", "inconclusive", "skipped"}:
        return "fixed"
    return "changed"


def compare(
    current: list[ValidationReport], baseline: dict[str, str], *, baseline_path: str = ""
) -> RegressionReport:
    """Compare current verdicts against a baseline snapshot."""
    report = RegressionReport(baseline_path=baseline_path)
    seen: set[str] = set()
    for result in current:
        seen.add(result.finding_id)
        previous = baseline.get(result.finding_id)
        report.entries.append(
            RegressionEntry(
                finding_id=result.finding_id,
                status=_classify(previous, result.verdict),
                previous=previous or "-",
                current=result.verdict,
            )
        )
    # findings in the baseline but no longer validated at all
    for finding_id, previous in sorted(baseline.items()):
        if finding_id in seen:
            continue
        report.entries.append(
            RegressionEntry(
                finding_id=finding_id,
                status="changed",
                previous=previous,
                current="absent",
            )
        )
    return report


def compare_files(current: list[ValidationReport], baseline_path: Path) -> RegressionReport:
    """Convenience: load the baseline file then compare."""
    return compare(
        current,
        load_baseline(baseline_path),
        baseline_path=str(baseline_path),
    )
