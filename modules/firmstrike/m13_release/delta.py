"""OTA release delta report (Phase 9, Feature 3).

Given two scans of successive firmware releases, answers the release
manager's real questions: *what did this OTA fix, what did it break,
and did any component get downgraded?* Shares the stable-key engine
with the CI regression gate.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from modules.firmstrike.core.errors import ConfigurationError
from modules.firmstrike.m13_release.regress import (
    FindingRecord,
    compare_finding_sets,
)


@dataclass(frozen=True)
class ComponentChange:
    """A component whose version moved between releases."""

    component: str
    from_version: str
    to_version: str
    direction: str  # upgrade | downgrade | changed

    def as_dict(self) -> dict[str, str]:
        """JSON view."""
        return {
            "component": self.component,
            "from": self.from_version,
            "to": self.to_version,
            "direction": self.direction,
        }


def _version_tuple(version: str) -> tuple[int, ...]:
    """Best-effort numeric version comparison ('' sorts lowest)."""
    parts: list[int] = []
    for chunk in version.replace("-", ".").split("."):
        digits = ""
        for char in chunk:
            if char.isdigit():
                digits += char
            else:
                break
        parts.append(int(digits) if digits else 0)
    return tuple(parts) or (0,)


@dataclass(frozen=True)
class ReleaseDelta:
    """Full security delta between two firmware releases."""

    fixed: tuple[FindingRecord, ...]
    new: tuple[FindingRecord, ...]
    severity_up: tuple[tuple[FindingRecord, FindingRecord], ...]
    severity_down: tuple[tuple[FindingRecord, FindingRecord], ...]
    unchanged_count: int
    component_changes: tuple[ComponentChange, ...] = ()

    @property
    def improved(self) -> bool:
        """Strictly better when fixes exist and nothing regressed."""
        return bool(self.fixed) and not (self.new or self.severity_up)

    def as_dict(self) -> dict[str, Any]:
        """JSON view (artefact contract)."""
        return {
            "fixed": [record.as_dict() for record in self.fixed],
            "new": [record.as_dict() for record in self.new],
            "severity_up": [
                {"from": base.as_dict(), "to": cur.as_dict()} for base, cur in self.severity_up
            ],
            "severity_down": [
                {"from": base.as_dict(), "to": cur.as_dict()} for base, cur in self.severity_down
            ],
            "unchanged_count": self.unchanged_count,
            "component_changes": [change.as_dict() for change in self.component_changes],
            "improved": self.improved,
        }

    def save(self, path: Path) -> Path:
        """Persist the delta as JSON."""
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.as_dict(), indent=2) + "\n", encoding="utf-8")
        return path


def build_delta(
    baseline: list[FindingRecord],
    current: list[FindingRecord],
    *,
    baseline_versions: dict[str, str] | None = None,
    current_versions: dict[str, str] | None = None,
) -> ReleaseDelta:
    """Build the release delta; optional component version maps add
    upgrade/downgrade detection (empty maps → no component changes)."""
    delta = compare_finding_sets(baseline, current)
    changes: list[ComponentChange] = []
    if baseline_versions or current_versions:
        base_versions = dict(baseline_versions or {})
        cur_versions = dict(current_versions or {})
        for component in sorted(set(base_versions) | set(cur_versions)):
            old = base_versions.get(component, "")
            new = cur_versions.get(component, "")
            if old == new:
                continue
            if old and new:
                direction = (
                    "upgrade"
                    if _version_tuple(new) > _version_tuple(old)
                    else "downgrade"
                    if _version_tuple(new) < _version_tuple(old)
                    else "changed"
                )
            elif new:
                direction = "changed"  # newly observed
            else:
                direction = "changed"  # disappeared
            changes.append(
                ComponentChange(
                    component=component,
                    from_version=old,
                    to_version=new,
                    direction=direction,
                )
            )
    return ReleaseDelta(
        fixed=delta.fixed,
        new=delta.new,
        severity_up=delta.severity_up,
        severity_down=delta.severity_down,
        unchanged_count=len(delta.unchanged),
        component_changes=tuple(changes),
    )


def load_findings_json(path: Path) -> list[FindingRecord]:
    """Load a ``findings.json`` produced by ``firmstrike scan``.

    Missing/corrupt input → typed error (a delta on garbage must fail).
    """
    if not path.is_file():
        raise ConfigurationError(f"findings file not found: {path}")
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ConfigurationError(f"findings file unreadable: {path} ({exc})") from exc
    entries = payload.get("findings") if isinstance(payload, dict) else None
    if not isinstance(entries, list):
        raise ConfigurationError(f"no findings list in {path}")
    return [FindingRecord.from_dict(entry) for entry in entries if isinstance(entry, dict)]


def render_markdown(delta: ReleaseDelta, *, baseline_label: str, current_label: str) -> str:
    """Human release note (Markdown) for the delta."""
    lines = [
        f"# Security delta: {baseline_label} → {current_label}",
        "",
        f"- **fixed:** {len(delta.fixed)}",
        f"- **new:** {len(delta.new)}",
        f"- **severity up:** {len(delta.severity_up)}",
        f"- **severity down:** {len(delta.severity_down)}",
        f"- **unchanged:** {delta.unchanged_count}",
        f"- **verdict:** {'IMPROVED' if delta.improved else 'NOT IMPROVED'}",
        "",
    ]
    if delta.fixed:
        lines.append("## Fixed")
        lines += [f"- ~~{r.title}~~ ({r.severity}, `{r.kind}`)" for r in delta.fixed]
        lines.append("")
    if delta.new:
        lines.append("## New findings")
        lines += [f"- **{r.title}** ({r.severity}, `{r.kind}`)" for r in delta.new]
        lines.append("")
    if delta.severity_up:
        lines.append("## Severity increased")
        lines += [
            f"- {base.title}: {base.severity} → **{cur.severity}**"
            for base, cur in delta.severity_up
        ]
        lines.append("")
    if delta.component_changes:
        lines.append("## Component changes")
        lines += [
            f"- {c.component}: {c.from_version or '—'} → {c.to_version or '—'} ({c.direction})"
            for c in delta.component_changes
        ]
        lines.append("")
    return "\n".join(lines)
