"""Finding lifecycle graph (Phase 9, Feature 1).

Every meaningful transition of a finding (detected → proven → patched →
fixed / regressed → disclosed …) is appended to a per-finding JSON
history. The lifecycle is the backbone of the *security dossier*: one
finding, one complete, artefact-linked story.
"""

from __future__ import annotations

import datetime as dt
import json
from dataclasses import dataclass, field
from pathlib import Path

from modules.firmstrike.core.errors import ConfigurationError
from modules.firmstrike.core.paths import firmstrike_home

# Ordered phases a finding may pass through (informational — unknown
# phases are accepted but flagged in ``path_ok``).
PHASES: tuple[str, ...] = (
    "detected",
    "proven",
    "refuted",
    "chained",
    "patched",
    "fixed",
    "regressed",
    "disclosed",
    "ota_verified",
)

_MAX_EVENTS = 500  # fail-closed: a lifecycle cannot grow unbounded


@dataclass(frozen=True)
class LifecycleEvent:
    """One transition in a finding's life."""

    phase: str
    at: str  # ISO-8601 UTC
    detail: str = ""
    artifact: str | None = None  # path to proof/patch/report
    watermark: str | None = None

    def as_dict(self) -> dict[str, object]:
        """JSON view."""
        return {
            "phase": self.phase,
            "at": self.at,
            "detail": self.detail,
            "artifact": self.artifact,
            "watermark": self.watermark,
        }

    @classmethod
    def from_dict(cls, payload: dict[str, object]) -> LifecycleEvent:
        """Rebuild an event from JSON (tolerant to missing fields)."""
        return cls(
            phase=str(payload.get("phase", "detected")),
            at=str(payload.get("at", "")),
            detail=str(payload.get("detail", "")),
            artifact=(str(payload["artifact"]) if payload.get("artifact") else None),
            watermark=(str(payload["watermark"]) if payload.get("watermark") else None),
        )


def _default_root() -> Path:
    return firmstrike_home() / "lifecycle"


def lifecycle_path(finding_id: str, root: Path | None = None) -> Path:
    """Path of the lifecycle file for ``finding_id``."""
    if not finding_id.strip():
        raise ConfigurationError("lifecycle requires a finding id")
    return (root or _default_root()) / f"{finding_id}.json"


@dataclass
class FindingLifecycle:
    """The ordered event history of one finding."""

    finding_id: str
    events: list[LifecycleEvent] = field(default_factory=list)

    @property
    def path(self) -> tuple[str, ...]:
        """Phase sequence as recorded (duplicates kept — they matter)."""
        return tuple(event.phase for event in self.events)

    @property
    def current(self) -> str:
        """The latest phase (``empty`` when nothing recorded yet)."""
        return self.events[-1].phase if self.events else "empty"

    @property
    def proven(self) -> bool:
        """True when a ``proven`` event exists (never inferred otherwise)."""
        return any(event.phase == "proven" for event in self.events)

    def record(
        self,
        phase: str,
        *,
        detail: str = "",
        artifact: str | None = None,
        watermark: str | None = None,
        now: dt.datetime | None = None,
    ) -> LifecycleEvent:
        """Append an event (bounded); returns the stored event."""
        if len(self.events) >= _MAX_EVENTS:
            raise ConfigurationError(
                f"lifecycle for {self.finding_id} exceeded {_MAX_EVENTS} events"
            )
        moment = now or dt.datetime.now(dt.UTC)
        event = LifecycleEvent(
            phase=phase,
            at=moment.isoformat(timespec="seconds"),
            detail=detail,
            artifact=artifact,
            watermark=watermark,
        )
        self.events.append(event)
        return event

    def dossier(self, *, finding: dict[str, object] | None = None) -> dict[str, object]:
        """Full security dossier: DB row (optional) + event history."""
        payload: dict[str, object] = {
            "finding_id": self.finding_id,
            "current_phase": self.current,
            "proven": self.proven,
            "path": list(self.path),
            "events": [event.as_dict() for event in self.events],
        }
        if finding is not None:
            payload["finding"] = finding
        return payload

    def save(self, path: Path | None = None) -> Path:
        """Persist the lifecycle as JSON (atomic-ish: write then keep)."""
        target = path or lifecycle_path(self.finding_id)
        target.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "version": 1,
            "finding_id": self.finding_id,
            "events": [event.as_dict() for event in self.events],
        }
        target.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        return target

    @classmethod
    def load(cls, finding_id: str, root: Path | None = None) -> FindingLifecycle:
        """Load a lifecycle; missing file → empty history (never raises)."""
        path = lifecycle_path(finding_id, root)
        if not path.is_file():
            return cls(finding_id=finding_id)
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return cls(finding_id=finding_id)
        events = [
            LifecycleEvent.from_dict(entry)
            for entry in payload.get("events", [])
            if isinstance(entry, dict)
        ]
        return cls(finding_id=finding_id, events=events)


def record(
    finding_id: str,
    phase: str,
    *,
    detail: str = "",
    artifact: str | None = None,
    watermark: str | None = None,
    root: Path | None = None,
) -> FindingLifecycle:
    """Load → append → save convenience used by CLI commands."""
    lifecycle = FindingLifecycle.load(finding_id, root)
    lifecycle.record(phase, detail=detail, artifact=artifact, watermark=watermark)
    lifecycle.save(lifecycle_path(finding_id, root))
    return lifecycle
