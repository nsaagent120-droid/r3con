"""Test-window timing (M12).

Picks the next allowed test window from an operator-supplied schedule —
the plan never invents windows itself, it only reasons about the ones it
is given (fail-closed: no window → None, never an implicit "now").
"""

from __future__ import annotations

import datetime as dt
import json
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class TimingWindow:
    """One allowed (or restricted) testing window."""

    start: dt.datetime
    end: dt.datetime
    allowed: bool = True
    label: str = ""

    def contains(self, moment: dt.datetime) -> bool:
        """True when ``moment`` falls inside the window."""
        return self.start <= moment <= self.end

    def as_dict(self) -> dict[str, object]:
        """JSON view."""
        return {
            "start": self.start.isoformat(),
            "end": self.end.isoformat(),
            "allowed": self.allowed,
            "label": self.label,
        }


def next_window(
    windows: list[TimingWindow] | tuple[TimingWindow, ...],
    *,
    now: dt.datetime | None = None,
) -> TimingWindow | None:
    """Return the next *allowed* window at/after ``now`` (fail-closed).

    * restricted (``allowed=False``) windows are never returned;
    * windows already started and still open are returned immediately;
    * nothing upcoming → ``None`` (the caller must not guess).
    """
    moment = now or dt.datetime.now(dt.UTC)
    candidates = [window for window in windows if window.allowed and window.end >= moment]
    if not candidates:
        return None
    return min(candidates, key=lambda window: window.start)


def parse_windows(payload: str) -> list[TimingWindow]:
    """Parse a JSON schedule ``[{start, end, allowed?, label?}...]``.

    Raises :class:`ValueError` on malformed input — a broken schedule
    must fail closed rather than default to "always allowed".
    """
    try:
        raw = json.loads(payload)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid window schedule JSON: {exc}") from exc
    if not isinstance(raw, list):
        raise ValueError("window schedule must be a JSON list")
    windows: list[TimingWindow] = []
    for index, entry in enumerate(raw):
        if not isinstance(entry, dict):
            raise ValueError(f"window[{index}] must be an object")
        try:
            start = dt.datetime.fromisoformat(str(entry["start"]))
            end = dt.datetime.fromisoformat(str(entry["end"]))
        except KeyError as exc:
            raise ValueError(f"window[{index}] missing {exc.args[0]!r}") from exc
        if start.tzinfo is None or end.tzinfo is None:
            raise ValueError(f"window[{index}] must use timezone-aware timestamps")
        if end < start:
            raise ValueError(f"window[{index}] ends before it starts")
        windows.append(
            TimingWindow(
                start=start,
                end=end,
                allowed=bool(entry.get("allowed", True)),
                label=str(entry.get("label", "")),
            )
        )
    return windows


def save_windows(windows: list[TimingWindow] | tuple[TimingWindow, ...], path: Path) -> Path:
    """Persist windows as JSON (round-trips via parse_windows)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps([window.as_dict() for window in windows], indent=2) + "\n",
        encoding="utf-8",
    )
    return path
