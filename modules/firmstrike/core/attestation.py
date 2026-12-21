"""Machine-readable honesty attestation (Phase 10, Feature 5).

Every tool FIRMSTRIKE *could* use gets an explicit status — `ran`,
`unavailable`, `skipped`, `not_loaded` — with the reason and the impact
on conclusions. Consumers (advisories, dossiers, CI) embed this so a
reader always knows exactly what was and was not verified.
"""

from __future__ import annotations

import datetime as dt
import json
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any

# tool -> what its absence costs the conclusions
DEFAULT_TOOLS: dict[str, str] = {
    "gpg": "scopes/audit signatures fail closed; signed actions denied",
    "qemu-system-arm": "emulation validation skipped (exploitability unproven)",
    "qemu-arm-static": "emulation validation skipped (exploitability unproven)",
    "flashrom": "material validation skipped (no lab flash read)",
    "gcc": "sandbox build verification unavailable",
    "ghidra": "deep reverse unavailable; symbol-flow fallback only",
    "cwe-checker": "dynamic CWE classes not assessed",
    "binwalk": "extraction limited to built-in parsers",
}

STATUSES = ("ran", "unavailable", "skipped", "not_loaded")


@dataclass(frozen=True)
class Attestation:
    """Status of one external tool for this run."""

    tool: str
    status: str  # ran | unavailable | skipped | not_loaded
    reason: str
    impact: str = ""
    checked_at: str = ""

    def as_dict(self) -> dict[str, str]:
        """JSON view."""
        return {
            "tool": self.tool,
            "status": self.status,
            "reason": self.reason,
            "impact": self.impact,
            "checked_at": self.checked_at,
        }


def _now() -> str:
    return dt.datetime.now(dt.UTC).isoformat(timespec="seconds")


def attest(tool: str, status: str, reason: str, *, impact: str = "") -> Attestation:
    """Build one attestation (typed status, honest defaults)."""
    if status not in STATUSES:
        raise ValueError(f"unknown attestation status {status!r} (known: {', '.join(STATUSES)})")
    return Attestation(
        tool=tool,
        status=status,
        reason=reason,
        impact=impact or DEFAULT_TOOLS.get(tool, ""),
        checked_at=_now(),
    )


def environment_attestation(
    tools: dict[str, str] | None = None,
) -> list[Attestation]:
    """Snapshot which expected tools exist on this machine right now."""
    catalog = tools if tools is not None else DEFAULT_TOOLS
    moment = _now()
    out: list[Attestation] = []
    for tool, impact in sorted(catalog.items()):
        found = shutil.which(tool)
        out.append(
            Attestation(
                tool=tool,
                status="ran" if found else "unavailable",
                reason=f"found at {found}" if found else "binary not found on PATH",
                impact="" if found else impact,
                checked_at=moment,
            )
        )
    return out


def build_report(attestations: list[Attestation], *, context: str = "") -> dict[str, Any]:
    """Aggregate attestations into the machine-readable report.

    ``verdict`` is ``degraded`` when any tool is missing — a reader must
    never mistake an incomplete run for a complete one.
    """
    statuses = [a.status for a in attestations]
    verdict = "complete" if statuses and all(s == "ran" for s in statuses) else "degraded"
    return {
        "version": 1,
        "generated_at": _now(),
        "context": context,
        "verdict": verdict,
        "attestations": [a.as_dict() for a in attestations],
        "missing": [a.tool for a in attestations if a.status != "ran"],
    }


def save_report(report: dict[str, Any], path: Path) -> Path:
    """Persist an attestation report as JSON."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return path


def load_report(path: Path) -> dict[str, Any]:
    """Load a report; missing/corrupt → typed error (never fake complete)."""
    from modules.firmstrike.core.errors import ConfigurationError

    if not path.is_file():
        raise ConfigurationError(f"attestation report not found: {path}")
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ConfigurationError(f"attestation report unreadable: {path} ({exc})") from exc
    if not isinstance(payload, dict) or "attestations" not in payload:
        raise ConfigurationError(f"attestation report malformed: {path}")
    return payload
