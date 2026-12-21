"""Shared finding structure produced by analysis modules (Phase 2+)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

SEVERITIES = ("critical", "high", "medium", "low", "info")


@dataclass(frozen=True)
class FindingDraft:
    """A finding produced by a module before it is persisted as a row.

    ``cwe`` uses the CWE id (e.g. ``CWE-798``); ``secret_id`` links the
    finding to a redactable secret (AIAL redaction uses it).
    """

    title: str
    kind: str
    severity: str
    module: str
    description: str = ""
    details: dict[str, Any] = field(default_factory=dict)
    cwe: str | None = None
    secret_id: str | None = None
    evidence_path: str | None = None

    def __post_init__(self) -> None:
        """Reject unknown severities at creation time (fail fast)."""
        if self.severity not in SEVERITIES:
            raise ValueError(f"invalid severity {self.severity!r} (expected {SEVERITIES})")
