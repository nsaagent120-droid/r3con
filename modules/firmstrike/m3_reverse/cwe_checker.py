"""cwe_checker guard (M3, Phase 3).

``cwe_checker`` (GHSL, MIT-licensed Rust tool) is optional: when it is
installed its JSON output is parsed into findings; when it is not, the
guard reports ``tool unavailable`` and produces nothing — analysis is
never simulated.
"""

from __future__ import annotations

import contextlib
import json
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from modules.firmstrike.core.tools import ToolsWrapper

_TIMEOUT = 600


@dataclass
class CweFinding:
    """One cwe_checker result."""

    cwe: str
    description: str
    address: str = ""
    severity: str = "medium"

    def as_dict(self) -> dict[str, str]:
        """JSON-friendly view."""
        return {
            "cwe": self.cwe,
            "description": self.description,
            "address": self.address,
            "severity": self.severity,
        }


@dataclass
class CweCheckResult:
    """Outcome of the cwe_checker guard (honest when unavailable)."""

    available: bool
    method: str = "unavailable"
    findings: list[CweFinding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def parse_cwe_json(payload: object) -> list[CweFinding]:
    """Parse cwe_checker ``--json`` output into findings."""
    findings: list[CweFinding] = []
    entries: list[object] = []
    if isinstance(payload, list):
        entries = payload
    elif isinstance(payload, dict):
        raw = payload.get("results") or payload.get("findings") or []
        if isinstance(raw, list):
            entries = raw
    for item in entries:
        if not isinstance(item, dict):
            continue
        cwe = str(item.get("cwe") or item.get("cwe_id") or "CWE-?")
        description = str(item.get("description") or item.get("message") or "")
        address = str(item.get("address") or item.get("location") or "")
        severity = str(item.get("severity") or "medium").lower()
        if severity not in {"critical", "high", "medium", "low", "info"}:
            severity = "medium"
        findings.append(
            CweFinding(
                cwe=cwe,
                description=description[:500],
                address=address,
                severity=severity,
            )
        )
    return findings


def run_cwe_checker(binary: Path, *, wrapper: ToolsWrapper | None = None) -> CweCheckResult:
    """Run cwe_checker on ``binary`` or report its unavailability."""
    tool = shutil.which("cwe_checker")
    if tool is None:
        return CweCheckResult(
            available=False,
            notes=["tool unavailable: cwe_checker not installed"],
        )

    args = [tool, "--json", str(binary)]
    if wrapper is not None:
        # the registry has no arg template for cwe_checker yet — plain argv
        with contextlib.suppress(Exception):
            args = wrapper.build_args("cwe_checker", "analyze", binary=str(binary))
    try:
        completed = subprocess.run(  # fixed argv list, no shell
            args, check=False, capture_output=True, timeout=_TIMEOUT
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return CweCheckResult(available=True, notes=[f"cwe_checker failed to run: {exc}"])
    if completed.returncode != 0:
        stderr = completed.stderr.decode("utf-8", errors="replace")[:400]
        return CweCheckResult(
            available=True,
            notes=[f"cwe_checker exit {completed.returncode}: {stderr}"],
        )
    try:
        payload = json.loads(completed.stdout.decode("utf-8", errors="replace"))
    except json.JSONDecodeError as exc:
        return CweCheckResult(available=True, notes=[f"cwe_checker output not JSON: {exc}"])
    return CweCheckResult(available=True, method="cwe_checker", findings=parse_cwe_json(payload))
