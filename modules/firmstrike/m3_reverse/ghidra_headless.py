"""Ghidra headless wrapper (M3, Phase 3).

Runs ``analyzeHeadless`` with a fixed argv (no shell) when the operator
has installed Ghidra; otherwise reports ``tool unavailable`` — analysis is
never faked. Results are parsed from Ghidra's exported JSON when present.
"""

from __future__ import annotations

import contextlib
import json
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from modules.firmstrike.core.errors import ToolNotFoundError
from modules.firmstrike.core.tools import ToolsWrapper

_TIMEOUT = 900


@dataclass
class GhidraResult:
    """Outcome of one headless analysis run (or its honest absence)."""

    available: bool
    method: str = "unavailable"
    functions: list[str] = field(default_factory=list)
    imports: list[str] = field(default_factory=list)
    decompiled: dict[str, str] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, object]:
        """JSON-friendly view."""
        return {
            "available": self.available,
            "method": self.method,
            "functions": list(self.functions),
            "imports": list(self.imports),
            "notes": list(self.notes),
        }


def _parse_ghidra_json(payload: object) -> GhidraResult:
    """Parse the JSON a Ghidra post-script exports (functions/imports)."""
    result = GhidraResult(available=True, method="analyzeHeadless")
    if not isinstance(payload, dict):
        result.notes.append("unexpected ghidra JSON shape")
        return result
    functions = payload.get("functions")
    if isinstance(functions, list):
        result.functions = [str(item) for item in functions][:5000]
    imports = payload.get("imports")
    if isinstance(imports, list):
        result.imports = [str(item) for item in imports][:5000]
    decompiled = payload.get("decompiled")
    if isinstance(decompiled, dict):
        result.decompiled = {str(k): str(v)[:4000] for k, v in decompiled.items()}
    return result


def run_headless(
    firmware: Path,
    work_dir: Path,
    *,
    wrapper: ToolsWrapper | None = None,
    script_json: Path | None = None,
) -> GhidraResult:
    """Run Ghidra headless on ``firmware`` or report its unavailability.

    ``script_json`` is the path where the (operator-supplied) Ghidra post
    script is expected to write its JSON export. When Ghidra is missing the
    function returns ``available=False`` with a ``tool unavailable`` note —
    callers must not treat that as an analysis result.
    """
    binary = shutil.which("analyzeHeadless")
    if binary is None:
        binary = shutil.which("ghidra")
    if binary is None:
        return GhidraResult(
            available=False,
            notes=["tool unavailable: analyzeHeadless (Ghidra) not installed"],
        )

    work_dir.mkdir(parents=True, exist_ok=True)
    project_dir = work_dir / "ghidra-project"
    project_dir.mkdir(parents=True, exist_ok=True)
    args = [
        binary,
        str(project_dir),
        "firmstrike",
        "-import",
        str(firmware),
        "-deleteProject",
        "-postScript",
        str(script_json) if script_json is not None else "ExportJSON.java",
    ]
    if wrapper is not None:
        # registry template when the operator configured one; plain argv otherwise
        with contextlib.suppress(Exception):
            args = wrapper.build_args(
                "ghidra",
                "analyze",
                project_dir=str(project_dir),
                project_name="firmstrike",
                binary=str(firmware),
                script=str(script_json) if script_json is not None else "ExportJSON.java",
            )
    try:
        completed = subprocess.run(  # fixed argv list, no shell
            args, check=False, capture_output=True, timeout=_TIMEOUT
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return GhidraResult(
            available=True,
            method="analyzeHeadless",
            notes=[f"analyzeHeadless failed to run: {exc}"],
        )

    if completed.returncode != 0:
        stderr = completed.stderr.decode("utf-8", errors="replace")[:500]
        return GhidraResult(
            available=True,
            method="analyzeHeadless",
            notes=[f"analyzeHeadless exit {completed.returncode}: {stderr}"],
        )

    if script_json is not None and script_json.is_file():
        try:
            payload = json.loads(script_json.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return GhidraResult(
                available=True,
                method="analyzeHeadless",
                notes=[f"ghidra JSON unreadable: {exc}"],
            )
        return _parse_ghidra_json(payload)

    return GhidraResult(
        available=True,
        method="analyzeHeadless",
        notes=["analyzeHeadless completed but no JSON export was provided"],
    )


def require_headless() -> str:
    """Return the analyzeHeadless path or raise a typed availability error."""
    binary = shutil.which("analyzeHeadless") or shutil.which("ghidra")
    if binary is None:
        raise ToolNotFoundError(
            "analyzeHeadless", hint="install Ghidra and expose analyzeHeadless in PATH"
        )
    return binary
