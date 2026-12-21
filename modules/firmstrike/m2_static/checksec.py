"""Binary protections check (M2, Phase 2).

Uses ``checksec.sh`` when installed (BSD licence, subprocess); otherwise
falls back to a ``lief``-based analysis (Apache-2.0, linked) that reports
CANARY / NX / PIE / RELRO / FORTIFY — the same five fields checksec shows.
"""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from modules.firmstrike.core.tools import ToolsWrapper


@dataclass(frozen=True)
class Protections:
    """Protection flags for one binary (None = not assessable)."""

    path: str
    canary: bool | None
    nx: bool | None
    pie: bool | None
    relro: bool | None
    fortify: bool | None
    method: str

    def as_dict(self) -> dict[str, bool | str | None]:
        """Return a JSON-serialisable view of the protections."""
        return {
            "path": self.path,
            "canary": self.canary,
            "nx": self.nx,
            "pie": self.pie,
            "relro": self.relro,
            "fortify": self.fortify,
            "method": self.method,
        }


def _parse_checksec_output(output: str, path: Path) -> Protections | None:
    """Parse checksec.sh column output (or its ``--file`` single-line form)."""
    lowered = output.lower()
    if "file:" not in lowered and "canary" not in lowered:
        return None

    # checksec prints "Full RELRO", "Partial RELRO", "No RELRO", "Canary found",
    # "NX enabled", "PIE enabled", "No canary found"…
    canary = None
    if "canary found" in lowered:
        canary = True
    elif "no canary" in lowered:
        canary = False
    nx = None
    if "nx enabled" in lowered:
        nx = True
    elif "nx disabled" in lowered:
        nx = False
    pie = None
    if "pie enabled" in lowered:
        pie = True
    elif "no pie" in lowered or "not a pie" in lowered:
        pie = False
    relro = None
    if "full relro" in lowered or "partial relro" in lowered:
        relro = True
    elif "no relro" in lowered:
        relro = False
    fortify = None
    if "fortify" in lowered:
        fortify = "yes" in lowered or "enabled" in lowered
    return Protections(
        path=str(path),
        canary=canary,
        nx=nx,
        pie=pie,
        relro=relro,
        fortify=fortify,
        method="checksec.sh",
    )


def _lief_protections(path: Path) -> Protections | None:
    try:
        import lief
    except ImportError:  # pragma: no cover - lief is an optional extra
        return None
    try:
        parsed: object = lief.parse(str(path))
    except Exception:  # lief raises on non-ELF input
        return None
    if not isinstance(parsed, lief.ELF.Binary):
        return None  # only ELF binaries are in scope for checksec-style output
    binary = parsed

    imported = {str(symbol.name) for symbol in binary.imported_symbols}
    segment_types = [str(segment.type) for segment in binary.segments]

    canary = "__stack_chk_fail" in imported
    fortify = any(name.endswith("_chk") for name in imported)

    nx: bool | None = True
    for segment in binary.segments:
        if "GNU_STACK" in str(segment.type):
            nx = not (int(segment.flags) & 1)
            break

    # ET_DYN (+ optional INTERP) identifies position-independent code
    pie = str(binary.header.file_type).endswith("DYN")
    relro = "TYPE.GNU_RELRO" in segment_types  # partial RELRO counts as present

    return Protections(
        path=str(path),
        canary=canary,
        nx=nx,
        pie=pie,
        relro=relro,
        fortify=fortify,
        method="lief",
    )


def checksec(path: Path, *, wrapper: ToolsWrapper | None = None) -> Protections:
    """Return the protection flags for ``path`` (checksec.sh or lief)."""
    if wrapper is not None and wrapper.is_available("checksec"):
        try:
            args = wrapper.build_args("checksec", "file", binary=str(path))
        except Exception:
            args = [f"--file={path}"]
        completed = wrapper.run("checksec", args, timeout=60)
        if completed.returncode == 0:
            parsed = _parse_checksec_output(
                completed.stdout.decode("utf-8", errors="replace"), path
            )
            if parsed is not None:
                return parsed
    if shutil.which("checksec") is not None:
        completed = subprocess.run(  # fixed argv list, no shell
            ["checksec", f"--file={path}"], check=False, capture_output=True, timeout=60
        )
        if completed.returncode == 0:
            parsed = _parse_checksec_output(
                completed.stdout.decode("utf-8", errors="replace"), path
            )
            if parsed is not None:
                return parsed
    fallback = _lief_protections(path)
    if fallback is not None:
        return fallback
    return Protections(
        path=str(path),
        canary=None,
        nx=None,
        pie=None,
        relro=None,
        fortify=None,
        method="unavailable",
    )
