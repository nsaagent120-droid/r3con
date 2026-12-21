"""Fuzzing campaign planner (M5) — seeds, targets, honest tool gate.

Builds a *plan*: candidate seed inputs (small, text-ish files from the
extracted firmware), ELF targets and the licence-safe fuzzer declared
in ``firmstrike.tools.yaml`` (aflplusplus, Apache-2.0). No fuzzing is
executed — if afl-fuzz is absent the plan says ``blocked`` with the
exact reason (never a fake progress number).
"""

from __future__ import annotations

import shutil
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from modules.firmstrike.core.errors import ConfigurationError

_MAX_SEEDS = 100
_MAX_TARGETS = 10
_SEED_MAX_BYTES = 4096
FUZZER = "afl-fuzz"  # aflplusplus, Apache-2.0 (firmstrike.tools.yaml)


def build_fuzz_plan(firmware: Path) -> dict[str, Any]:
    """Offline fuzzing plan for ``firmware`` — planning only."""
    if not firmware.is_file():
        raise ConfigurationError(f"firmware not found: {firmware}")
    from modules.firmstrike.m2_static import extract

    work = firmware.parent / "fuzz-work"
    extract.extract(firmware, work)
    seeds: list[str] = []
    targets: list[str] = []
    for path in sorted(work.rglob("*"), key=lambda p: len(str(p))):
        if not path.is_file():
            continue
        try:
            head = path.read_bytes()[:512]
        except OSError:
            continue
        if head[:4] == b"\x7fELF":
            if len(targets) < _MAX_TARGETS:
                targets.append(str(path.relative_to(work)))
            continue
        if len(head) <= _SEED_MAX_BYTES and b"\x00" not in head and len(seeds) < _MAX_SEEDS:
            seeds.append(str(path.relative_to(work)))
    available = shutil.which(FUZZER) is not None
    if not available:
        status, reason = (
            "blocked",
            f"{FUZZER} not installed on PATH — plan only, no fuzzing executed",
        )
    elif not seeds:
        status, reason = "blocked", "no seed candidates found in the firmware"
    else:
        status, reason = "ready", f"{len(seeds)} seeds, {len(targets)} ELF target(s)"
    return {
        "version": 1,
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "firmware": str(firmware),
        "tool": FUZZER,
        "tool_available": available,
        "status": status,
        "reason": reason,
        "seeds": {"count": len(seeds), "sample": seeds[:10]},
        "targets": targets,
        "executed": False,
        "note": "planning only — this command never starts a fuzzing campaign",
    }
