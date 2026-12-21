"""Emulation readiness assessment (M4) — honest tool gating, offline.

Given an ELF, decide whether this machine can emulate it: architecture,
PIE/static facts, the qemu-user binary that would be required and
whether it is actually installed. No emulation is started here — this
is the fail-closed plan step (``ready`` / ``blocked`` with the exact
missing binary).
"""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

from modules.firmstrike.core.errors import ConfigurationError

# machine → qemu-user binary (mirrors firmstrike.tools.yaml)
QEMU_USER: dict[str, str] = {
    "ARM": "qemu-arm-static",
    "AARCH64": "qemu-aarch64-static",
    "MIPS": "qemu-mips-static",
    "MIPS64": "qemu-mips64-static",
    "PPC": "qemu-ppc-static",
    "PPC64": "qemu-ppc64-static",
    "RISCV": "qemu-riscv64-static",
    "RISCV64": "qemu-riscv64-static",
}
_NATIVE = {"X86", "X86_64"}


def decide(machine: str, qemu_available: bool) -> tuple[str, str, str]:
    """Pure decision: (status, reason, qemu_binary|'')."""
    if machine in _NATIVE:
        return "ready", f"native architecture {machine}", ""
    qemu = QEMU_USER.get(machine, "")
    if not qemu:
        return (
            "blocked",
            f"no qemu-user mapping for machine {machine!r} — emulation "
            "unsupported (honest refusal)",
            "",
        )
    if qemu_available:
        return "ready", f"{qemu} available", qemu
    return (
        "blocked",
        f"{qemu} not installed on PATH — emulation cannot run here "
        "(install via scripts/install_tools.sh)",
        qemu,
    )


def assess(binary: Path) -> dict[str, Any]:
    """Assess emulation readiness for one ELF; honest for non-ELFs."""
    if not binary.is_file():
        raise ConfigurationError(f"binary not found: {binary}")
    try:
        import lief

        parsed = lief.parse(str(binary))
    except Exception as exc:  # lief raises on garbage
        parsed = None
        parse_error = str(exc)
    else:
        parse_error = ""
    import lief as _lief

    if parsed is None or not isinstance(parsed, _lief.ELF.Binary):
        return {
            "version": 1,
            "binary": str(binary),
            "status": "unsupported",
            "reason": f"not a parsable ELF ({parse_error or 'not an ELF binary'})",
            "arch": "",
            "qemu_binary": "",
            "emulation_command": [],
            "emulated": False,  # honest: nothing was ever started
        }
    machine = str(parsed.header.machine_type).split(".")[-1]
    qemu_name = QEMU_USER.get(machine, "")
    qemu_available = bool(qemu_name) and shutil.which(qemu_name) is not None
    status, reason, _ = decide(machine, qemu_available)
    interpreter = getattr(parsed, "interpreter", "") or ""
    is_static = not bool(interpreter)
    pie = str(parsed.header.file_type).endswith("DYN")
    identity = str(getattr(parsed.header, "identity_class", ""))
    bits = 64 if "64" in identity else 32
    command: list[str] = []
    if status == "ready":
        command = ([qemu_name] if qemu_name else []) + [str(binary)]
    return {
        "version": 1,
        "binary": str(binary),
        "status": status,
        "reason": reason,
        "arch": machine,
        "bits": bits,
        "pie": pie,
        "static": is_static,
        "entry": hex(int(parsed.entrypoint)),
        "qemu_binary": qemu_name,
        "emulation_command": command,
        "emulated": False,  # this command never starts an emulator
    }
