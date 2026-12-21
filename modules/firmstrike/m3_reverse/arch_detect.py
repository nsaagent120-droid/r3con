"""Architecture detection for firmware binaries (M3, Phase 3).

Primary engine: ``lief`` (Apache-2.0, linked). Fallback: a pure-Python
ELF ``e_machine``/EI_CLASS/EI_DATA reader — honest ``unknown`` when the
input is not an ELF at all.
"""

from __future__ import annotations

import shutil
import struct
from dataclasses import dataclass, field
from pathlib import Path

# ELF e_machine values we care about (little- and big-endian covered by
# the header's own EI_DATA byte before this table is consulted).
_ELF_MACHINES: dict[int, str] = {
    0x03: "x86",
    0x3E: "x86_64",
    0x28: "arm",
    0xB7: "aarch64",
    0x08: "mips",
    0x14: "ppc",
    0x15: "ppc64",
    0x2B: "sparc",
    0xF3: "riscv",
}


@dataclass
class ArchInfo:
    """Detected architecture of one binary (honest when unknown)."""

    path: str
    arch: str = "unknown"
    bits: int = 0
    endianness: str = "unknown"  # "little" | "big" | "unknown"
    os_abi: str = "unknown"
    method: str = "none"  # "lief" | "elf-header" | "none"
    notes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, object]:
        """JSON-friendly view (reports / CLI)."""
        return {
            "path": self.path,
            "arch": self.arch,
            "bits": self.bits,
            "endianness": self.endianness,
            "os_abi": self.os_abi,
            "method": self.method,
            "notes": list(self.notes),
        }


def _elf_header_fallback(path: Path) -> ArchInfo | None:
    """Pure-Python ELF identification (used when lief is unavailable)."""
    try:
        header = path.read_bytes()[:64]
    except OSError:
        return None
    if len(header) < 20 or header[:4] != b"\x7fELF":
        return None
    ei_class = header[4]  # 1=32-bit, 2=64-bit
    ei_data = header[5]  # 1=LE, 2=BE
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        return None
    endian = "<" if ei_data == 1 else ">"
    machine = struct.unpack(endian + "H", header[18:20])[0]
    return ArchInfo(
        path=str(path),
        arch=_ELF_MACHINES.get(machine, f"machine-0x{machine:04x}"),
        bits=32 if ei_class == 1 else 64,
        endianness="little" if ei_data == 1 else "big",
        os_abi="unknown",
        method="elf-header",
        notes=["identified from ELF header (lief not used)"],
    )


def detect_arch(path: Path, *, use_lief: bool = True) -> ArchInfo:
    """Detect the architecture of ``path`` (never guesses)."""
    if use_lief:
        try:
            import lief
        except ImportError:  # pragma: no cover - optional extra
            lief = None  # type: ignore[assignment]
        if lief is not None:
            try:
                parsed: object = lief.parse(str(path))
            except Exception:  # lief raises on malformed input
                parsed = None
            if isinstance(parsed, lief.ELF.Binary):
                header = parsed.header
                # enums print like "ARCH.X86_64" / "CLASS.ELF64" / "ELF_DATA.LSB"
                arch = str(header.machine_type).split(".")[-1].lower()
                if arch == "none":
                    # lief saw a malformed header — the pure reader is more honest
                    fallback = _elf_header_fallback(path)
                    if fallback is not None:
                        return fallback
                bits = 64 if "64" in str(header.identity_class) else 32
                identity_data = str(header.identity_data)
                if identity_data.endswith("LSB"):
                    endianness = "little"
                elif identity_data.endswith("MSB"):
                    endianness = "big"
                else:
                    endianness = "unknown"
                return ArchInfo(
                    path=str(path),
                    arch=arch,
                    bits=bits,
                    endianness=endianness,
                    os_abi=str(header.identity_os_abi),
                    method="lief",
                )
            if parsed is not None:
                # Non-ELF formats lief understands (PE/Mach-O) — report honestly
                return ArchInfo(
                    path=str(path),
                    arch=type(parsed).__name__,
                    method="lief",
                    notes=["non-ELF container recognised by lief"],
                )

    fallback = _elf_header_fallback(path)
    if fallback is not None:
        return fallback
    return ArchInfo(
        path=str(path),
        method="none",
        notes=["not an ELF binary — architecture unknown"],
    )


def detect_arch_tree(root: Path, *, limit: int = 50) -> list[ArchInfo]:
    """Detect architectures for every ELF-shaped file under ``root``."""
    results: list[ArchInfo] = []
    for path in sorted(root.rglob("*")):
        if len(results) >= limit:
            break
        if not path.is_file():
            continue
        try:
            magic = path.read_bytes()[:4]
        except OSError:
            continue
        if magic == b"\x7fELF":
            results.append(detect_arch(path))
    return results


def which_tools() -> dict[str, bool]:
    """Report which optional RE tools are installed (honest inventory)."""
    return {
        name: shutil.which(name) is not None
        for name in ("analyzeHeadless", "ghidra", "cwe_checker", "radare2", "r2")
    }
