"""Triage — first-look classification of a firmware image (M2, Phase 2).

Runs ``file``, ``strings`` and ``binwalk -E`` through the ToolsWrapper when
they are installed, with deterministic pure-Python fallbacks so the pipeline
works fully offline. Every method actually used is recorded in the report.
"""

from __future__ import annotations

import hashlib
import math
import re
import shutil
import subprocess
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

MIN_STRING_LEN = 8

# magic -> kind
_MAGICS: list[tuple[bytes, str]] = [
    (b"\x7fELF", "elf"),
    (b"\x1f\x8b", "gzip"),
    (b"PK\x03\x04", "zip"),
    (b"070701", "cpio-newc"),
    (b"070702", "cpio-crc"),
    (b"\x19\x85", "jffs2-be"),
    (b"\x85\x19", "jffs2-le"),
    (b"UBI#", "ubi"),
    (b"ANDROID!", "android-boot"),
    (b"\x27\x05\x19\x56", "uImage"),
    (b"hsqs", "squashfs"),
    (b"sqsh", "squashfs-be"),
]


@dataclass(frozen=True)
class TriageReport:
    """Structured first-look result for one firmware image."""

    path: str
    size: int
    sha256: str
    kind: str
    entropy: float
    entropy_blocks: list[float]
    strings: list[str]
    methods: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def sha256_bytes(data: bytes) -> str:
    """Return the SHA-256 hex digest of ``data``."""
    return hashlib.sha256(data).hexdigest()


def detect_kind(data: bytes) -> str:
    """Identify the container format from magic bytes (pure, offline)."""
    for magic, kind in _MAGICS:
        if magic in data[:512]:
            return kind
    if len(data) > 0x43 and data[0x43:0x45] in (b"hsqs", b"sqsh"):
        return "squashfs"
    return "unknown"


def shannon_entropy(data: bytes) -> float:
    """Return the Shannon entropy of ``data`` in bits/byte (0..8)."""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((n / length) * math.log2(n / length) for n in counts.values())


def entropy_blocks(data: bytes, block_size: int = 256) -> list[float]:
    """Return per-block entropy (compressed/encrypted areas spike to ~8)."""
    if not data:
        return [0.0]
    return [shannon_entropy(data[i : i + block_size]) for i in range(0, len(data), block_size)][
        :512
    ]


def _pure_strings(data: bytes, limit: int) -> list[str]:
    pattern = re.compile(rb"[\x20-\x7e]{%d,}" % MIN_STRING_LEN)
    return [m.group().decode("ascii") for m in pattern.finditer(data)][:limit]


def _hexdump(data: bytes, length: int = 512) -> str:
    """Pure ``hexdump -C``-style preview of the first ``length`` bytes."""
    lines: list[str] = []
    chunk = data[:length]
    for offset in range(0, len(chunk), 16):
        row = chunk[offset : offset + 16]
        hex_part = " ".join(f"{b:02x}" for b in row).ljust(47)
        text = "".join(chr(b) if 0x20 <= b < 0x7F else "." for b in row)
        lines.append(f"{offset:08x}  {hex_part}  |{text}|")
    return "\n".join(lines)


def _tool_strings(path: Path) -> list[str] | None:
    if shutil.which("strings") is None:
        return None
    completed = subprocess.run(  # fixed argv list, no shell
        ["strings", "-n", str(MIN_STRING_LEN), str(path)],
        check=False,
        capture_output=True,
        timeout=120,
    )
    if completed.returncode != 0:
        return None
    return completed.stdout.decode("utf-8", errors="replace").splitlines()


def triage(path: Path, *, max_strings: int = 500, max_hexdump: int = 512) -> TriageReport:
    """Classify ``path``: hash, format, entropy, strings, hexdump preview."""
    data = path.read_bytes()
    methods = ["sha256(python)", "magic(python)", "entropy(python)"]
    notes: list[str] = []

    strings = _tool_strings(path)
    if strings is not None:
        methods.append("strings(binutils)")
    else:
        strings = _pure_strings(data, max_strings)
        methods.append("strings(python-fallback)")
    strings = strings[:max_strings]

    # ``file`` is optional; the magic table is authoritative offline.
    if shutil.which("file") is not None:
        completed = subprocess.run(  # fixed argv list, no shell
            ["file", "-b", str(path)], check=False, capture_output=True, timeout=60
        )
        if completed.returncode == 0:
            methods.append("file(usr-bin)")
            notes.append(completed.stdout.decode("utf-8", errors="replace").strip())

    return TriageReport(
        path=str(path),
        size=len(data),
        sha256=sha256_bytes(data),
        kind=detect_kind(data),
        entropy=round(shannon_entropy(data), 4),
        entropy_blocks=[round(e, 4) for e in entropy_blocks(data)],
        strings=strings,
        methods=methods,
        notes=notes,
    )


def hexdump_preview(path: Path, length: int = 512) -> str:
    """Return a hexdump preview (uses ``hexdump``/``xxd`` if installed)."""
    for binary, argv in (
        ("hexdump", ["hexdump", "-C", "-n", str(length)]),
        ("xxd", ["xxd", "-l", str(length)]),
    ):
        if shutil.which(binary) is not None:
            completed = subprocess.run(  # fixed argv list, no shell
                [*argv, str(path)], check=False, capture_output=True, timeout=60
            )
            if completed.returncode == 0:
                return completed.stdout.decode("utf-8", errors="replace")
    return _hexdump(path.read_bytes(), length)
