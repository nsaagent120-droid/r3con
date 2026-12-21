"""Bare-metal target detection (M2, Phase 2).

ESP32 detection via image magic (0xE9) and identity strings; ``FirmLens``
(licence UNKNOWN — never integrated before verification) is invoked only if
explicitly installed, otherwise the strings fallback runs.
"""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

ESP32_IMAGE_MAGIC = 0xE9


@dataclass
class BaremetalInfo:
    """What we could determine about a bare-metal image."""

    family: str | None = None  # "esp32" | None
    method: str = "strings"
    hints: list[str] = field(default_factory=list)
    tool_status: str = "fallback"


def detect(path: Path) -> BaremetalInfo:
    """Detect the bare-metal family of ``path`` (offline, deterministic)."""
    data = path.read_bytes()[:1_000_000]
    info = BaremetalInfo()

    if data and data[0] == ESP32_IMAGE_MAGIC:
        info.family = "esp32"
        info.method = "image-magic"
        info.hints.append("first byte 0xE9 (ESP32/ESP8266 image format)")

    text = data.decode("latin-1")
    for needle, hint in (
        ("ESP32", "identity string ESP32"),
        ("esp-idf", "esp-idf toolchain marker"),
        ("esptool", "esptool marker"),
        (" Xtensa", "Xtensa CPU string"),
    ):
        if needle in text:
            info.hints.append(hint)
            if info.family is None:
                info.family = "esp32"

    if info.family is None:
        info.hints.append("no bare-metal family markers found")
        return info

    # Optional FirmLens integration — only when the operator installed it.
    if shutil.which("firmlens") is not None:
        completed = subprocess.run(  # fixed argv list, no shell
            ["firmlens", str(path)], check=False, capture_output=True, timeout=600
        )
        if completed.returncode == 0:
            info.tool_status = "firmlens"
            output = completed.stdout.decode("utf-8", errors="replace")
            info.hints.extend([line for line in output.splitlines() if line.strip()][:20])
    else:
        info.tool_status = "strings-fallback"
        info.hints.append("FirmLens not installed — strings fallback used")
    return info
