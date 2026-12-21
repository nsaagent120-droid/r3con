"""Image intake, hashing and double-read verification (M1).

Acquisition without hardware is *ingest*: an operator brings a dump,
this module classifies it, hashes it, optionally compares it against a
second read (the flashrom double-read anti-brick rule) and records a
chain-of-custody JSON. It never claims a device was read — the source
is what the operator declares.
"""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from modules.firmstrike.core.errors import ConfigurationError

# (magic, offset, format name)
_MAGICS: tuple[tuple[bytes, int, str], ...] = (
    (b"\x7fELF", 0, "elf"),
    (b"\x1f\x8b", 0, "gzip"),
    (b"BZh", 0, "bzip2"),
    (b"\xfd7zXZ\x00", 0, "xz"),
    (b"\x28\xb5\x2f\xfd", 0, "zstd"),
    (b"hsqs", 0, "squashfs"),
    (b"070701", 0, "cpio-newc"),
    (b"070702", 0, "cpio-crc"),
    (b"070707", 0, "cpio-legacy"),
    (b"PK\x03\x04", 0, "zip"),
    (b"UBI#", 0, "ubifs"),
    (b"\x85\x19", 0, "jffs2-le"),
    (b"\x19\x85", 0, "jffs2-be"),
    (b"\xd0\x0d\xfe\xed", 0, "dtb-be"),
    (b"\xed\xfe\x0d\xd0", 0, "dtb-le"),
    (b"ustar", 257, "tar"),
)


def classify_image(path: Path) -> str:
    """Magic-byte format detection; ``raw/unknown`` when nothing matches."""
    if not path.is_file():
        raise ConfigurationError(f"image not found: {path}")
    with path.open("rb") as handle:
        head = handle.read(512)
    for magic, offset, name in _MAGICS:
        if head[offset : offset + len(magic)] == magic:
            return name
    return "raw/unknown"


def hash_image(path: Path) -> dict[str, Any]:
    """sha256/sha1/md5 + size of the image (streamed, large-file safe)."""
    if not path.is_file():
        raise ConfigurationError(f"image not found: {path}")
    sha256 = hashlib.sha256()
    # sha1/md5: legacy *cross-check* of dumps only — never for security
    # decisions (bandit B324 documented via usedforsecurity=False).
    sha1 = hashlib.sha1(usedforsecurity=False)
    md5 = hashlib.md5(usedforsecurity=False)
    size = 0
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            sha256.update(chunk)
            sha1.update(chunk)
            md5.update(chunk)
            size += len(chunk)
    return {
        "sha256": sha256.hexdigest(),
        "sha1": sha1.hexdigest(),
        "md5": md5.hexdigest(),
        "size": size,
    }


def compare_reads(first: Path, second: Path) -> tuple[bool, str]:
    """Double-read rule: identical sha256 or an explicit mismatch."""
    a = hash_image(first)
    b = hash_image(second)
    if a["sha256"] == b["sha256"]:
        return True, f"identical sha256 ({a['sha256'][:16]}…)"
    return (
        False,
        f"sha256 mismatch: {a['sha256'][:16]}… != {b['sha256'][:16]}… "
        f"(sizes {a['size']} vs {b['size']})",
    )


def intake_record(
    image: Path,
    *,
    second: Path | None = None,
    device: str = "",
    source: str = "",
) -> dict[str, Any]:
    """Chain-of-custody record for one intake (never claims a live read)."""
    if not image.is_file():
        raise ConfigurationError(f"image not found: {image}")
    record: dict[str, Any] = {
        "version": 1,
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "device": device or "unspecified",
        "source": source or "operator-supplied file",
        "file": {"path": str(image), "format": classify_image(image), **hash_image(image)},
        "double_read": "not_performed",
    }
    if second is not None:
        identical, detail = compare_reads(image, second)
        record["second_read"] = {
            "path": str(second),
            "format": classify_image(second),
            **hash_image(second),
        }
        record["double_read"] = "match" if identical else "mismatch"
        record["double_read_detail"] = detail
        if not identical:
            record["warning"] = (
                "DOUBLE-READ MISMATCH — do not trust this dump; re-read "
                "the device before any analysis"
            )
    return record


def save_record(record: dict[str, Any], out_path: Path) -> Path:
    import json

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    return out_path
