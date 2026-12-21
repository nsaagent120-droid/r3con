"""Extraction — signature scan + recursive unpacking (M2, Phase 2).

Strategy (in order of preference):

1. ``binwalk -e`` when installed (ToolsWrapper),
2. native Python unpackers for cpio (newc) and gzip — always offline,
3. SquashFS: superblock validation in pure Python + ``unsquashfs`` when
   installed (the superblock ``bytes_used`` at offset 40 lets us detect
   corruption vs. offset-reconstruction errors without mounting),
4. manual offset extraction (``dd``-style slice) for unknown signatures —
   the prompt's fallback for undetected layouts.
"""

from __future__ import annotations

import gzip
import io
import shutil
import struct
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from modules.firmstrike.core.tools import ToolsWrapper

SIGNATURES: list[tuple[bytes, str, int]] = [
    # magic, kind, offset-within-structure (0 = absolute start)
    (b"\x1f\x8b", "gzip", 0),
    (b"070701", "cpio-newc", 0),
    (b"070702", "cpio-crc", 0),
    (b"PK\x03\x04", "zip", 0),
    (b"\x7fELF", "elf", 0),
    (b"UBI#", "ubi", 0),
    (b"\x19\x85", "jffs2", 0),
]

SQUASHFS_MAGIC_LE = b"hsqs"
SQUASHFS_MAGIC_BE = b"sqsh"


@dataclass(frozen=True)
class SquashfsSuperblock:
    """Parsed SquashFS superblock (magic + bytes_used are the key fields)."""

    magic: str
    bytes_used: int
    block_size: int
    compression: int
    inode_count: int


@dataclass(frozen=True)
class ExtractedFile:
    """One file produced by the extraction."""

    path: str
    offset: int
    kind: str
    size: int


@dataclass
class ExtractionResult:
    """Everything the pipeline needs to know about an extraction run."""

    files: list[ExtractedFile] = field(default_factory=list)
    method: str = "none"
    notes: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def scan_signatures(data: bytes, *, limit: int = 64) -> list[tuple[int, str]]:
    """Return ``[(offset, kind)]`` for known signatures in ``data``."""
    hits: list[tuple[int, str]] = []
    for magic, kind, _ in SIGNATURES:
        start = 0
        while len(hits) < limit:
            index = data.find(magic, start)
            if index < 0:
                break
            hits.append((index, kind))
            start = index + 1
    # SquashFS: superblock magic sits at offset 0x43 within the superblock,
    # so the superblock itself usually starts at 0 (image head).
    window = data[:0x2000]
    for magic in (SQUASHFS_MAGIC_LE, SQUASHFS_MAGIC_BE):
        pos = window.find(magic)
        if pos >= 0:
            sb_start = pos - 0x43 if pos >= 0x43 else 0
            hits.append((sb_start, "squashfs"))
            break
    return sorted(set(hits))[:limit]


def validate_squashfs_superblock(data: bytes) -> SquashfsSuperblock | None:
    """Parse/validate a SquashFS superblock: magic ``hsqs`` (LE), bytes_used u64@40.

    Returns ``None`` when the magic is absent. A ``bytes_used`` larger than
    the image indicates corruption (vs. an offset error where structures are
    consistent but shifted).
    """
    if len(data) < 96:
        return None
    if data[0:4] == SQUASHFS_MAGIC_LE:
        (bytes_used,) = struct.unpack_from("<Q", data, 40)
        (block_size,) = struct.unpack_from("<I", data, 12)
        (inode_count,) = struct.unpack_from("<I", data, 4)
        (compression,) = struct.unpack_from("<H", data, 20)
        return SquashfsSuperblock(
            magic="hsqs",
            bytes_used=bytes_used,
            block_size=block_size,
            compression=compression,
            inode_count=inode_count,
        )
    if data[0:4] == SQUASHFS_MAGIC_BE:
        (bytes_used,) = struct.unpack_from(">Q", data, 40)
        (block_size,) = struct.unpack_from(">I", data, 12)
        (inode_count,) = struct.unpack_from(">I", data, 4)
        (compression,) = struct.unpack_from(">H", data, 20)
        return SquashfsSuperblock(
            magic="sqsh",
            bytes_used=bytes_used,
            block_size=block_size,
            compression=compression,
            inode_count=inode_count,
        )
    return None


def _safe_member_path(out_dir: Path, name: str) -> Path | None:
    """Resolve an archive member inside ``out_dir`` (zip-slip guard).

    Rejects absolute paths, drive letters, ``..`` components and any
    path that would resolve outside the extraction root — a malicious
    firmware must never write outside its work directory.
    """
    if not name or name.startswith("/") or name.startswith("\\"):
        return None
    if len(name) > 1 and name[1] == ":":
        return None
    normalized = name.replace("\\", "/")
    if any(part in {"..", ""} for part in normalized.split("/")):
        return None
    root = out_dir.resolve()
    target = (out_dir / normalized).resolve()
    try:
        target.relative_to(root)
    except ValueError:
        return None
    return target


def _extract_cpio(
    data: bytes,
    offset: int,
    out_dir: Path,
    *,
    warnings: list[str] | None = None,
) -> list[ExtractedFile]:
    """Native newc/crc CPIO extraction (offline, no external tool)."""
    extracted: list[ExtractedFile] = []
    cursor = offset
    while data[cursor : cursor + 6] in (b"070701", b"070702"):
        header = data[cursor : cursor + 110]
        if len(header) < 110:
            break
        try:
            fields = [int(header[6 + i * 8 : 6 + (i + 1) * 8], 16) for i in range(13)]
        except ValueError:
            break
        # newc fields: [1]=mode [6]=filesize [11]=namesize
        mode, filesize, namesize = fields[1], fields[6], fields[11]
        name_start = cursor + 110
        name = data[name_start : name_start + namesize - 1].decode("utf-8", errors="replace")
        if name == "TRAILER!!!":
            break
        data_start = name_start + namesize
        if data_start % 4:
            data_start += 4 - (data_start % 4)
        payload = data[data_start : data_start + filesize]
        if mode & 0o170000 in (0o040000, 0o100000):  # directory or regular file
            safe = _safe_member_path(out_dir, name)
            if safe is None:
                if warnings is not None:
                    warnings.append(f"cpio: rejected unsafe member path {name!r} (zip-slip guard)")
            elif mode & 0o170000 == 0o040000:
                safe.mkdir(parents=True, exist_ok=True)
            else:
                safe.parent.mkdir(parents=True, exist_ok=True)
                safe.write_bytes(payload)
                extracted.append(
                    ExtractedFile(
                        path=str(safe),
                        offset=data_start,
                        kind="cpio-file",
                        size=len(payload),
                    )
                )
        next_cursor = data_start + filesize
        if next_cursor % 4:
            next_cursor += 4 - (next_cursor % 4)
        if next_cursor <= cursor:
            break
        cursor = next_cursor
    return extracted


def _extract_gzip(data: bytes, offset: int, out_dir: Path) -> list[ExtractedFile]:
    try:
        payload = gzip.decompress(data[offset:])
    except (OSError, EOFError):
        # trailing garbage after the gzip member: decompress what we can
        with gzip.GzipFile(fileobj=io.BytesIO(data[offset:])) as handle:
            payload = handle.read()
    target = out_dir / f"gzip_{offset}.bin"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(payload)
    return [ExtractedFile(path=str(target), offset=offset, kind="gzip-payload", size=len(payload))]


def _try_binwalk(
    firmware: Path, out_dir: Path, wrapper: ToolsWrapper | None
) -> ExtractionResult | None:
    if wrapper is None or not wrapper.is_available("binwalk"):
        return None
    try:
        args = wrapper.build_args("binwalk", "extract", outdir=str(out_dir), firmware=str(firmware))
    except Exception:  # registry entry without extract op — fall back to -e
        args = ["-e", "-C", str(out_dir), str(firmware)]
    completed = wrapper.run("binwalk", args, timeout=900.0)
    if completed.returncode != 0:
        return None
    result = ExtractionResult(method="binwalk")
    for path in sorted(out_dir.rglob("*")):
        if path.is_file():
            result.files.append(
                ExtractedFile(path=str(path), offset=0, kind="binwalk", size=path.stat().st_size)
            )
    return result


def extract(
    firmware: Path,
    out_dir: Path,
    *,
    wrapper: ToolsWrapper | None = None,
    manual_offsets: list[tuple[int, int]] | None = None,
) -> ExtractionResult:
    """Extract ``firmware`` into ``out_dir`` using the best available method."""
    data = firmware.read_bytes()
    out_dir.mkdir(parents=True, exist_ok=True)
    result = ExtractionResult()

    binwalk_result = _try_binwalk(firmware, out_dir, wrapper)
    if binwalk_result is not None and binwalk_result.files:
        return binwalk_result

    hits = scan_signatures(data)
    result.notes.append(f"signatures: {', '.join(f'{k}@{o}' for o, k in hits) or 'none'}")

    kinds_seen: set[str] = set()
    for offset, kind in hits:
        if kind in kinds_seen and kind in {"elf", "zip"}:
            continue
        if kind == "cpio-newc" or kind == "cpio-crc":
            if "cpio" in kinds_seen:
                continue
            files = _extract_cpio(
                data,
                offset,
                out_dir / f"cpio_{offset}",
                warnings=result.warnings,
            )
            result.files.extend(files)
            kinds_seen.add("cpio")
            if result.method == "none":
                result.method = "python-cpio"
        elif kind == "gzip":
            if "gzip" in kinds_seen:
                continue
            try:
                result.files.extend(_extract_gzip(data, offset, out_dir / f"gzip_{offset}"))
                kinds_seen.add("gzip")
                if result.method == "none":
                    result.method = "python-gzip"
            except (OSError, EOFError) as exc:
                result.warnings.append(f"gzip@{offset}: {exc}")
        elif kind == "squashfs":
            sb = validate_squashfs_superblock(data[offset:])
            if sb is None:
                result.warnings.append(f"squashfs@{offset}: invalid superblock")
            elif sb.bytes_used > len(data) - offset:
                result.warnings.append(
                    f"squashfs@{offset}: bytes_used {sb.bytes_used} exceeds image size "
                    "— probable corruption (not an offset error)"
                )
            else:
                result.notes.append(
                    f"squashfs@{offset}: superblock valid (bytes_used={sb.bytes_used}, "
                    f"block_size={sb.block_size}, compression={sb.compression})"
                )
                unsquashfs = shutil.which("unsquashfs")
                if unsquashfs is not None:
                    completed = subprocess.run(  # fixed argv list, no shell
                        [
                            unsquashfs,
                            "-d",
                            str(out_dir / f"squashfs_{offset}"),
                            str(firmware),
                        ],
                        check=False,
                        capture_output=True,
                        timeout=900,
                    )
                    if completed.returncode == 0:
                        for path in (out_dir / f"squashfs_{offset}").rglob("*"):
                            if path.is_file():
                                result.files.append(
                                    ExtractedFile(
                                        path=str(path),
                                        offset=offset,
                                        kind="squashfs-file",
                                        size=path.stat().st_size,
                                    )
                                )
                        result.method = "unsquashfs"
                else:
                    result.warnings.append(
                        f"squashfs@{offset}: superblock validated, extraction requires unsquashfs"
                    )
            kinds_seen.add("squashfs")
        elif kind in {"elf", "zip", "ubi", "jffs2"}:
            target = out_dir / f"{kind}_{offset}.bin"
            target.write_bytes(data[offset:])
            result.files.append(
                ExtractedFile(
                    path=str(target), offset=offset, kind=f"raw-{kind}", size=len(data) - offset
                )
            )
            kinds_seen.add(kind)
            if result.method == "none":
                result.method = "signature-slice"

    # Prompt fallback: manual offset extraction (dd-style) for explicit requests
    for offset, size in manual_offsets or []:
        target = out_dir / f"manual_{offset}.bin"
        target.write_bytes(data[offset : offset + size])
        result.files.append(
            ExtractedFile(path=str(target), offset=offset, kind="manual", size=size)
        )
        result.notes.append(f"manual extraction at offset {offset} ({size} bytes)")

    if not result.files:
        result.warnings.append("no known signature extracted — consider manual offsets")
        result.method = result.method or "none"
    elif result.method == "none":
        result.method = "signature-scan"
    return result
