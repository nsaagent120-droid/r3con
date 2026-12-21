"""File index — every extracted file hashed and correlated (M2, Phase 2).

The index feeds cross-phase correlation (secret found in file X ->
crypto module inspects X -> evidence store keeps hash X).
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path

from modules.firmstrike.m2_static import triage


@dataclass(frozen=True)
class FileRecord:
    """One indexed file."""

    path: str
    sha256: str
    size: int
    kind: str = ""
    origin_offset: int | None = None


@dataclass
class FileIndex:
    """Index of an extracted tree."""

    records: list[FileRecord] = field(default_factory=list)

    def find_by_hash(self, sha256: str) -> list[FileRecord]:
        """Return every record with this digest (duplicate detection)."""
        return [record for record in self.records if record.sha256 == sha256]

    def duplicates(self) -> list[list[FileRecord]]:
        """Return groups of records sharing the same content."""
        by_hash: dict[str, list[FileRecord]] = {}
        for record in self.records:
            by_hash.setdefault(record.sha256, []).append(record)
        return [group for group in by_hash.values() if len(group) > 1]


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build_index(
    root: Path,
    *,
    offsets: dict[str, int] | None = None,
    max_files: int = 10000,
) -> FileIndex:
    """Hash every regular file under ``root``.

    ``offsets`` maps absolute file paths back to their origin offset in the
    original firmware (from :mod:`firmstrike.modules.m2_static.extract`).
    """
    index = FileIndex()
    origin = offsets or {}
    count = 0
    for path in sorted(root.rglob("*")):
        if not path.is_file() or count >= max_files:
            continue
        count += 1
        try:
            size = path.stat().st_size
            digest = _sha256(path)
        except OSError:
            continue
        key = str(path)
        kind = ""
        try:
            with path.open("rb") as handle:
                kind = triage.detect_kind(handle.read(512))
        except OSError:
            kind = ""
        index.records.append(
            FileRecord(
                path=key,
                sha256=digest,
                size=size,
                kind=kind,
                origin_offset=origin.get(key),
            )
        )
    return index
