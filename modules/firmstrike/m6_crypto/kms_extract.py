"""Key-material extraction from firmware trees (M6, Phase 3).

Finds private keys, keystores and hardcoded secrets that constitute key
management material. Every hit is path + type + redacted fingerprint —
key material is never echoed into reports.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path

from modules.firmstrike.m2_static import secrets as m2_secrets

_PEM_PRIVATE = re.compile(rb"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")
_KEY_SUFFIXES = {".pem", ".key", ".der", ".p12", ".pfx", ".jks", ".keystore"}
_MAX_SIZE = 2_000_000


@dataclass
class KeyMaterial:
    """One piece of key material (value never stored)."""

    path: str
    kind: str  # "pem-private-key" | "key-file" | "keystore" | "hardcoded-secret"
    fingerprint: str  # sha256[:16] of the material — for correlation only
    note: str = ""

    def as_dict(self) -> dict[str, str]:
        """JSON-friendly view."""
        return {
            "path": self.path,
            "kind": self.kind,
            "fingerprint": self.fingerprint,
            "note": self.note,
        }


@dataclass
class KmsReport:
    """Key-material inventory for one tree/file."""

    source: str
    keys: list[KeyMaterial] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def count(self) -> int:
        """Number of key-material hits."""
        return len(self.keys)


def _fingerprint(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()[:16]


def scan_file(path: Path) -> list[KeyMaterial]:
    """Inspect one file for embedded or raw key material."""
    hits: list[KeyMaterial] = []
    try:
        if path.stat().st_size > _MAX_SIZE:
            return hits
        data = path.read_bytes()
    except OSError:
        return hits

    suffix = path.suffix.lower()
    if suffix in {".p12", ".pfx", ".jks", ".keystore"}:
        hits.append(
            KeyMaterial(
                path=str(path),
                kind="keystore",
                fingerprint=_fingerprint(data),
                note=f"{suffix} file present",
            )
        )
        return hits  # extension is conclusive for binary keystores

    pem = _PEM_PRIVATE.search(data)
    if pem is not None:
        # bound the fingerprint to the armour block when possible
        end = data.find(b"-----END", pem.start())
        block = data[pem.start() : end + 64 if end != -1 else pem.start() + 4096]
        hits.append(
            KeyMaterial(
                path=str(path),
                kind="pem-private-key",
                fingerprint=_fingerprint(block),
                note=pem.group(0).decode("ascii", errors="replace"),
            )
        )
        return hits

    if suffix in _KEY_SUFFIXES:  # key-ish extension without private-key armour
        hits.append(
            KeyMaterial(
                path=str(path),
                kind="key-file",
                fingerprint=_fingerprint(data),
                note=f"{suffix} file present",
            )
        )
    return hits


def scan_tree(root: Path, *, include_hardcoded: bool = True) -> KmsReport:
    """Inventory key material under ``root``.

    ``include_hardcoded`` also folds in M2's secret patterns (hardcoded
    passwords/API keys count as KMS material for the report).
    """
    report = KmsReport(source=str(root))
    seen: set[tuple[str, str]] = set()
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        for material in scan_file(path):
            key = (material.path, material.kind)
            if key in seen:
                continue
            seen.add(key)
            report.keys.append(material)

    if include_hardcoded:
        for hit in m2_secrets.scan_tree(root):
            key = (hit.source, "hardcoded-secret")
            if key in seen:
                continue
            seen.add(key)
            report.keys.append(
                KeyMaterial(
                    path=hit.source,
                    kind="hardcoded-secret",
                    fingerprint=hit.secret_id,
                    note=f"pattern {hit.pattern} (value redacted)",
                )
            )
        report.notes.append("hardcoded secrets folded in from M2 patterns (values remain redacted)")
    return report
