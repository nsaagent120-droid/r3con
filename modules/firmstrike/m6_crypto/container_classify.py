"""Classify encrypted/encoded containers found in firmware (M6, Phase 3).

Deterministic magic-based classification: OpenSSL ``Salted__``, PGP
packets, age, PEM armour, high-entropy raw blobs. Never claims a
container can be *opened* — only what the header shows.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from pathlib import Path

_SALTED = b"Salted__"
_PGP_ARMOUR = b"-----BEGIN PGP"
_PGP_PACKET = b"\x85\x01"  # old-format public-key packet marker (common)
_AGE = b"age-encryption.org"
_PEM = b"-----BEGIN "
_PKCS7 = b"\x30\x82"  # DER SEQUENCE short-form length prefix


@dataclass
class Container:
    """One classified container region."""

    kind: str  # "openssl-salted" | "pgp" | "age" | "pem" | "der" | "raw-entropy" | "none"
    offset: int
    confidence: str = "high"  # "high" | "low"
    note: str = ""

    def as_dict(self) -> dict[str, object]:
        """JSON-friendly view."""
        return {
            "kind": self.kind,
            "offset": self.offset,
            "confidence": self.confidence,
            "note": self.note,
        }


@dataclass
class Classification:
    """Result of classifying one blob/file."""

    source: str
    containers: list[Container] = field(default_factory=list)
    entropy: float = 0.0

    @property
    def primary(self) -> str:
        """The dominant container kind ('none' when nothing matched)."""
        return self.containers[0].kind if self.containers else "none"

    def as_dict(self) -> dict[str, object]:
        """JSON-friendly view."""
        return {
            "source": self.source,
            "primary": self.primary,
            "entropy": self.entropy,
            "containers": [container.as_dict() for container in self.containers],
        }


def shannon_entropy(data: bytes) -> float:
    """Byte-level Shannon entropy (0..8)."""
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    total = len(data)
    return -sum((count / total) * math.log2(count / total) for count in counts if count)


def classify_bytes(data: bytes, source: str) -> Classification:
    """Classify ``data`` by magic headers (+ entropy for the raw case)."""
    result = Classification(source=source, entropy=round(shannon_entropy(data), 4))

    checks: list[tuple[bytes, str, str]] = [
        (_SALTED, "openssl-salted", "OpenSSL passphrase container"),
        (_PGP_ARMOUR, "pgp", "ASCII-armoured PGP data"),
        (_AGE, "age", "age encryption header"),
        (_PEM, "pem", "PEM armour (key or certificate)"),
    ]
    for magic, kind, note in checks:
        offset = data.find(magic)
        if offset != -1:
            result.containers.append(Container(kind=kind, offset=offset, note=note))

    if not result.containers and data[:2] in (_PGP_PACKET, b"\x99\x01", b"\xa3\x02"):
        result.containers.append(
            Container(kind="pgp", offset=0, confidence="low", note="PGP packet marker")
        )

    if not result.containers and data[:2] == _PKCS7 and len(data) > 5:
        # DER length sanity: bytes 2..4 should look like a length
        result.containers.append(
            Container(
                kind="der",
                offset=0,
                confidence="low",
                note="possible DER/ASN.1 structure (SEQUENCE)",
            )
        )

    if not result.containers and len(data) >= 1024:
        entropy = result.entropy
        if entropy >= 7.5:
            result.containers.append(
                Container(
                    kind="raw-entropy",
                    offset=0,
                    confidence="low",
                    note=f"high-entropy blob ({entropy} b/byte) — possibly encrypted",
                )
            )
        else:
            result.containers.append(
                Container(kind="none", offset=0, confidence="high", note="no container magic")
            )
    elif not result.containers:
        result.containers.append(
            Container(kind="none", offset=0, confidence="high", note="no container magic")
        )
    return result


def classify_file(path: Path, *, max_bytes: int = 4_000_000) -> Classification:
    """Classify one file (size-capped)."""
    try:
        data = path.read_bytes()[:max_bytes]
    except OSError as exc:
        return Classification(
            source=str(path),
            containers=[Container(kind="none", offset=0, note=f"unreadable: {exc}")],
        )
    return classify_bytes(data, str(path))


def classify_tree(root: Path, *, max_files: int = 300) -> list[Classification]:
    """Classify every regular file under ``root`` (non-'none' only)."""
    results: list[Classification] = []
    count = 0
    for path in sorted(root.rglob("*")):
        if not path.is_file() or count >= max_files:
            continue
        count += 1
        classification = classify_file(path)
        if classification.primary != "none":
            results.append(classification)
    return results
