"""Cryptographic pattern recognition in binaries and images (M3, Phase 3).

Pure, deterministic detectors: AES S-box, MD5/SHA-256 constants,
repeated-block / IV-reuse hints, ``Salted__`` headers, PGP markers and
long base64 runs. Every hit records ``offset`` + ``pattern`` — nothing is
claimed beyond what the bytes show.
"""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass, field
from pathlib import Path

# --- constant tables -------------------------------------------------------

AES_SBOX: bytes = bytes(
    [
        0x63,
        0x7C,
        0x77,
        0x7B,
        0xF2,
        0x6B,
        0x6F,
        0xC5,
        0x30,
        0x01,
        0x67,
        0x2B,
        0xFE,
        0xD7,
        0xAB,
        0x76,
        0xCA,
        0x82,
        0xC9,
        0x7D,
        0xFA,
        0x59,
        0x47,
        0xF0,
        0xAD,
        0xD4,
        0xA2,
        0xAF,
        0x9C,
        0xA4,
        0x72,
        0xC0,
        0xB7,
        0xFD,
        0x93,
        0x26,
        0x36,
        0x3F,
        0xF7,
        0xCC,
        0x34,
        0xA5,
        0xE5,
        0xF1,
        0x71,
        0xD8,
        0x31,
        0x15,
        0x04,
        0xC7,
        0x23,
        0xC3,
        0x18,
        0x96,
        0x05,
        0x9A,
        0x07,
        0x12,
        0x80,
        0xE2,
        0xEB,
        0x27,
        0xB2,
        0x75,
        0x09,
        0x83,
        0x2C,
        0x1A,
        0x1B,
        0x6E,
        0x5A,
        0xA0,
        0x52,
        0x3B,
        0xD6,
        0xB3,
        0x29,
        0xE3,
        0x2F,
        0x84,
        0x53,
        0xD1,
        0x00,
        0xED,
        0x20,
        0xFC,
        0xB1,
        0x5B,
        0x6A,
        0xCB,
        0xBE,
        0x39,
        0x4A,
        0x4C,
        0x58,
        0xCF,
        0xD0,
        0xEF,
        0xAA,
        0xFB,
        0x43,
        0x4D,
        0x33,
        0x85,
        0x45,
        0xF9,
        0x02,
        0x7F,
        0x50,
        0x3C,
        0x9F,
        0xA8,
        0x51,
        0xA3,
        0x40,
        0x8F,
        0x92,
        0x9D,
        0x38,
        0xF5,
        0xBC,
        0xB6,
        0xDA,
        0x21,
        0x10,
        0xFF,
        0xF3,
        0xD2,
        0xCD,
        0x0C,
        0x13,
        0xEC,
        0x5F,
        0x97,
        0x44,
        0x17,
        0xC4,
        0xA7,
        0x7E,
        0x3D,
        0x64,
        0x5D,
        0x19,
        0x73,
        0x60,
        0x81,
        0x4F,
        0xDC,
        0x22,
        0x2A,
        0x90,
        0x88,
        0x46,
        0xEE,
        0xB8,
        0x14,
        0xDE,
        0x5E,
        0x0B,
        0xDB,
        0xE0,
        0x32,
        0x3A,
        0x0A,
        0x49,
        0x06,
        0x24,
        0x5C,
        0xC2,
        0xD3,
        0xAC,
        0x62,
        0x91,
        0x95,
        0xE4,
        0x79,
        0xE7,
        0xC8,
        0x37,
        0x6D,
        0x8D,
        0xD5,
        0x4E,
        0xA9,
        0x6C,
        0x56,
        0xF4,
        0xEA,
        0x65,
        0x7A,
        0xAE,
        0x08,
        0xBA,
        0x78,
        0x25,
        0x2E,
        0x1C,
        0xA6,
        0xB4,
        0xC6,
        0xE8,
        0xDD,
        0x74,
        0x1F,
        0x4B,
        0xBD,
        0x8B,
        0x8A,
        0x70,
        0x3E,
        0xB5,
        0x66,
        0x48,
        0x03,
        0xF6,
        0x0E,
        0x61,
        0x35,
        0x57,
        0xB9,
        0x86,
        0xC1,
        0x1D,
        0x9E,
        0xE1,
        0xF8,
        0x98,
        0x11,
        0x69,
        0xD9,
        0x8E,
        0x94,
        0x9B,
        0x1E,
        0x87,
        0xE9,
        0xCE,
        0x55,
        0x28,
        0xDF,
        0x8C,
        0xA1,
        0x89,
        0x0D,
        0xBF,
        0xE6,
        0x42,
        0x68,
        0x41,
        0x99,
        0x2D,
        0x0F,
        0xB0,
        0x54,
        0xBB,
        0x16,
    ]
)
MD5_INIT = 0x67452301
SHA256_K_FIRST = 0x428A2F98

PGP_HEADER = b"-----BEGIN PGP MESSAGE-----"
OPENSSL_SALTED = b"Salted__"
AGE_HEADER = b"age-encryption.org"

_BASE64_RUN = re.compile(rb"[A-Za-z0-9+/]{256,}={0,2}")


@dataclass
class CryptoPatternHit:
    """One recognised cryptographic pattern."""

    pattern: str
    offset: int
    severity: str  # "info" | "low" | "medium"
    description: str
    cwe: str = ""

    def as_dict(self) -> dict[str, object]:
        """JSON-friendly view."""
        return {
            "pattern": self.pattern,
            "offset": self.offset,
            "severity": self.severity,
            "description": self.description,
            "cwe": self.cwe,
        }


@dataclass
class CryptoPatternReport:
    """All crypto patterns found in one blob."""

    source: str
    hits: list[CryptoPatternHit] = field(default_factory=list)

    @property
    def patterns(self) -> list[str]:
        """Distinct pattern names (stable order)."""
        seen: list[str] = []
        for hit in self.hits:
            if hit.pattern not in seen:
                seen.append(hit.pattern)
        return seen


def _find_repeated_blocks(data: bytes, *, block: int = 16) -> list[int]:
    """Offsets where an identical non-trivial 16-byte block repeats.

    A repeat of the *same* 16 bytes at two block-aligned positions with
    different neighbours is the classic ECB / IV-reuse signal. All-zero
    and all-0xFF blocks (erased flash, padding) are ignored.
    """
    offsets: list[int] = []
    seen: dict[bytes, int] = {}
    limit = len(data) - block
    step = block
    for start in range(0, limit + 1, step):
        chunk = data[start : start + block]
        if chunk in (b"\x00" * block, b"\xff" * block):
            continue
        first = seen.get(chunk)
        if first is None:
            seen[chunk] = start
            continue
        # only report when the *neighbouring* bytes differ (true reuse,
        # not a long run of a repeated constant)
        prev_a = data[first - 1] if first > 0 else -1
        prev_b = data[start - 1] if start > 0 else -1
        if prev_a != prev_b:
            offsets.append(start)
            if len(offsets) >= 8:
                break
    return offsets


def scan_bytes(data: bytes, source: str) -> CryptoPatternReport:
    """Run every detector over ``data``."""
    report = CryptoPatternReport(source=source)

    # --- implementation constants ----------------------------------------
    if AES_SBOX in data:
        report.hits.append(
            CryptoPatternHit(
                pattern="aes_sbox",
                offset=data.find(AES_SBOX),
                severity="info",
                description="AES substitution box table present (AES implementation)",
                cwe="CWE-327",
            )
        )
    md5_offset = data.find(MD5_INIT.to_bytes(4, "little"))
    if md5_offset == -1:
        md5_offset = data.find(MD5_INIT.to_bytes(4, "big"))
    if md5_offset != -1:
        report.hits.append(
            CryptoPatternHit(
                pattern="md5_constants",
                offset=md5_offset,
                severity="low",
                description="MD5 initialisation constant present (weak hash)",
                cwe="CWE-327",
            )
        )
    sha_offset = data.find(SHA256_K_FIRST.to_bytes(4, "big"))
    if sha_offset == -1:
        sha_offset = data.find(SHA256_K_FIRST.to_bytes(4, "little"))
    if sha_offset != -1:
        report.hits.append(
            CryptoPatternHit(
                pattern="sha256_constants",
                offset=sha_offset,
                severity="info",
                description="SHA-256 round constant present",
            )
        )

    # --- container markers -------------------------------------------------
    salted = data.find(OPENSSL_SALTED)
    if salted != -1:
        report.hits.append(
            CryptoPatternHit(
                pattern="openssl_salted",
                offset=salted,
                severity="low",
                description="OpenSSL 'Salted__' container (passphrase-encrypted blob)",
                cwe="CWE-327",
            )
        )
    pgp = data.find(PGP_HEADER)
    if pgp != -1:
        report.hits.append(
            CryptoPatternHit(
                pattern="pgp_message",
                offset=pgp,
                severity="info",
                description="ASCII-armoured PGP message",
            )
        )
    age = data.find(AGE_HEADER)
    if age != -1:
        report.hits.append(
            CryptoPatternHit(
                pattern="age_container",
                offset=age,
                severity="info",
                description="age encryption header",
            )
        )

    # --- repeated blocks (ECB / IV reuse hint) ----------------------------
    for offset in _find_repeated_blocks(data):
        report.hits.append(
            CryptoPatternHit(
                pattern="repeated_block",
                offset=offset,
                severity="medium",
                description=(
                    "identical 16-byte block repeats with differing context "
                    "(ECB mode or IV reuse candidate — verify manually)"
                ),
                cwe="CWE-327",
            )
        )

    # --- long base64 runs --------------------------------------------------
    for match in list(_BASE64_RUN.finditer(data))[:4]:
        blob = match.group(0)
        try:
            decoded_len = len(base64.b64decode(blob, validate=False))
        except Exception:  # malformed base64 — skip honestly
            continue
        if decoded_len >= 192:
            report.hits.append(
                CryptoPatternHit(
                    pattern="base64_blob",
                    offset=match.start(),
                    severity="info",
                    description=f"long base64 run ({len(blob)} chars → {decoded_len} bytes)",
                )
            )
    return report


def scan_file(path: Path, *, max_bytes: int = 8_000_000) -> CryptoPatternReport:
    """Scan one file (size-capped)."""
    try:
        data = path.read_bytes()[:max_bytes]
    except OSError as exc:
        report = CryptoPatternReport(source=str(path))
        report.hits.append(
            CryptoPatternHit(
                pattern="unreadable",
                offset=0,
                severity="info",
                description=f"file unreadable: {exc}",
            )
        )
        return report
    return scan_bytes(data, str(path))


def scan_tree(root: Path, *, max_files: int = 500) -> list[CryptoPatternReport]:
    """Scan every regular file under ``root`` (file-capped)."""
    reports: list[CryptoPatternReport] = []
    count = 0
    for path in sorted(root.rglob("*")):
        if not path.is_file() or count >= max_files:
            continue
        count += 1
        report = scan_file(path)
        if report.hits:
            reports.append(report)
    return reports
