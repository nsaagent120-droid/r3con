"""Decryption helpers (M6, Phase 3).

Two engines, in order: the ``openssl`` CLI (subprocess, fixed argv) and
the ``cryptography`` library (Apache-2.0/BSD — allowed as a linked LIB).
When neither can perform the requested algorithm the call fails with a
typed :class:`ToolNotFoundError` — decryption is never simulated.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from modules.firmstrike.core.errors import ToolNotFoundError

_OPENSSL_TIMEOUT = 120

# algorithms both engines are trusted to handle identically
_SUPPORTED = {"aes-128-cbc", "aes-256-cbc", "aes-128-ecb", "aes-256-ecb"}


class DecryptError(ValueError):
    """Typed error: decryption failed or parameters are invalid."""


@dataclass(frozen=True)
class DecryptResult:
    """Outcome of a decryption attempt (engine is recorded)."""

    plaintext: bytes
    method: str  # "openssl" | "cryptography"

    @property
    def preview(self) -> str:
        """Short printable preview — full plaintext stays in memory only."""
        head = self.plaintext[:64]
        return "".join(chr(b) if 32 <= b < 127 else "." for b in head)


def _validate(algorithm: str, key: bytes, iv: bytes | None) -> str:
    algo = algorithm.lower()
    if algo not in _SUPPORTED:
        raise DecryptError(f"unsupported algorithm {algorithm!r} (supported: {sorted(_SUPPORTED)})")
    bits = int(algo.split("-")[1])  # aes-256 → 256
    if len(key) * 8 != bits:
        raise DecryptError(f"key length {len(key) * 8} bits does not match {algo} ({bits} bits)")
    if algo.endswith("cbc") and (iv is None or len(iv) != 16):
        raise DecryptError("CBC requires a 16-byte IV")
    if algo.endswith("ecb") and iv not in (None, b""):
        raise DecryptError("ECB must not take an IV")
    return algo


def _decrypt_openssl(
    ciphertext: bytes, algorithm: str, key: bytes, iv: bytes | None
) -> bytes | None:
    """Decrypt via the openssl CLI; None when openssl cannot do it."""
    if shutil.which("openssl") is None:
        return None
    args = ["openssl", "enc", "-d", f"-{algorithm}", "-nopad", "-K", key.hex()]
    if iv is not None and algorithm.endswith("cbc"):
        args += ["-iv", iv.hex()]
    try:
        completed = subprocess.run(  # fixed argv list, no shell
            args,
            input=ciphertext,
            check=False,
            capture_output=True,
            timeout=_OPENSSL_TIMEOUT,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if completed.returncode != 0:
        return None
    return completed.stdout


def _decrypt_cryptography(
    ciphertext: bytes, algorithm: str, key: bytes, iv: bytes | None
) -> bytes | None:
    """Decrypt via the linked cryptography library."""
    try:
        if algorithm.endswith("cbc"):
            decryptor = Cipher(algorithms.AES(key), modes.CBC(iv or b"\0" * 16)).decryptor()
        else:
            # ECB is the *target* of analysis: firmware using it must be
            # decryptable to assess/fix it; never a default mode (B305
            # disposition documented in SECURITY.md).
            decryptor = Cipher(algorithms.AES(key), modes.ECB()).decryptor()  # nosec
        return decryptor.update(ciphertext) + decryptor.finalize()
    except Exception:  # cryptography raises ValueError on bad params/padding
        return None


def decrypt(
    ciphertext: bytes,
    *,
    algorithm: str,
    key: bytes,
    iv: bytes | None = None,
    prefer: str = "openssl",
) -> DecryptResult:
    """Decrypt ``ciphertext`` with the best available engine.

    ``prefer`` selects the first engine tried; the other is the fallback.
    Raises :class:`DecryptError` when both engines fail and
    :class:`ToolNotFoundError` when no engine exists at all.
    """
    algo = _validate(algorithm, key, iv)
    engines = (
        [("openssl", _decrypt_openssl), ("cryptography", _decrypt_cryptography)]
        if prefer == "openssl"
        else [("cryptography", _decrypt_cryptography), ("openssl", _decrypt_openssl)]
    )
    tried: list[str] = []
    for name, engine in engines:
        if name == "openssl" and shutil.which("openssl") is None:
            continue
        tried.append(name)
        plaintext = engine(ciphertext, algo, key, iv)
        if plaintext is None:
            continue
        if algo.endswith("cbc"):
            # PKCS#7 is the wire format for our CBC blobs — a wrong key
            # almost always fails this check instead of returning garbage.
            if not plaintext or len(plaintext) % 16 != 0:
                raise DecryptError("invalid CBC output length — wrong key/IV or corrupt data")
            pad = plaintext[-1]
            if not (1 <= pad <= 16 and plaintext[-pad:] == bytes([pad]) * pad):
                raise DecryptError("invalid PKCS#7 padding — wrong key/IV or corrupt ciphertext")
        return DecryptResult(plaintext=plaintext, method=name)
    if not tried:
        raise ToolNotFoundError(
            "openssl+cryptography", hint="install openssl (or keep cryptography)"
        )
    raise DecryptError(
        f"decryption failed with {', '.join(tried)} "
        "(wrong key/IV, wrong padding, or corrupt ciphertext)"
    )


def decrypt_file(
    path: Path,
    *,
    algorithm: str,
    key: bytes,
    iv: bytes | None = None,
    out: Path | None = None,
    prefer: str = "openssl",
) -> DecryptResult:
    """Decrypt a file; optionally write the plaintext to ``out``."""
    result = decrypt(path.read_bytes(), algorithm=algorithm, key=key, iv=iv, prefer=prefer)
    if out is not None:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(result.plaintext)
    return result


def random_key(bits: int = 256) -> bytes:
    """Generate a key with the OS CSPRNG (fixtures/tests)."""
    return os.urandom(bits // 8)
