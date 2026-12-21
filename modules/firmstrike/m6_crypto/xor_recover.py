"""DVAR xor key recovery (M6, Phase 3).

Scheme (as specified for FIRMSTRIKE's DVAR acceptance case):

- ``stored[0] = padded_pw[0]`` — the first byte is stored in clear;
- ``stored[i] = padded_pw[i] ^ key[(i - 1) % 20]`` for ``i >= 1`` with a
  20-byte key;
- the password ``pw`` has length ``L`` with ``1 <= L <= 12`` and is
  padded (default pad byte ``0x20``, spaces) to the length of ``stored``;
- both the 20-byte key and the password are printable ASCII material.

Because the pad region is known, the key can be re-derived from any 20
consecutive pad bytes, then the password follows from byte 0 (clear) and
the key. Recovery **validates** the candidate by re-encrypting and
comparing — a wrong ``L`` or pad byte fails verification instead of
returning garbage. This is a white-hat recovery helper for authorized
firmware only; it never touches anything outside the provided blob.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

KEY_LEN = 20
MAX_PW_LEN = 12
MIN_STORED_LEN = KEY_LEN + MAX_PW_LEN  # enough pad to cover every key slot


class XorRecoveryError(ValueError):
    """Typed error: the blob does not satisfy the DVAR scheme."""


@dataclass(frozen=True)
class Recovery:
    """A verified DVAR recovery (key + password + parameters)."""

    key: bytes
    password: bytes
    pad_byte: int
    password_length: int

    def as_dict(self) -> dict[str, object]:
        """JSON-friendly view (password hex only — never the raw value)."""
        return {
            "key_hex": self.key.hex(),
            "password_length": self.password_length,
            "password_hex": self.password.hex(),
            "pad_byte": self.pad_byte,
        }


def encrypt_dvar(password: bytes, key: bytes, total_len: int, *, pad_byte: int = 0x20) -> bytes:
    """Encrypt ``password`` under the DVAR scheme (test/fixture helper).

    ``padded_pw = password + pad_byte * (total_len - len(password))``;
    ``stored[0] = padded_pw[0]``; ``stored[i] = padded_pw[i] ^ key[(i-1)%20]``.
    """
    if not 1 <= len(password) <= MAX_PW_LEN:
        raise XorRecoveryError(f"password length must be 1..{MAX_PW_LEN}")
    if len(key) != KEY_LEN:
        raise XorRecoveryError(f"key must be {KEY_LEN} bytes")
    if total_len < len(password):
        raise XorRecoveryError("total_len shorter than password")
    padded = password + bytes([pad_byte]) * (total_len - len(password))
    stored = bytearray(total_len)
    stored[0] = padded[0]
    for i in range(1, total_len):
        stored[i] = padded[i] ^ key[(i - 1) % KEY_LEN]
    return bytes(stored)


def _ascii_material(data: bytes) -> bool:
    """DVAR material is ASCII: every byte must be printable (0x20-0x7E)."""
    return all(0x20 <= byte <= 0x7E for byte in data)


def _derive_candidate(stored: bytes, pw_len: int, pad_byte: int) -> tuple[bytes, bytes] | None:
    """Derive (key, password) for one candidate L; None when inconsistent.

    Gates: derived key AND password must be printable ASCII, and the
    candidate must re-encrypt the whole blob exactly. Random blobs fail
    the first gate (P ≈ 0.37^20). Structured blobs with a uniform tail
    can mimic the scheme — the operator must sanity-check the recovered
    password (documented limitation, never silent).
    """
    n = len(stored)
    if n < pw_len + KEY_LEN:
        return None
    # key slots from the known pad region: i in [pw_len, pw_len + 20)
    key = bytearray(KEY_LEN)
    for i in range(pw_len, pw_len + KEY_LEN):
        j = (i - 1) % KEY_LEN
        key[j] = stored[i] ^ pad_byte
    # password: byte 0 is clear, the rest via the key
    password = bytearray(pw_len)
    password[0] = stored[0]
    for i in range(1, pw_len):
        password[i] = stored[i] ^ key[(i - 1) % KEY_LEN]
    if not _ascii_material(bytes(key)) or not _ascii_material(bytes(password)):
        return None
    # full verification: re-encrypt and compare every byte
    expected = encrypt_dvar(bytes(password), bytes(key), n, pad_byte=pad_byte)
    if expected != stored:
        return None
    return bytes(key), bytes(password)


def recover_key(
    stored: bytes, *, pad_byte: int = 0x20, pw_lengths: range | None = None
) -> Recovery:
    """Recover the 20-byte key (and password) from a DVAR blob.

    Tries ``L`` in ``pw_lengths`` (default 1..12) and returns the first
    candidate that re-encrypts exactly; raises :class:`XorRecoveryError`
    when no candidate verifies — never returns an unverified guess.
    Structured blobs with uniform tails can mimic the scheme; sanity-check
    the recovered password before trusting it.
    """
    if len(stored) < MIN_STORED_LEN:
        raise XorRecoveryError(
            f"blob too short: {len(stored)} < {MIN_STORED_LEN} bytes "
            "(need pad bytes covering all 20 key slots)"
        )
    candidates = pw_lengths if pw_lengths is not None else range(1, MAX_PW_LEN + 1)
    for pw_len in candidates:
        if not 1 <= pw_len <= MAX_PW_LEN:
            continue
        derived = _derive_candidate(stored, pw_len, pad_byte)
        if derived is not None:
            key, password = derived
            return Recovery(
                key=key,
                password=password,
                pad_byte=pad_byte,
                password_length=pw_len,
            )
    raise XorRecoveryError(
        "no password length in 1..12 re-encrypts the blob "
        "(wrong pad byte, wrong scheme, or not a DVAR blob)"
    )


def recover_file(path: Path, *, pad_byte: int = 0x20) -> Recovery:
    """Recover from a file containing the raw DVAR blob."""
    data = path.read_bytes()
    return recover_key(data, pad_byte=pad_byte)
