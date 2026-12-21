"""Time-boxed signed confirmation tokens (Feature 10).

A confirmation token is now a signed, expiring artefact instead of a
shared raw secret:

    fs2.<base64url(payload-json)>.<base64url(hmac-sha256)>

payload = ``{"v": 1, "purpose": "...", "iat": <epoch>, "exp": <epoch>,
"nonce": "<hex>"}``

Verification is **fail-closed**:

* bad signature, expired ``exp``, wrong purpose or malformed token →
  refused with a precise reason;
* a *legacy raw* token (the old ``FIRMSTRIKE_CONFIRM_TOKEN`` shared
  secret) is only accepted when ``FIRMSTRIKE_CONFIRM_LEGACY=1`` is set —
  the documented migration escape hatch — and then only if it matches
  the legacy secret;
* without any token → refused.

Keys: ``FIRMSTRIKE_CONFIRM_KEY`` (bytes) if set, otherwise a 32-byte
key created on first use at ``$FIRMSTRIKE_HOME/confirm.key`` (mode
0600). Missing key material fails closed for signed tokens.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time

TOKEN_PREFIX = "fs2."
DEFAULT_TTL_SECONDS = 600
MAX_TTL_SECONDS = 86400
_LEGACY_ENV = "FIRMSTRIKE_CONFIRM_LEGACY"
_KEY_ENV = "FIRMSTRIKE_CONFIRM_KEY"


class TokenError(Exception):
    """A confirmation token is missing, expired, tampered or misused."""


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_decode(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def _key(*, create: bool) -> bytes | None:
    env_key = os.environ.get(_KEY_ENV)
    if env_key:
        return env_key.encode("utf-8")
    from modules.firmstrike.core.paths import firmstrike_home

    home = firmstrike_home()
    key_path = home / "confirm.key"
    if key_path.is_file():
        key = key_path.read_bytes()
        return key if len(key) >= 16 else None
    if not create:
        return None
    key = secrets.token_bytes(32)
    key_path.parent.mkdir(parents=True, exist_ok=True)
    key_path.write_bytes(key)
    import contextlib

    with contextlib.suppress(OSError):  # pragma: no cover - exotic FS
        key_path.chmod(0o600)
    return key


def _sign(payload: bytes, key: bytes) -> bytes:
    return hmac.new(key, payload, hashlib.sha256).digest()


def issue_token(
    purpose: str, *, ttl_seconds: int = DEFAULT_TTL_SECONDS, now: float | None = None
) -> str:
    """Issue a signed, time-boxed confirmation token for ``purpose``."""
    if not purpose or not purpose.strip():
        raise TokenError("token purpose must be a non-empty string")
    if not 1 <= ttl_seconds <= MAX_TTL_SECONDS:
        raise TokenError(f"ttl must be between 1 and {MAX_TTL_SECONDS} seconds")
    key = _key(create=True)
    if key is None:  # pragma: no cover - create path always yields a key
        raise TokenError("confirmation key unavailable")
    ts = int(now if now is not None else time.time())
    payload = {
        "v": 1,
        "purpose": purpose,
        "iat": ts,
        "exp": ts + ttl_seconds,
        "nonce": secrets.token_hex(8),
    }
    body = _b64u(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode())
    sig = _b64u(_sign(body.encode("ascii"), key))
    return f"{TOKEN_PREFIX}{body}.{sig}"


def verify_token(
    token: str, purpose: str, *, now: float | None = None, key: bytes | None = None
) -> None:
    """Verify a signed token for ``purpose``; raise :class:`TokenError`."""
    if not token or not token.startswith(TOKEN_PREFIX):
        raise TokenError("not a signed confirmation token")
    parts = token[len(TOKEN_PREFIX) :].split(".")
    if len(parts) != 2:
        raise TokenError("malformed signed token")
    body, sig = parts
    material = key if key is not None else _key(create=False)
    if material is None:
        raise TokenError(
            "confirmation key unavailable (set FIRMSTRIKE_CONFIRM_KEY or run "
            "from an initialised FIRMSTRIKE_HOME)"
        )
    expected = _b64u(_sign(body.encode("ascii"), material))
    if not hmac.compare_digest(expected, sig):
        raise TokenError("token signature mismatch")
    try:
        payload = json.loads(_b64u_decode(body))
    except (ValueError, TypeError) as exc:
        raise TokenError("token payload is not valid JSON") from exc
    if not isinstance(payload, dict) or payload.get("v") != 1:
        raise TokenError("unsupported token version")
    ts = int(now if now is not None else time.time())
    exp = payload.get("exp")
    iat = payload.get("iat")
    if not isinstance(exp, int) or not isinstance(iat, int):
        raise TokenError("token missing iat/exp")
    if ts >= exp:
        raise TokenError(f"token expired at {exp} (now {ts})")
    if ts < iat - 300:  # issued in the future beyond small clock skew
        raise TokenError("token issued in the future")
    if payload.get("purpose") != purpose:
        raise TokenError(
            f"token purpose mismatch (got {payload.get('purpose')!r}, need {purpose!r})"
        )


def legacy_raw_accepted() -> bool:
    return os.environ.get(_LEGACY_ENV) == "1"


def check_confirmation(provided: str | None, purpose: str) -> str | None:
    """Full confirmation gate: None = ok, str = refusal reason (fail-closed)."""
    if not provided:
        return (
            f"no confirmation token for {purpose} (issue one with 'firmstrike token --purpose ...')"
        )
    if provided.startswith(TOKEN_PREFIX):
        try:
            verify_token(provided, purpose)
        except TokenError as exc:
            return f"confirmation refused: {exc}"
        return None
    # legacy raw shared secret — gated migration path
    expected = os.environ.get("FIRMSTRIKE_CONFIRM_TOKEN", "")
    if not expected:
        return f"no confirmation token for {purpose}"
    if not legacy_raw_accepted():
        return (
            "confirmation refused: legacy un-signed token rejected "
            "(set FIRMSTRIKE_CONFIRM_LEGACY=1 to migrate, or issue a signed "
            "token with 'firmstrike token')"
        )
    if not hmac.compare_digest(expected, provided):
        return "confirmation refused: token mismatch"
    return None
