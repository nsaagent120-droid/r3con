"""Digital signatures for scope files and audit entries (GPG, subprocess).

Golden rule: the ``gpg`` binary is an *external* GPL tool — FIRMSTRIKE never
links against it; every operation shells out via subprocess (mode: sub).
When ``gpg`` is unavailable the providers fail closed (raise), so unsigned or
unverifiable material is always rejected.
"""

from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Protocol, runtime_checkable

from modules.firmstrike.core.errors import SignatureError, ToolNotFoundError


@runtime_checkable
class SignatureProvider(Protocol):
    """Sign/verify bytes (production: GPG detached signatures)."""

    def sign(self, data: bytes) -> bytes:
        """Return a detached signature over ``data``."""
        ...

    def verify(self, data: bytes, signature: bytes) -> bool:
        """Return True iff ``signature`` is a valid signature of ``data``."""
        ...


class GpgSignatureProvider:
    """Detached GPG signatures via the external ``gpg`` binary.

    Parameters
    ----------
    binary:
        GPG executable name or path (default ``gpg``).
    key:
        Optional key id/email passed to ``--local-user`` when signing.
    homedir:
        Optional GNUPGHOME (tests use an ephemeral keyring).
    """

    def __init__(
        self,
        binary: str = "gpg",
        *,
        key: str | None = None,
        homedir: Path | str | None = None,
    ) -> None:
        """Configure the provider (no process is started yet)."""
        self.binary = binary
        self.key = key
        self.homedir = Path(homedir) if homedir is not None else None

    def _require_binary(self) -> str:
        resolved = shutil.which(self.binary)
        if resolved is None:
            raise ToolNotFoundError(
                self.binary,
                hint="install GPG (apt install gnupg) — signatures fail closed without it",
            )
        return resolved

    def _base_args(self, gpg: str) -> list[str]:
        args = [gpg, "--batch", "--yes", "--no-tty"]
        if self.homedir is not None:
            args.extend(["--homedir", str(self.homedir)])
        return args

    def sign(self, data: bytes) -> bytes:
        """Create an ASCII-armored detached signature of ``data``."""
        gpg = self._require_binary()
        with tempfile.TemporaryDirectory(prefix="firmstrike-gpg-") as tmp:
            tmp_path = Path(tmp)
            data_file = tmp_path / "data.bin"
            sig_file = tmp_path / "data.sig"
            data_file.write_bytes(data)
            args = [*self._base_args(gpg), "--armor", "--detach-sign"]
            if self.key:
                args.extend(["--local-user", self.key])
            args.extend(["--output", str(sig_file), str(data_file)])
            completed = subprocess.run(
                args,
                check=False,
                capture_output=True,
                timeout=60,
            )
            if completed.returncode != 0 or not sig_file.is_file():
                stderr = completed.stderr.decode("utf-8", errors="replace").strip()
                raise SignatureError(f"gpg --detach-sign failed: {stderr or 'no output'}")
            return sig_file.read_bytes()

    def verify(self, data: bytes, signature: bytes) -> bool:
        """Return True iff ``signature`` verifies against ``data``.

        Fail-closed: any gpg error (bad signature, missing key, ...) is
        reported as ``False``; a missing binary raises :class:`ToolNotFoundError`.
        """
        gpg = self._require_binary()
        with tempfile.TemporaryDirectory(prefix="firmstrike-gpg-") as tmp:
            tmp_path = Path(tmp)
            data_file = tmp_path / "data.bin"
            sig_file = tmp_path / "data.sig"
            data_file.write_bytes(data)
            sig_file.write_bytes(signature)
            args = [*self._base_args(gpg), "--verify", str(sig_file), str(data_file)]
            completed = subprocess.run(
                args,
                check=False,
                capture_output=True,
                timeout=60,
            )
            return completed.returncode == 0
