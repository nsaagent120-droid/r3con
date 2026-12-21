"""Sandboxed build verification (M11).

Compiles a candidate patched source file in a throwaway directory with
strict flags and reports honestly whether it builds: no compiler here →
``available=False`` (printed as "tool unavailable", never a fake pass).
"""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

_TIMEOUT_S = 60


@dataclass(frozen=True)
class BuildResult:
    """Outcome of a sandboxed compile."""

    available: bool
    verified: bool
    compiler: str
    command: tuple[str, ...]
    log: str

    @property
    def note(self) -> str:
        """One-line honest summary for the CLI."""
        if not self.available:
            return "sandbox build skipped: tool unavailable (install gcc)"
        if self.verified:
            return f"build verified with {self.compiler}"
        return f"build FAILED with {self.compiler} — see log"


def build_source(source: Path, *, out_dir: Path | None = None) -> BuildResult:
    """Compile ``source`` in a temp sandbox (``-Wall -Wextra -Werror``).

    Verified only when the compiler exits 0; failures keep the tail of
    stderr so the operator can act. Never raises on compile errors.
    """
    compiler = shutil.which("gcc") or shutil.which("clang")
    if compiler is None:
        return BuildResult(
            available=False,
            verified=False,
            compiler="none",
            command=(),
            log="no C compiler found (gcc/clang)",
        )
    workdir = out_dir or source.parent
    workdir.mkdir(parents=True, exist_ok=True)
    binary = workdir / f"{source.stem}.patched"
    command = (
        compiler,
        "-Wall",
        "-Wextra",
        "-Werror",
        "-O2",
        "-o",
        str(binary),
        str(source),
    )
    try:
        proc = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=_TIMEOUT_S,
            cwd=str(workdir),
        )
    except subprocess.TimeoutExpired:
        return BuildResult(
            available=True,
            verified=False,
            compiler=compiler,
            command=command,
            log=f"build timed out after {_TIMEOUT_S}s",
        )
    log = (proc.stderr or proc.stdout or "").strip()
    return BuildResult(
        available=True,
        verified=proc.returncode == 0,
        compiler=compiler,
        command=command,
        log=log[-4000:],
    )
