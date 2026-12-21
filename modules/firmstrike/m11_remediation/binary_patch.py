"""ELF hardening patch (M11).

Applies a concrete hardening fix — NX stack (no executable PT_GNU_STACK)
— to a firmware ELF using lief, reporting honestly when the tool is
missing, the binary is not an ELF, or nothing needed changing.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from modules.firmstrike.core.errors import ToolNotFoundError

try:  # pragma: no cover - import shape
    import lief
except ImportError:  # pragma: no cover
    lief = None  # type: ignore[assignment]

_X_FLAG = 0x1  # PF_X


@dataclass(frozen=True)
class BinaryPatchResult:
    """Outcome of an ELF hardening pass."""

    available: bool
    changed: bool
    before_nx: bool
    after_nx: bool
    notes: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        """True when the tool ran and the binary is NX-safe afterwards."""
        return self.available and self.after_nx


def patch_nx(source: Path, out_path: Path) -> BinaryPatchResult:
    """Ensure ``source``'s PT_GNU_STACK is non-executable (NX).

    * tool missing → typed ToolNotFoundError (caller prints "unavailable").
    * not an ELF → honest note, nothing written.
    * NX already set → no-op with a note (idempotent, never a fake diff).
    * executable stack found → cleared; patched copy written to ``out_path``.
    """
    if lief is None:
        raise ToolNotFoundError("lief", hint="pip install lief to patch ELF hardening")
    binary = lief.ELF.parse(str(source))
    if binary is None:
        return BinaryPatchResult(
            available=True,
            changed=False,
            before_nx=True,
            after_nx=True,
            notes=[f"{source.name} is not a valid ELF — nothing to patch"],
        )
    stack = [seg for seg in binary.segments if str(seg.type).endswith("GNU_STACK")]
    if not stack:
        # No PT_GNU_STACK at all → stack flags undefined; add is ABI-sensitive,
        # so report honestly instead of guessing.
        return BinaryPatchResult(
            available=True,
            changed=False,
            before_nx=False,
            after_nx=False,
            notes=["no PT_GNU_STACK segment — rebuild with -Wl,-z,noexecstack"],
        )
    seg = stack[0]
    before_exec = bool(int(seg.flags) & _X_FLAG)
    notes: list[str] = []
    changed = False
    if before_exec:
        seg.flags = type(seg.flags)(int(seg.flags) & ~_X_FLAG)
        changed = True
        notes.append("cleared PF_X on PT_GNU_STACK (NX enabled)")
    else:
        notes.append("PT_GNU_STACK already non-executable — no change needed")
    if changed:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        binary.write(str(out_path))
    return BinaryPatchResult(
        available=True,
        changed=changed,
        before_nx=not before_exec,
        after_nx=True,
        notes=notes,
    )
