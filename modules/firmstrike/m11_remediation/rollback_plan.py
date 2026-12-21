"""Backups and rollback plans (M11).

Every file-based remediation is preceded by a SHA-256-verified backup;
the rollback plan records the steps and restores bit-exact originals —
tampered or truncated backups are refused with a typed integrity error.
"""

from __future__ import annotations

import hashlib
import json
import shutil
from dataclasses import dataclass, field
from pathlib import Path

from modules.firmstrike.core.errors import EvidenceIntegrityError

_ALGO = "sha256"


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


@dataclass(frozen=True)
class Backup:
    """A bit-exact backup of one source file."""

    source: str
    backup: str
    sha256: str

    def as_dict(self) -> dict[str, str]:
        """JSON view."""
        return {"source": self.source, "backup": self.backup, "sha256": self.sha256}


@dataclass
class RollbackPlan:
    """Ordered steps + backups to undo a remediation."""

    finding_id: str
    steps: list[str] = field(default_factory=list)
    backups: list[Backup] = field(default_factory=list)

    def as_dict(self) -> dict[str, object]:
        """JSON view (report contract)."""
        return {
            "finding_id": self.finding_id,
            "steps": list(self.steps),
            "backups": [backup.as_dict() for backup in self.backups],
        }

    def save(self, path: Path) -> Path:
        """Persist the plan as JSON (for the operator + later rollback)."""
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.as_dict(), indent=2) + "\n", encoding="utf-8")
        return path

    @classmethod
    def load(cls, path: Path) -> RollbackPlan:
        """Reload a saved plan (missing/corrupt file → empty plan)."""
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return cls(finding_id="")
        backups = [Backup(**entry) for entry in payload.get("backups", [])]
        return cls(
            finding_id=str(payload.get("finding_id", "")),
            steps=list(payload.get("steps", [])),
            backups=backups,
        )


def backup_file(source: Path, backup_dir: Path) -> Backup:
    """Copy ``source`` into ``backup_dir`` and record its SHA-256."""
    if not source.is_file():
        raise EvidenceIntegrityError(f"cannot back up missing file: {source}")
    backup_dir.mkdir(parents=True, exist_ok=True)
    destination = backup_dir / f"{source.name}.bak"
    shutil.copy2(source, destination)
    digest = _sha256(source)
    return Backup(source=str(source), backup=str(destination), sha256=digest)


def rollback(backup: Backup) -> None:
    """Restore the original bytes; refuse tampered/truncated backups."""
    backup_path = Path(backup.backup)
    if not backup_path.is_file():
        raise EvidenceIntegrityError(f"backup missing: {backup_path}")
    actual = _sha256(backup_path)
    if actual != backup.sha256:
        raise EvidenceIntegrityError(
            f"backup integrity failure for {backup_path}: "
            f"expected {backup.sha256[:16]}…, got {actual[:16]}…"
        )
    shutil.copy2(backup_path, backup.source)
    restored = _sha256(Path(backup.source))
    if restored != backup.sha256:
        raise EvidenceIntegrityError(
            f"restored file hash mismatch for {backup.source} — rollback incomplete"
        )
