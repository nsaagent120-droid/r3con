"""Magasin de preuves vérifiées par empreinte (sans base de données).

Adapté de FIRMSTRIKE (amont) : l'index SQLAlchemy est remplacé par un index
JSON (`index.json`). Les fichiers sont copiés sous
``~/.r3con/firmstrike/evidence/<scan_id>/`` avec leur SHA-256 enregistré ;
:meth:`EvidenceStore.get` recalcule l'empreinte à chaque lecture et lève une
erreur en cas d'écart (preuve altérée).
"""

from __future__ import annotations

import hashlib
import json
import os
import uuid
from pathlib import Path
from typing import Any

from modules.firmstrike.core.errors import EvidenceIntegrityError, FirmstrikeError
from modules.firmstrike.core.paths import evidence_dir, evidence_index_path

_CHUNK = 1024 * 1024


def sha256_file(path: Path) -> str:
    """Empreinte SHA-256 d'un fichier (lecture en flux)."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(_CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


class EvidenceStore:
    """Copie, indexe et revérifie des preuves locales."""

    def __init__(self, base_dir: Path | str | None = None) -> None:
        """``base_dir`` par défaut : ``~/.r3con/firmstrike/evidence``."""
        self.base_dir = Path(base_dir).expanduser() if base_dir else evidence_dir()
        self.index_path = (
            self.base_dir / "index.json"
            if base_dir
            else evidence_index_path()
        )

    def _load_index(self) -> dict[str, dict[str, Any]]:
        if not self.index_path.is_file():
            return {}
        data = json.loads(self.index_path.read_text(encoding="utf-8") or "{}")
        return data if isinstance(data, dict) else {}

    def _save_index(self, index: dict[str, dict[str, Any]]) -> None:
        self.index_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.index_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(index, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        os.replace(tmp, self.index_path)

    def store(self, path: Path | str, scan_id: str) -> str:
        """Copie ``path`` dans le magasin pour ``scan_id`` ; renvoie l'id."""
        source = Path(path)
        if not source.is_file():
            raise FirmstrikeError(f"preuve introuvable : {source}")
        digest = sha256_file(source)
        evidence_id = uuid.uuid4().hex
        target_dir = self.base_dir / scan_id
        target_dir.mkdir(parents=True, exist_ok=True)
        destination = target_dir / f"{evidence_id}{source.suffix}"
        destination.write_bytes(source.read_bytes())
        index = self._load_index()
        index[evidence_id] = {
            "scan_id": scan_id,
            "path": str(destination),
            "sha256": digest,
            "size": destination.stat().st_size,
            "original_name": source.name,
        }
        self._save_index(index)
        return evidence_id

    def get(self, evidence_id: str) -> Path:
        """Chemin de la preuve, après revérification de son empreinte."""
        record = self._load_index().get(evidence_id)
        if record is None:
            raise EvidenceIntegrityError(f"identifiant de preuve inconnu : {evidence_id}")
        path = Path(str(record["path"]))
        if not path.is_file():
            raise EvidenceIntegrityError(f"fichier de preuve absent : {path}")
        actual = sha256_file(path)
        if actual != record["sha256"]:
            raise EvidenceIntegrityError(
                f"altération détectée pour {evidence_id} : "
                f"attendu {str(record['sha256'])[:12]}…, trouvé {actual[:12]}…"
            )
        return path

    def verify_all(self) -> list[str]:
        """Identifiants des preuves dont l'empreinte ne correspond plus."""
        corrupted: list[str] = []
        for evidence_id, record in self._load_index().items():
            path = Path(str(record.get("path") or ""))
            if not path.is_file() or sha256_file(path) != record.get("sha256"):
                corrupted.append(evidence_id)
        return corrupted

    def describe(self, evidence_id: str) -> dict[str, Any]:
        """Métadonnées d'une preuve (sans vérification d'empreinte)."""
        return dict(self._load_index().get(evidence_id) or {})
