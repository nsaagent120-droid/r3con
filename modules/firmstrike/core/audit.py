"""Journal d'audit inviolable (chaîne SHA-256 + signature GPG).

Adapté de FIRMSTRIKE (amont) pour r3con : au lieu d'une base SQLAlchemy
(``firmstrike.core.db``), le journal est un fichier **JSONL append-only**.
Chaque entrée porte ``hash = SHA-256(champs + hash précédent)`` et une
signature détachée GPG de ce hash. :meth:`AuditLogger.verify` rejoue la
chaîne et revérifie chaque signature : toute modification, suppression ou
signature forgée est détectée (fail-closed).
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from modules.firmstrike.core.errors import AuditIntegrityError
from modules.firmstrike.core.paths import audit_log_path
from modules.firmstrike.core.signing import GpgSignatureProvider, SignatureProvider

GENESIS_HASH = "0" * 64


@dataclass(frozen=True)
class AuditEntry:
    """Une entrée du journal (sérialisée en une ligne JSON)."""

    id: int
    timestamp: dt.datetime
    action: str
    target: str
    decision: str
    reason: str
    hash: str
    signature: str
    scan_id: str | None = None


@dataclass(frozen=True)
class VerificationReport:
    """Résultat de :meth:`AuditLogger.verify`."""

    ok: bool
    checked: int
    errors: list[str] = field(default_factory=list)


def compute_hash(
    *,
    timestamp: dt.datetime,
    scan_id: str | None,
    action: str,
    target: str,
    decision: str,
    reason: str,
    previous_hash: str,
) -> str:
    """Calcule le hash de chaîne d'une entrée (mêmes champs que l'amont)."""
    payload = "|".join(
        [
            timestamp.isoformat(),
            scan_id or "",
            action,
            target,
            decision,
            reason,
            previous_hash,
        ]
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class AuditLogger:
    """Écrit/relit/vérifie un journal JSONL chaîné."""

    def __init__(
        self,
        path: Path | str | None = None,
        *,
        provider: SignatureProvider | None = None,
        sign: bool = True,
    ) -> None:
        """``path`` par défaut : ``~/.r3con/firmstrike/audit.jsonl``.

        ``sign=False`` conserve la chaîne de hachage sans appel GPG (utile en
        environnement sans clé) : le rapport indique alors « non signé ».
        """
        self.path = Path(path).expanduser() if path else audit_log_path()
        self.provider: SignatureProvider = provider or GpgSignatureProvider()
        self.sign = sign

    @classmethod
    def default(cls) -> AuditLogger:
        """Journal par défaut (signé si GPG est disponible)."""
        return cls()

    @classmethod
    def on_path(
        cls, db_path: Path | str, *, provider: SignatureProvider | None = None
    ) -> AuditLogger:
        """Compatibilité amont : ``on_path`` accepte un chemin de fichier."""
        return cls(db_path, provider=provider)

    def _read_raw(self) -> list[dict[str, Any]]:
        if not self.path.is_file():
            return []
        rows: list[dict[str, Any]] = []
        for line in self.path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            rows.append(json.loads(line))
        return rows

    def entries(self) -> list[AuditEntry]:
        """Toutes les entrées, dans l'ordre de la chaîne."""
        entries: list[AuditEntry] = []
        for row in self._read_raw():
            entries.append(
                AuditEntry(
                    id=int(row["id"]),
                    timestamp=dt.datetime.fromisoformat(row["timestamp"]),
                    action=str(row["action"]),
                    target=str(row["target"]),
                    decision=str(row["decision"]),
                    reason=str(row.get("reason") or ""),
                    hash=str(row["hash"]),
                    signature=str(row.get("signature") or ""),
                    scan_id=row.get("scan_id"),
                )
            )
        return entries

    def last_hash(self) -> str:
        """Hash de la dernière entrée (``GENESIS_HASH`` si journal vide)."""
        rows = self._read_raw()
        return str(rows[-1]["hash"]) if rows else GENESIS_HASH

    def log(
        self,
        action: str,
        target: str,
        decision: str,
        reason: str = "",
        *,
        scan_id: str | None = None,
        timestamp: dt.datetime | None = None,
    ) -> AuditEntry:
        """Ajoute une entrée (signée si possible) et la renvoie."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        rows = self._read_raw()
        previous = str(rows[-1]["hash"]) if rows else GENESIS_HASH
        last_id = int(rows[-1]["id"]) if rows else 0
        moment = timestamp or dt.datetime.now(dt.UTC)
        digest = compute_hash(
            timestamp=moment,
            scan_id=scan_id,
            action=action,
            target=target,
            decision=decision,
            reason=reason,
            previous_hash=previous,
        )
        signature = ""
        if self.sign:
            signature = self.provider.sign(digest.encode("utf-8")).decode(
                "utf-8", errors="replace"
            )
        entry = AuditEntry(
            id=last_id + 1,
            timestamp=moment,
            action=action,
            target=target,
            decision=decision,
            reason=reason,
            hash=digest,
            signature=signature,
            scan_id=scan_id,
        )
        record = {
            "id": entry.id,
            "timestamp": entry.timestamp.isoformat(),
            "scan_id": entry.scan_id,
            "action": entry.action,
            "target": entry.target,
            "decision": entry.decision,
            "reason": entry.reason,
            "hash": entry.hash,
            "signature": entry.signature,
        }
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        return entry

    def verify(self) -> VerificationReport:
        """Rejoue la chaîne et vérifie chaque signature (fail-closed)."""
        entries = self.entries()
        if not entries:
            return VerificationReport(ok=True, checked=0, errors=[])
        previous = GENESIS_HASH
        for entry in entries:
            expected = compute_hash(
                timestamp=entry.timestamp,
                scan_id=entry.scan_id,
                action=entry.action,
                target=entry.target,
                decision=entry.decision,
                reason=entry.reason,
                previous_hash=previous,
            )
            if entry.hash != expected:
                return VerificationReport(
                    ok=False,
                    checked=len(entries),
                    errors=[
                        f"chaîne rompue à l'entrée #{entry.id} : "
                        "le hash stocké ne correspond pas au contenu"
                    ],
                )
            previous = entry.hash
        if not self.sign:
            return VerificationReport(
                ok=True,
                checked=len(entries),
                errors=["journal non signé (mode sans GPG) — chaîne vérifiée seulement"],
            )
        for entry in entries:
            if not entry.signature:
                return VerificationReport(
                    ok=False,
                    checked=len(entries),
                    errors=[f"signature absente à l'entrée #{entry.id}"],
                )
            try:
                valid = self.provider.verify(
                    entry.hash.encode("utf-8"), entry.signature.encode("utf-8")
                )
            except Exception as exc:  # fail-closed : toute erreur est fatale
                return VerificationReport(
                    ok=False,
                    checked=len(entries),
                    errors=[f"vérification de signature échouée à l'entrée #{entry.id} : {exc}"],
                )
            if not valid:
                return VerificationReport(
                    ok=False,
                    checked=len(entries),
                    errors=[f"signature invalide à l'entrée #{entry.id}"],
                )
        return VerificationReport(ok=True, checked=len(entries), errors=[])

    def export_json(self) -> list[dict[str, Any]]:
        """Toutes les entrées en dictionnaires sérialisables."""
        return self._read_raw()


def verify_or_raise(logger: AuditLogger) -> VerificationReport:
    """Vérifie la chaîne et lève :class:`AuditIntegrityError` en cas d'échec."""
    report = logger.verify()
    if not report.ok:
        raise AuditIntegrityError("; ".join(report.errors))
    return report
