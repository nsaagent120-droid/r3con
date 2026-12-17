"""Scheduled Scans v8.5.0
Scans périodiques automatiques avec planification.

Fonctionnalités :
- Planification de scans (cron-like)
- Historique des scans programmés
- Notifications automatiques
- Gestion des erreurs et retry
"""
from __future__ import annotations

import json
import time
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum


class ScanStatus(Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class ScanFrequency(Enum):
    HOURLY = "hourly"
    DAILY = "daily"
    WEEKLY = "weekly"
    MONTHLY = "monthly"


@dataclass
class ScheduledScan:
    """Scan programmé."""
    scan_id: str
    target: str
    profile: str
    frequency: ScanFrequency
    next_run: str
    last_run: str = ""
    status: ScanStatus = ScanStatus.PENDING
    findings_count: int = 0
    created_at: str = ""
    enabled: bool = True


class ScanScheduler:
    """Planificateur de scans."""

    def __init__(self, storage_dir: Optional[str] = None):
        if storage_dir:
            self.storage_dir = Path(storage_dir)
        else:
            self.storage_dir = Path.home() / ".r3con" / "scheduled_scans"
        self.storage_dir.mkdir(parents=True, exist_ok=True)
        self.scans: Dict[str, ScheduledScan] = {}
        self._load_scans()
        self._running = False
        self._thread: Optional[threading.Thread] = None

    def _load_scans(self) -> None:
        """Charge les scans programmés."""
        index_file = self.storage_dir / "index.json"
        if index_file.is_file():
            try:
                data = json.loads(index_file.read_text(encoding="utf-8"))
                for item in data:
                    scan = ScheduledScan(
                        scan_id=item["scan_id"],
                        target=item["target"],
                        profile=item["profile"],
                        frequency=ScanFrequency(item["frequency"]),
                        next_run=item["next_run"],
                        last_run=item.get("last_run", ""),
                        status=ScanStatus(item.get("status", "pending")),
                        findings_count=item.get("findings_count", 0),
                        created_at=item.get("created_at", ""),
                        enabled=item.get("enabled", True),
                    )
                    self.scans[scan.scan_id] = scan
            except (json.JSONDecodeError, KeyError, OSError):
                pass

    def _save_scans(self) -> None:
        """Sauvegarde les scans programmés."""
        data = []
        for scan in self.scans.values():
            data.append({
                "scan_id": scan.scan_id,
                "target": scan.target,
                "profile": scan.profile,
                "frequency": scan.frequency.value,
                "next_run": scan.next_run,
                "last_run": scan.last_run,
                "status": scan.status.value,
                "findings_count": scan.findings_count,
                "created_at": scan.created_at,
                "enabled": scan.enabled,
            })
        index_file = self.storage_dir / "index.json"
        index_file.write_text(json.dumps(data, indent=2), encoding="utf-8")

    def schedule_scan(self, target: str, profile: str = "auto",
                      frequency: ScanFrequency = ScanFrequency.DAILY,
                      start_time: Optional[str] = None) -> str:
        """Programme un nouveau scan."""
        import uuid

        scan_id = str(uuid.uuid4())[:8]

        if start_time:
            next_run = start_time
        else:
            next_run = self._calculate_next_run(frequency)

        scan = ScheduledScan(
            scan_id=scan_id,
            target=target,
            profile=profile,
            frequency=frequency,
            next_run=next_run,
            created_at=datetime.now().isoformat(),
        )

        self.scans[scan_id] = scan
        self._save_scans()

        return scan_id

    def cancel_scan(self, scan_id: str) -> bool:
        """Annule un scan programmé."""
        if scan_id in self.scans:
            self.scans[scan_id].enabled = False
            self.scans[scan_id].status = ScanStatus.CANCELLED
            self._save_scans()
            return True
        return False

    def delete_scan(self, scan_id: str) -> bool:
        """Supprime un scan programmé."""
        if scan_id in self.scans:
            del self.scans[scan_id]
            self._save_scans()
            return True
        return False

    def list_scans(self) -> List[Dict[str, Any]]:
        """Liste les scans programmés."""
        return [
            {
                "scan_id": s.scan_id,
                "target": s.target,
                "profile": s.profile,
                "frequency": s.frequency.value,
                "next_run": s.next_run,
                "last_run": s.last_run,
                "status": s.status.value,
                "findings_count": s.findings_count,
                "enabled": s.enabled,
            }
            for s in self.scans.values()
        ]

    def get_due_scans(self) -> List[ScheduledScan]:
        """Retourne les scans à exécuter."""
        now = datetime.now()
        due = []
        for scan in self.scans.values():
            if not scan.enabled:
                continue
            try:
                next_run = datetime.fromisoformat(scan.next_run)
                if next_run <= now:
                    due.append(scan)
            except ValueError:
                continue
        return due

    def run_due_scans(self) -> List[Dict[str, Any]]:
        """Exécute les scans dus."""
        results = []
        due_scans = self.get_due_scans()

        for scan in due_scans:
            scan.status = ScanStatus.RUNNING
            scan.last_run = datetime.now().isoformat()

            try:
                # Exécute le scan
                from modules.orchestration.unified import UnifiedOrchestrator
                orchestrator = UnifiedOrchestrator(
                    target=scan.target,
                    profile=scan.profile,
                    cache_enabled=True,
                )
                result = orchestrator.run()

                scan.findings_count = len(result.get("findings", []))
                scan.status = ScanStatus.COMPLETED

                # Planifie le prochain scan
                scan.next_run = self._calculate_next_run(scan.frequency)

            except Exception as exc:
                scan.status = ScanStatus.FAILED
                results.append({
                    "scan_id": scan.scan_id,
                    "status": "failed",
                    "error": str(exc)[:200],
                })

            results.append({
                "scan_id": scan.scan_id,
                "status": scan.status.value,
                "findings_count": scan.findings_count,
            })

        self._save_scans()
        return results

    def start_scheduler(self, interval_seconds: int = 60) -> None:
        """Démarre le planificateur en arrière-plan."""
        if self._running:
            return

        self._running = True

        def _run_loop():
            while self._running:
                self.run_due_scans()
                time.sleep(interval_seconds)

        self._thread = threading.Thread(target=_run_loop, daemon=True)
        self._thread.start()

    def stop_scheduler(self) -> None:
        """Arrête le planificateur."""
        self._running = False
        if self._thread:
            self._thread.join(timeout=5)

    def _calculate_next_run(self, frequency: ScanFrequency) -> str:
        """Calcule la prochaine exécution."""
        now = datetime.now()

        if frequency == ScanFrequency.HOURLY:
            next_run = now + timedelta(hours=1)
        elif frequency == ScanFrequency.DAILY:
            next_run = now + timedelta(days=1)
        elif frequency == ScanFrequency.WEEKLY:
            next_run = now + timedelta(weeks=1)
        elif frequency == ScanFrequency.MONTHLY:
            next_run = now + timedelta(days=30)
        else:
            next_run = now + timedelta(days=1)

        return next_run.isoformat()

    def get_status(self) -> Dict[str, Any]:
        """Retourne le statut du planificateur."""
        return {
            "running": self._running,
            "total_scans": len(self.scans),
            "enabled_scans": len([s for s in self.scans.values() if s.enabled]),
            "pending_scans": len([s for s in self.scans.values() if s.status == ScanStatus.PENDING]),
            "completed_scans": len([s for s in self.scans.values() if s.status == ScanStatus.COMPLETED]),
            "failed_scans": len([s for s in self.scans.values() if s.status == ScanStatus.FAILED]),
        }
