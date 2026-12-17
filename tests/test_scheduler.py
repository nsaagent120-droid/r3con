"""Tests for r3con v8.5.0 Scheduler module."""
import tempfile
import time
from pathlib import Path

import pytest
from core.scheduler import ScanScheduler, ScanFrequency, ScanStatus


class TestScanScheduler:
    def setup_method(self):
        self.temp_dir = tempfile.mkdtemp()
        self.scheduler = ScanScheduler(storage_dir=self.temp_dir)

    def test_schedule_scan(self):
        scan_id = self.scheduler.schedule_scan(
            target="/tmp/test",
            profile="auto",
            frequency=ScanFrequency.DAILY,
        )
        assert scan_id in self.scheduler.scans

    def test_cancel_scan(self):
        scan_id = self.scheduler.schedule_scan(
            target="/tmp/test",
            frequency=ScanFrequency.DAILY,
        )
        result = self.scheduler.cancel_scan(scan_id)
        assert result is True
        assert self.scheduler.scans[scan_id].enabled is False

    def test_delete_scan(self):
        scan_id = self.scheduler.schedule_scan(
            target="/tmp/test",
            frequency=ScanFrequency.DAILY,
        )
        result = self.scheduler.delete_scan(scan_id)
        assert result is True
        assert scan_id not in self.scheduler.scans

    def test_list_scans(self):
        self.scheduler.schedule_scan(target="/tmp/test1", frequency=ScanFrequency.DAILY)
        self.scheduler.schedule_scan(target="/tmp/test2", frequency=ScanFrequency.WEEKLY)
        scans = self.scheduler.list_scans()
        assert len(scans) == 2

    def test_get_due_scans(self):
        # Programme un scan avec une date passée
        scan_id = self.scheduler.schedule_scan(
            target="/tmp/test",
            frequency=ScanFrequency.DAILY,
            start_time="2020-01-01T00:00:00",
        )
        due = self.scheduler.get_due_scans()
        assert len(due) > 0

    def test_get_status(self):
        self.scheduler.schedule_scan(target="/tmp/test", frequency=ScanFrequency.DAILY)
        status = self.scheduler.get_status()
        assert "running" in status
        assert "total_scans" in status
        assert status["total_scans"] == 1

    def test_persistence(self):
        scan_id = self.scheduler.schedule_scan(
            target="/tmp/test",
            frequency=ScanFrequency.DAILY,
        )
        # Recrée le scheduler pour tester la persistance
        scheduler2 = ScanScheduler(storage_dir=self.temp_dir)
        assert scan_id in scheduler2.scans

    def test_calculate_next_run(self):
        next_run = self.scheduler._calculate_next_run(ScanFrequency.HOURLY)
        assert isinstance(next_run, str)
        # Vérifie que c'est dans le futur
        from datetime import datetime
        next_dt = datetime.fromisoformat(next_run)
        assert next_dt > datetime.now()
