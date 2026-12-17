"""Tests for r3con v8.3.0 Alert System module."""
import pytest
from core.alerts import AlertManager, Alert, AlertSeverity, AlertChannel


class TestAlertManager:
    def setup_method(self):
        self.manager = AlertManager()

    def test_send_findings_alert_no_findings(self):
        result = self.manager.send_findings_alert([])
        assert result.get("sent") is False

    def test_send_findings_alert_below_threshold(self):
        findings = [
            {"id": "f1", "severity": "low", "description": "Low issue"},
        ]
        result = self.manager.send_findings_alert(findings, min_severity=AlertSeverity.HIGH)
        assert result.get("sent") is False

    def test_send_findings_alert_above_threshold(self):
        findings = [
            {"id": "f1", "severity": "critical", "description": "Critical issue"},
        ]
        # Sans webhook configuré, l'envoi échoue mais ne lève pas d'exception
        result = self.manager.send_findings_alert(findings, min_severity=AlertSeverity.HIGH)
        assert isinstance(result, dict)

    def test_send_alert_no_webhooks(self):
        alert = Alert(
            title="Test Alert",
            message="Test message",
            severity=AlertSeverity.HIGH,
        )
        result = self.manager.send_alert(alert, [AlertChannel.SLACK])
        assert result["slack"] is False

    def test_alert_creation(self):
        alert = Alert(
            title="Test",
            message="Test message",
            severity=AlertSeverity.CRITICAL,
            findings=[{"id": "f1", "severity": "critical"}],
        )
        assert alert.title == "Test"
        assert alert.severity == AlertSeverity.CRITICAL
        assert len(alert.findings) == 1
