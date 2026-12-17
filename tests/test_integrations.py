"""Tests for r3con v8.4.0 integrations (AFL++, VirusTotal, SARIF)."""
import json
import tempfile
from pathlib import Path

import pytest
from core.afl_integration import AFLIntegration, FuzzingState, CrashInfo
from modules.threat_intel.virustotal import VirusTotalClient, VTThreatLevel
from core.sarif_export import SARIFExporter, JIRAExporter


class TestAFLIntegration:
    def setup_method(self):
        self.afl = AFLIntegration()

    def test_is_available(self):
        # AFL++ n'est pas forcément installé, mais la méthode ne doit pas planter
        result = self.afl.is_available()
        assert isinstance(result, bool)

    def test_get_stats_empty(self):
        stats = self.afl.get_stats()
        assert stats.total_execs == 0

    def test_get_crashes_empty(self):
        crashes = self.afl.get_crashes()
        assert crashes == []

    def test_get_status(self):
        status = self.afl.get_status()
        assert "state" in status
        assert "running" in status

    def test_analyze_crash(self):
        crash = CrashInfo(
            crash_id="test_crash",
            signal="SIGSEGV",
            faulting_addr="0x401234",
        )
        result = self.afl.analyze_crash(crash)
        assert "classification" in result
        assert "severity" in result


class TestVirusTotalClient:
    def setup_method(self):
        # Utilise une clé factice pour les tests
        self.vt = VirusTotalClient(api_key="test_key")

    def test_classify_hash(self):
        # Test de classification sans faire de requête réelle
        report = self.vt.analyze_hash("d41d8cd98f00b204e9800998ecf8427e")
        assert report.query_type == "hash"

    def test_to_dict(self):
        report = self.vt.analyze_hash("d41d8cd98f00b204e9800998ecf8427e")
        result = self.vt.to_dict(report)
        assert "query" in result
        assert "type" in result
        assert "threat_level" in result


class TestSARIFExporter:
    def setup_method(self):
        self.exporter = SARIFExporter()

    def test_export_basic(self):
        findings = [
            {
                "id": "f1",
                "type": "buffer_overflow",
                "description": "strcpy overflow",
                "severity": "high",
                "cwe": "CWE-120",
                "file": "test.c",
                "line": 42,
            }
        ]
        result = self.exporter.export(findings)
        assert result["version"] == "2.1.0"
        assert "runs" in result
        assert len(result["runs"]) == 1

    def test_export_with_target(self):
        findings = [
            {
                "id": "f1",
                "type": "sql_injection",
                "description": "SQLi in login",
                "severity": "critical",
                "cwe": "CWE-89",
            }
        ]
        result = self.exporter.export(findings, target="/tmp/test")
        assert "runs" in result

    def test_to_json(self):
        findings = [
            {
                "id": "f1",
                "type": "buffer_overflow",
                "description": "Test",
                "severity": "high",
            }
        ]
        json_str = self.exporter.to_json(findings)
        assert isinstance(json_str, str)
        data = json.loads(json_str)
        assert data["version"] == "2.1.0"

    def test_save(self):
        findings = [
            {
                "id": "f1",
                "type": "buffer_overflow",
                "description": "Test",
                "severity": "high",
            }
        ]
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
            output_path = f.name
        try:
            self.exporter.save(findings, output_path)
            assert Path(output_path).is_file()
            data = json.loads(Path(output_path).read_text())
            assert data["version"] == "2.1.0"
        finally:
            Path(output_path).unlink(missing_ok=True)

    def test_severity_to_level(self):
        assert self.exporter._severity_to_level("critical") == "error"
        assert self.exporter._severity_to_level("high") == "error"
        assert self.exporter._severity_to_level("medium") == "warning"
        assert self.exporter._severity_to_level("low") == "note"


class TestJIRAExporter:
    def setup_method(self):
        self.exporter = JIRAExporter()

    def test_export(self):
        findings = [
            {
                "id": "f1",
                "type": "buffer_overflow",
                "description": "strcpy overflow",
                "severity": "high",
                "cwe": "CWE-120",
                "file": "test.c",
                "line": 42,
            }
        ]
        issues = self.exporter.export(findings)
        assert len(issues) == 1
        assert issues[0]["fields"]["project"]["key"] == "SEC"

    def test_severity_to_priority(self):
        assert self.exporter._severity_to_priority("critical")["name"] == "Highest"
        assert self.exporter._severity_to_priority("high")["name"] == "High"
        assert self.exporter._severity_to_priority("medium")["name"] == "Medium"
        assert self.exporter._severity_to_priority("low")["name"] == "Low"

    def test_create_issues_not_configured(self):
        findings = [{"id": "f1", "type": "test", "description": "Test", "severity": "high"}]
        result = self.exporter.create_issues(findings)
        assert "error" in result
