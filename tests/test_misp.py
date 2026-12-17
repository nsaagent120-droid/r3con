"""Tests for r3con v8.5.0 MISP Integration module."""
import pytest
from modules.threat_intel.misp import MISPClient, MISPThreatLevel, MISPEvent


class TestMISPClient:
    def setup_method(self):
        # Utilise des identifiants factices pour les tests
        self.client = MISPClient(
            url="https://misp.example.com",
            api_key="test_key",
            verify_ssl=False,
        )

    def test_search_ioc_not_connected(self):
        # Sans serveur MISP, la recherche retourne vide
        result = self.client.search_ioc("192.168.1.1")
        assert isinstance(result, list)

    def test_search_by_tag_not_connected(self):
        result = self.client.search_by_tag("malware")
        assert isinstance(result, list)

    def test_add_ioc_not_connected(self):
        result = self.client.add_ioc("sha256", "a" * 64)
        assert result is None

    def test_get_event_not_connected(self):
        result = self.client.get_event("1")
        assert result is None

    def test_sync_findings_not_connected(self):
        findings = [
            {"id": "f1", "type": "malware", "target_hash": "a" * 64, "description": "Test"},
        ]
        result = self.client.sync_findings(findings)
        assert "synced" in result
        assert "errors" in result

    def test_get_server_status_not_connected(self):
        status = self.client.get_server_status()
        assert status["connected"] is False

    def test_finding_to_ioc_type_hash(self):
        finding = {"type": "malware", "target_hash": "a" * 64}
        result = self.client._finding_to_ioc_type(finding)
        assert result == "sha256"

    def test_finding_to_ioc_type_ip(self):
        finding = {"type": "network", "description": "C2 server"}
        result = self.client._finding_to_ioc_type(finding)
        assert result is None

    def test_threat_level_enum(self):
        assert MISPThreatLevel.LOW.value == "1"
        assert MISPThreatLevel.CRITICAL.value == "4"
