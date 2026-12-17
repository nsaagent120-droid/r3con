"""Tests for r3con v8.0.0 advanced features."""
import json
import tempfile
from pathlib import Path

import pytest

from core.cross_domain_correlator import CrossDomainCorrelator, Correlation
from core.risk_scorer import RiskScorer, RiskScore
from modules.threat_intel import ThreatIntelFeed
from plugins.marketplace import PluginMarketplace, PluginMetadata


class TestCrossDomainCorrelator:
    def setup_method(self):
        self.correlator = CrossDomainCorrelator()

    def test_index_findings(self):
        findings = [{"id": "f1", "description": "strcpy buffer overflow", "severity": "high"}]
        self.correlator.index_findings("source", findings)
        assert len(self.correlator.findings_index["source"]) == 1

    def test_correlate_source_to_binary(self):
        source_findings = [
            {"id": "s1", "description": "strcpy overflow", "severity": "high", "cwe": "CWE-120"}
        ]
        binary_findings = [
            {"id": "b1", "description": "buffer_overflow in main", "severity": "high", "cwe": "CWE-120"}
        ]
        self.correlator.index_findings("source", source_findings)
        self.correlator.index_findings("binary", binary_findings)
        correlations = self.correlator.correlate_all()
        assert len(correlations) > 0
        assert correlations[0].source_domain == "source"
        assert correlations[0].target_domain == "binary"

    def test_correlation_confidence(self):
        finding1 = {"id": "f1", "description": "strcpy", "severity": "critical", "cwe": "CWE-120"}
        finding2 = {"id": "f2", "description": "buffer_overflow", "severity": "critical", "cwe": "CWE-120"}
        confidence = self.correlator._compute_confidence(finding1, finding2)
        assert confidence > 0.5

    def test_attack_chains(self):
        source_findings = [
            {"id": "s1", "description": "strcpy overflow", "severity": "high", "cwe": "CWE-120"}
        ]
        binary_findings = [
            {"id": "b1", "description": "buffer_overflow in main", "severity": "high", "cwe": "CWE-120"}
        ]
        self.correlator.index_findings("source", source_findings)
        self.correlator.index_findings("binary", binary_findings)
        self.correlator.correlate_all()
        chains = self.correlator.get_attack_chains()
        assert isinstance(chains, list)

    def test_to_dict(self):
        source_findings = [
            {"id": "s1", "description": "strcpy overflow", "severity": "high", "cwe": "CWE-120"}
        ]
        binary_findings = [
            {"id": "b1", "description": "buffer_overflow", "severity": "high", "cwe": "CWE-120"}
        ]
        self.correlator.index_findings("source", source_findings)
        self.correlator.index_findings("binary", binary_findings)
        self.correlator.correlate_all()
        result = self.correlator.to_dict()
        assert "correlations" in result
        assert "attack_chains" in result
        assert "total_correlations" in result


class TestRiskScorer:
    def setup_method(self):
        self.scorer = RiskScorer()

    def test_score_finding_basic(self):
        finding = {
            "id": "f1",
            "description": "SQL Injection",
            "severity": "critical",
            "exploitability": "likely",
            "cwe": "CWE-89",
        }
        score = self.scorer.score_finding(finding, domain="source")
        assert score.overall_score > 50
        assert score.priority in ("critical", "high")
        assert "recommendations" in score.to_dict() if hasattr(score, "to_dict") else True

    def test_score_finding_low_severity(self):
        finding = {
            "id": "f2",
            "description": "Info leak",
            "severity": "low",
            "exploitability": "unknown",
            "cwe": "CWE-200",
        }
        score = self.scorer.score_finding(finding, domain="source")
        assert score.overall_score < 50
        assert score.priority == "low"

    def test_rank_findings(self):
        findings = [
            {"id": "f1", "description": "SQLi", "severity": "critical", "exploitability": "confirmed", "cwe": "CWE-89"},
            {"id": "f2", "description": "Info", "severity": "low", "exploitability": "unknown", "cwe": "CWE-200"},
            {"id": "f3", "description": "Buffer overflow", "severity": "high", "exploitability": "likely", "cwe": "CWE-120"},
        ]
        ranked = self.scorer.rank_findings(findings, domain="source")
        assert len(ranked) == 3
        assert ranked[0].overall_score >= ranked[1].overall_score

    def test_to_dict(self):
        finding = {"id": "f1", "description": "test", "severity": "high", "cwe": "CWE-79"}
        result = self.scorer.to_dict(finding, domain="web")
        assert "overall_score" in result
        assert "priority" in result
        assert "factors" in result


class TestThreatIntelFeed:
    def setup_method(self):
        self.temp_dir = tempfile.mkdtemp()
        self.feed = ThreatIntelFeed(cache_dir=self.temp_dir)

    def test_lookup_hash_not_found(self):
        result = self.feed.lookup_hash("a" * 64)
        assert result["known_malware"] is False

    def test_lookup_hash_found(self):
        # Create a local malware hash DB
        db_file = Path(self.temp_dir) / "malware_hashes.json"
        db_data = {"a" * 64: {"name": "TestMalware", "type": "trojan"}}
        db_file.write_text(json.dumps(db_data))
        # Reload feed
        self.feed = ThreatIntelFeed(cache_dir=self.temp_dir)
        result = self.feed.lookup_hash("a" * 64)
        assert result["known_malware"] is True
        assert result["details"]["name"] == "TestMalware"

    def test_lookup_cve_not_found(self):
        result = self.feed.lookup_cve("CWE-9999")
        assert result["found"] is False

    def test_enrich_finding(self):
        finding = {"id": "f1", "cwe": "CWE-89", "description": "SQLi"}
        enriched = self.feed.enrich_finding(finding)
        assert enriched["id"] == "f1"

    def test_feed_status(self):
        status = self.feed.get_feed_status()
        assert "cache_dir" in status
        assert "mitre_loaded" in status


class TestPluginMarketplace:
    def setup_method(self):
        self.temp_dir = tempfile.mkdtemp()
        self.marketplace = PluginMarketplace(registry_dir=self.temp_dir)

    def test_list_available_empty(self):
        available = self.marketplace.list_available()
        assert available == []

    def test_list_loaded_empty(self):
        loaded = self.marketplace.list_loaded()
        assert loaded == []

    def test_register_plugin(self):
        metadata = PluginMetadata(
            name="test_plugin",
            version="1.0.0",
            author="test",
            description="A test plugin",
            entry_point="main.py",
        )
        # Create a mock module
        class MockModule:
            @staticmethod
            def initialize(config):
                return MockPlugin()

        class MockPlugin:
            def analyze(self, target, **kwargs):
                return {"status": "ok", "target": target}

        module = MockModule()
        self.marketplace.register_plugin(metadata, module)
        assert "test_plugin" in self.marketplace.plugins

    def test_plugin_run(self):
        metadata = PluginMetadata(
            name="test_plugin",
            version="1.0.0",
            author="test",
            description="A test plugin",
            entry_point="main.py",
        )
        class MockModule:
            @staticmethod
            def initialize(config):
                return MockPlugin()

        class MockPlugin:
            def analyze(self, target, **kwargs):
                return {"status": "ok", "target": target}

        self.marketplace.register_plugin(metadata, MockModule())
        plugin = self.marketplace.get_plugin("test_plugin")
        assert plugin is not None
        plugin.initialize()
        result = plugin.run("/tmp/test")
        assert result["status"] == "ok"
