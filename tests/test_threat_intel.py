"""Tests for r3con v8.2.0 Threat Intelligence module."""
import json
import tempfile
from pathlib import Path

import pytest
from modules.threat_intel.feed import ThreatIntelFeed, IOCType, ThreatLevel, IOC


class TestThreatIntelFeed:
    def setup_method(self):
        self.temp_dir = tempfile.mkdtemp()
        self.feed = ThreatIntelFeed(cache_dir=self.temp_dir)

    def test_classify_ip(self):
        result = self.feed._classify_ioc("192.168.1.1")
        assert result == IOCType.IP

    def test_classify_domain(self):
        result = self.feed._classify_ioc("example.com")
        assert result == IOCType.DOMAIN

    def test_classify_url(self):
        result = self.feed._classify_ioc("https://example.com")
        assert result == IOCType.URL

    def test_classify_md5(self):
        result = self.feed._classify_ioc("d41d8cd98f00b204e9800998ecf8427e")
        assert result == IOCType.FILE_HASH

    def test_classify_sha256(self):
        result = self.feed._classify_ioc("a" * 64)
        assert result == IOCType.FILE_HASH

    def test_classify_cve(self):
        result = self.feed._classify_ioc("CVE-2021-44228")
        assert result == IOCType.CVE

    def test_search_not_found(self):
        result = self.feed.search("nonexistent.example.com")
        assert result.found is False

    def test_add_and_search_ioc(self):
        self.feed.add_ioc(
            value="192.168.1.100",
            ioc_type=IOCType.IP,
            threat_level=ThreatLevel.HIGH,
            source="test",
            description="Test IOC",
        )
        result = self.feed.search("192.168.1.100")
        assert result.found is True
        assert len(result.iocs) > 0

    def test_enrich_findings(self):
        self.feed.add_ioc(
            value="d41d8cd98f00b204e9800998ecf8427e",
            ioc_type=IOCType.FILE_HASH,
            threat_level=ThreatLevel.CRITICAL,
            source="test",
        )
        findings = [
            {"id": "f1", "target_hash": "d41d8cd98f00b204e9800998ecf8427e", "description": "Test"},
        ]
        enriched = self.feed.enrich_findings(findings)
        assert "threat_intel" in enriched[0]

    def test_get_feed_status(self):
        status = self.feed.get_feed_status()
        assert "cache_dir" in status
        assert "total_iocs" in status
        assert "by_type" in status

    def test_local_feed_persistence(self):
        self.feed.add_ioc(
            value="10.0.0.1",
            ioc_type=IOCType.IP,
            threat_level=ThreatLevel.MEDIUM,
        )
        # Recrée le feed pour tester la persistance
        feed2 = ThreatIntelFeed(cache_dir=self.temp_dir)
        result = feed2.search("10.0.0.1")
        assert result.found is True
