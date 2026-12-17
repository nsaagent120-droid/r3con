"""Tests for r3con v8.0.0 AI features."""
import json
import tempfile
from pathlib import Path

import pytest

from core.ai_finding_analyzer import AIFindingAnalyzer, FindingAnalysis
from modules.ai.smart_rag import SmartRAG


class TestAIFindingAnalyzer:
    def setup_method(self):
        self.analyzer = AIFindingAnalyzer()

    def test_classify_buffer_overflow(self):
        finding = {
            "id": "f1",
            "description": "strcpy buffer overflow in parse_header",
            "code": "strcpy(buf, input);",
            "severity": "high",
        }
        analysis = self.analyzer.analyze(finding)
        assert analysis.vulnerability_type == "buffer_overflow"

    def test_classify_sql_injection(self):
        finding = {
            "id": "f2",
            "description": "SQL injection in login",
            "code": "execute('SELECT * FROM users WHERE id=' + user_input)",
            "severity": "critical",
        }
        analysis = self.analyzer.analyze(finding)
        assert analysis.vulnerability_type == "sql_injection"

    def test_classify_command_injection(self):
        finding = {
            "id": "f3",
            "description": "OS command injection",
            "code": "system(user_input);",
            "severity": "critical",
        }
        analysis = self.analyzer.analyze(finding)
        assert analysis.vulnerability_type == "command_injection"

    def test_analyze_unknown(self):
        finding = {
            "id": "f4",
            "description": "Some random issue",
            "severity": "low",
        }
        analysis = self.analyzer.analyze(finding)
        assert analysis.vulnerability_type == "unknown"
        assert analysis.confidence < 0.8

    def test_poc_generation(self):
        finding = {
            "id": "f5",
            "description": "buffer overflow",
            "code": "strcpy(buf, input);",
            "severity": "high",
        }
        analysis = self.analyzer.analyze(finding)
        assert len(analysis.poc_template) > 0

    def test_remediation_generation(self):
        finding = {
            "id": "f6",
            "description": "buffer overflow",
            "code": "strcpy(buf, input);",
            "severity": "high",
        }
        analysis = self.analyzer.analyze(finding)
        assert len(analysis.remediation) > 0

    def test_to_dict(self):
        finding = {
            "id": "f7",
            "description": "SQL injection",
            "code": "execute('SELECT * FROM users WHERE id=' + user_input)",
            "severity": "critical",
        }
        analysis = self.analyzer.analyze(finding)
        result = self.analyzer.to_dict(analysis)
        assert "vulnerability_type" in result
        assert "root_cause" in result
        assert "poc_template" in result
        assert "remediation" in result

    def test_analyze_batch(self):
        findings = [
            {"id": "f1", "description": "strcpy overflow", "code": "strcpy(buf, input);", "severity": "high"},
            {"id": "f2", "description": "SQL injection", "code": "execute('SELECT * FROM users WHERE id=' + user_input)", "severity": "critical"},
        ]
        analyses = self.analyzer.analyze_batch(findings)
        assert len(analyses) == 2


class TestSmartRAG:
    def setup_method(self):
        self.rag = SmartRAG()

    def test_add_document(self):
        self.rag.add_document("doc1", "buffer overflow strcpy vulnerability")
        assert len(self.rag.documents) == 1

    def test_add_findings(self):
        findings = [
            {"id": "f1", "type": "buffer_overflow", "description": "strcpy overflow", "code": "strcpy(buf, input);", "severity": "high"},
            {"id": "f2", "type": "sql_injection", "description": "SQL injection in login", "code": "execute('SELECT * FROM users WHERE id=' + user_input)", "severity": "critical"},
        ]
        self.rag.add_findings(findings)
        assert len(self.rag.documents) == 2

    def test_build_index(self):
        self.rag.add_document("doc1", "buffer overflow strcpy vulnerability")
        self.rag.add_document("doc2", "SQL injection in login form")
        self.rag.build_index()
        assert len(self.rag.embeddings) == 2
        assert len(self.rag.idf) > 0

    def test_search(self):
        self.rag.add_document("doc1", "buffer overflow strcpy vulnerability in parse_header")
        self.rag.add_document("doc2", "SQL injection in login form")
        self.rag.build_index()
        results = self.rag.search("buffer overflow strcpy")
        assert len(results) > 0
        assert results[0]["id"] == "doc1"

    def test_search_no_results(self):
        self.rag.add_document("doc1", "buffer overflow strcpy vulnerability")
        self.rag.build_index()
        results = self.rag.search("network packet analysis")
        assert len(results) == 0

    def test_query(self):
        findings = [
            {"id": "f1", "type": "buffer_overflow", "description": "strcpy overflow in parse_header", "code": "strcpy(buf, input);", "severity": "high"},
        ]
        self.rag.add_findings(findings)
        self.rag.build_index()
        result = self.rag.query("buffer overflow")
        assert result["status"] == "ok"
        assert "answer" in result
        assert "sources" in result

    def test_get_stats(self):
        self.rag.add_document("doc1", "buffer overflow strcpy vulnerability")
        stats = self.rag.get_stats()
        assert stats["total_documents"] == 1
        assert "vocabulary_size" in stats
