"""Tests for r3con v8.2.0 Attack Graph module."""
import pytest
from core.attack_graph import AttackGraph, AttackGraphBuilder, NodeType, EdgeType


class TestAttackGraph:
    def setup_method(self):
        self.graph = AttackGraph()

    def test_add_node(self):
        self.graph.add_node("n1", "Test Node", NodeType.VULNERABILITY, "high")
        assert "n1" in self.graph.nodes
        assert self.graph.nodes["n1"].label == "Test Node"

    def test_add_edge(self):
        self.graph.add_node("n1", "Node 1", NodeType.ENTRY_POINT)
        self.graph.add_node("n2", "Node 2", NodeType.TARGET)
        self.graph.add_edge("n1", "n2", EdgeType.LEADS_TO)
        assert len(self.graph.edges) == 1

    def test_get_entry_points(self):
        self.graph.add_node("n1", "Entry", NodeType.ENTRY_POINT)
        self.graph.add_node("n2", "Vuln", NodeType.VULNERABILITY)
        entries = self.graph.get_entry_points()
        assert len(entries) == 1
        assert entries[0].id == "n1"

    def test_get_critical_path(self):
        self.graph.add_node("n1", "Critical", NodeType.VULNERABILITY, "critical")
        self.graph.add_node("n2", "High", NodeType.VULNERABILITY, "high")
        critical = self.graph.get_critical_path()
        assert "n1" in critical
        assert "n2" not in critical

    def test_to_dict(self):
        self.graph.add_node("n1", "Node 1", NodeType.ENTRY_POINT)
        self.graph.add_node("n2", "Node 2", NodeType.TARGET)
        self.graph.add_edge("n1", "n2", EdgeType.LEADS_TO)
        result = self.graph.to_dict()
        assert "nodes" in result
        assert "edges" in result
        assert "stats" in result
        assert result["stats"]["total_nodes"] == 2

    def test_to_html(self):
        self.graph.add_node("n1", "Node 1", NodeType.ENTRY_POINT)
        self.graph.add_node("n2", "Node 2", NodeType.TARGET)
        self.graph.add_edge("n1", "n2", EdgeType.LEADS_TO)
        html = self.graph.to_html("Test Graph")
        assert "<!DOCTYPE html>" in html
        assert "Test Graph" in html


class TestAttackGraphBuilder:
    def setup_method(self):
        self.builder = AttackGraphBuilder()

    def test_build_from_correlations(self):
        correlations = [
            {
                "source_finding": "f1",
                "target_finding": "f2",
                "source_domain": "source",
                "target_domain": "binary",
                "type": "taint",
                "confidence": 0.8,
                "description": "Test correlation",
            }
        ]
        graph = self.builder.build_from_correlations(correlations)
        assert len(graph.nodes) == 2
        assert len(graph.edges) == 1

    def test_build_from_findings(self):
        findings = [
            {"id": "f1", "type": "buffer_overflow", "description": "Test", "severity": "high"},
            {"id": "f2", "type": "sql_injection", "description": "Test", "severity": "critical"},
        ]
        graph = self.builder.build_from_findings(findings)
        assert len(graph.nodes) == 2
