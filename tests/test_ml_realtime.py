"""Tests for r3con v8.6.0 ML Scorer + Realtime Dashboard."""
import pytest
from core.ml_scorer import MLRiskScorer, MLFeatures
from dashboard.realtime import RealtimeDashboard, EventType, DashboardEvent


class TestMLRiskScorer:
    def setup_method(self):
        self.scorer = MLRiskScorer()

    def test_predict_critical(self):
        finding = {
            "id": "f1",
            "severity": "critical",
            "exploitability": "confirmed",
            "cwe": "CWE-89",
            "domain": "web",
            "tool_confidence": 0.9,
            "provenance": {"corroborating_tools": ["tool1", "tool2"]},
        }
        result = self.scorer.predict(finding)
        assert result["risk_score"] > 70
        assert result["priority"] == "critical"

    def test_predict_low(self):
        finding = {
            "id": "f2",
            "severity": "low",
            "exploitability": "unknown",
            "cwe": "CWE-200",
            "domain": "source",
            "tool_confidence": 0.5,
        }
        result = self.scorer.predict(finding)
        assert result["risk_score"] < 50
        assert result["priority"] == "low"

    def test_extract_features(self):
        finding = {
            "severity": "high",
            "exploitability": "likely",
            "cwe": "CWE-120",
            "domain": "binary",
            "tool_confidence": 0.8,
        }
        features = self.scorer.extract_features(finding)
        assert features.severity_score == 75
        assert features.exploitability_score == 80

    def test_rank_findings(self):
        findings = [
            {"id": "f1", "severity": "critical", "exploitability": "confirmed", "cwe": "CWE-89"},
            {"id": "f2", "severity": "low", "exploitability": "unknown", "cwe": "CWE-200"},
            {"id": "f3", "severity": "high", "exploitability": "likely", "cwe": "CWE-120"},
        ]
        ranked = self.scorer.rank_findings(findings)
        assert len(ranked) == 3
        assert ranked[0]["ml_score"] >= ranked[1]["ml_score"]

    def test_train_converges(self):
        ml = MLRiskScorer()
        train_f, train_l = ml.generate_dataset(800, seed=11)
        test_f, test_l = ml.generate_dataset(200, seed=12)
        before = ml.evaluate(test_f, test_l)["mae"]
        hist = ml.train(train_f, train_l, epochs=40, learning_rate=0.1)
        after = ml.evaluate(test_f, test_l)["mae"]
        assert hist["loss_end"] < hist["loss_start"]
        assert after <= before

    def test_domain_param(self):
        f = {"id": "x", "severity": "high", "exploitability": "likely",
             "cwe": "CWE-120", "tool_confidence": 0.8}
        assert self.scorer.predict(f, domain="web")["features"]["domain"] == 85.0

    def test_save_and_load_model(self):
        import tempfile
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
            path = f.name
        try:
            self.scorer.save_model(path)
            scorer2 = MLRiskScorer(model_path=path)
            assert scorer2.weights == self.scorer.weights
        finally:
            import os
            os.unlink(path)


class TestRealtimeDashboard:
    def setup_method(self):
        self.dashboard = RealtimeDashboard()

    def test_add_remove_client(self):
        client = object()
        self.dashboard.add_client(client)
        assert client in self.dashboard.clients
        self.dashboard.remove_client(client)
        assert client not in self.dashboard.clients

    def test_broadcast_event(self):
        self.dashboard.notify_scan_started("/tmp/test", "auto")
        events = self.dashboard.get_recent_events()
        assert len(events) > 0
        assert events[-1]["type"] == "scan_started"

    def test_notify_finding(self):
        finding = {"id": "f1", "severity": "critical", "description": "Test"}
        self.dashboard.notify_finding(finding)
        events = self.dashboard.get_recent_events()
        assert events[-1]["type"] == "finding_detected"

    def test_get_stats(self):
        self.dashboard.notify_scan_started("/tmp/test", "auto")
        stats = self.dashboard.get_stats()
        assert "connected_clients" in stats
        assert "total_events" in stats
        assert stats["total_events"] > 0

    def test_event_to_dict(self):
        event = DashboardEvent(
            event_type=EventType.SCAN_COMPLETED,
            data={"target": "/tmp/test", "findings_count": 5},
        )
        result = event.to_dict()
        assert result["type"] == "scan_completed"
        assert "data" in result
        assert "timestamp" in result
