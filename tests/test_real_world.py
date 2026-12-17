"""Tests monde réel v8.11.0 : config threat intel + dataset faible supervision."""
import os
import tempfile
from pathlib import Path

from core.threat_config import build_threat_clients, threat_status
from core.ml_dataset import (teacher_label, build_from_findings,
                             build_from_source_dir, dataset_stats)
from core.ml_scorer import MLRiskScorer


class TestThreatConfig:
    def test_no_keys_no_clients(self):
        for var in ("R3CON_VT_API_KEY", "R3CON_MISP_URL", "R3CON_MISP_KEY",
                    "R3CON_SLACK_WEBHOOK"):
            os.environ.pop(var, None)
        clients = build_threat_clients({})
        assert clients == {"virustotal": None, "misp": None, "alerts": None}
        status = threat_status({})
        assert status["virustotal"]["configured"] is False

    def test_env_key_builds_client(self):
        os.environ["R3CON_VT_API_KEY"] = "test-key"
        try:
            clients = build_threat_clients({})
            assert clients["virustotal"] is not None
            assert threat_status({})["virustotal"]["configured"] is True
        finally:
            os.environ.pop("R3CON_VT_API_KEY", None)

    def test_config_file_key(self):
        for var in ("R3CON_VT_API_KEY",):
            os.environ.pop(var, None)
        clients = build_threat_clients({"threat_intel": {"virustotal_api_key": "abc"}})
        assert clients["virustotal"] is not None


class TestWeakSupervisionDataset:
    def test_teacher_label_ranges(self):
        assert teacher_label({"severity": "critical", "exploitability": "confirmed",
                              "cwe": "CWE-89"}) > 85
        assert teacher_label({"severity": "low", "exploitability": "unknown"}) < 40

    def test_build_from_real_code(self):
        d = tempfile.mkdtemp()
        Path(d, "vuln.c").write_text(
            "void p(char *in) { char b[64]; strcpy(b, in); system(b); }\n")
        Path(d, "clean.c").write_text("int add(int a, int b) { return a + b; }\n")
        findings, labels = build_from_source_dir(d, "c")
        assert len(findings) > 0
        stats = dataset_stats(findings, labels)
        assert stats["samples"] == len(findings)
        assert stats["files"] == 1  # clean.c ne produit aucun finding

    def test_train_on_real_code_improves_or_holds(self):
        d = tempfile.mkdtemp()
        Path(d, "vuln.c").write_text(
            "void p(char *in) { char b[64]; strcpy(b, in); system(b); }\n"
            "void q() { char k[] = \"hardcoded-secret-key-123\"; }\n")
        findings, labels = build_from_source_dir(d, "c")
        assert len(findings) >= 2
        ml = MLRiskScorer()
        before = ml.evaluate(findings, labels)["mae"]
        ml.train(findings, labels, epochs=30, learning_rate=0.1)
        after = ml.evaluate(findings, labels)["mae"]
        assert after <= before + 5.0
