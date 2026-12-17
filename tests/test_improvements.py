"""Tests for r3con v8.7.0 improvements."""
import tempfile
from pathlib import Path

import pytest
from core.coverage_fuzzer import CoverageGuidedFuzzer, FuzzingStrategy, CoverageInfo
from core.taint_multi import MultiFileTaintAnalyzer, TaintSource, TaintSink
from core.symbolic_z3 import Z3SymbolicEngine, ProofResult


class TestCoverageGuidedFuzzer:
    def setup_method(self):
        self.fuzzer = CoverageGuidedFuzzer()

    def test_create_session(self):
        session_id = self.fuzzer.create_session(
            target="/bin/ls",
            corpus_dir="/tmp/corpus",
            output_dir="/tmp/output",
        )
        assert session_id in self.fuzzer.sessions

    def test_get_coverage_empty(self):
        info = self.fuzzer.get_coverage("nonexistent")
        assert isinstance(info, CoverageInfo)

    def test_get_crashes_empty(self):
        crashes = self.fuzzer.get_crashes("nonexistent")
        assert crashes == []

    def test_get_session_status(self):
        session_id = self.fuzzer.create_session(
            target="/bin/ls",
            corpus_dir="/tmp/corpus",
            output_dir="/tmp/output",
        )
        status = self.fuzzer.get_session_status(session_id)
        assert "session_id" in status
        assert "target" in status

    def test_generate_initial_corpus(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            corpus_dir = Path(tmpdir) / "corpus"
            corpus_dir.mkdir()
            session = self.fuzzer.sessions.get(
                self.fuzzer.create_session("/bin/ls", str(corpus_dir), str(Path(tmpdir) / "output"))
            )
            self.fuzzer._generate_initial_corpus(session)
            # Vérifie que des seeds ont été créés
            seeds = list(corpus_dir.iterdir())
            assert len(seeds) > 0


class TestMultiFileTaintAnalyzer:
    def setup_method(self):
        self.analyzer = MultiFileTaintAnalyzer()

    def test_analyze_project_empty(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            flows = self.analyzer.analyze_project(tmpdir, "c")
            assert isinstance(flows, list)

    def test_analyze_project_with_files(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            # Crée un fichier C avec une vulnérabilité
            c_file = Path(tmpdir) / "test.c"
            c_file.write_text("""
#include <stdio.h>
#include <string.h>
void process() {
    char buf[64];
    char input[100];
    gets(input);
    strcpy(buf, input);
}
""")
            flows = self.analyzer.analyze_project(tmpdir, "c")
            assert len(flows) > 0

    def test_to_dict(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            c_file = Path(tmpdir) / "test.c"
            c_file.write_text("""
void process() {
    char buf[64];
    char input[100];
    gets(input);
    strcpy(buf, input);
}
""")
            self.analyzer.analyze_project(tmpdir, "c")
            result = self.analyzer.to_dict()
            assert "total_flows" in result
            assert "flows" in result
            assert "files_analyzed" in result


class TestZ3SymbolicEngine:
    def setup_method(self):
        self.engine = Z3SymbolicEngine()

    def test_prove_buffer_overflow(self):
        code = """
void process(int size) {
    char buf[64];
    if (size < 64) {
        strcpy(buf, "test");
    }
}
"""
        result = self.engine.prove_buffer_overflow(code)
        assert result.property_name == "buffer_overflow"
        assert result.result in (ProofResult.PROVEN, ProofResult.DISPROVEN, ProofResult.UNKNOWN)

    def test_prove_null_dereference(self):
        code = """
void process(char *p) {
    if (p != NULL) {
        *p = 0;
    }
}
"""
        result = self.engine.prove_null_dereference(code)
        assert result.property_name == "null_dereference"

    def test_prove_integer_overflow(self):
        code = """
void process(int size) {
    char *p = malloc(size * sizeof(int));
}
"""
        result = self.engine.prove_integer_overflow(code)
        assert result.property_name == "integer_overflow"

    def test_verify_function(self):
        code = """
void process(int size) {
    char buf[64];
    if (size < 64) {
        strcpy(buf, "test");
    }
}
"""
        proofs = self.engine.verify_function("process", code)
        assert len(proofs) == 3

    def test_to_dict(self):
        result = self.engine.to_dict()
        assert "z3_available" in result
        assert "total_proofs" in result
        assert "proofs" in result
