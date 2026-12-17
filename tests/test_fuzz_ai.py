"""Tests for r3con v8.0.0 AI Fuzz Analyzer."""
import pytest
from core.ai_fuzz_analyzer import AIFuzzTargetAnalyzer, FuzzTargetType


class TestAIFuzzTargetAnalyzer:
    def setup_method(self):
        self.analyzer = AIFuzzTargetAnalyzer()

    def test_analyze_source_c_with_strcpy(self):
        code = """
        void parse_header(char *input) {
            char buf[64];
            strcpy(buf, input);
        }
        """
        targets = self.analyzer.analyze_source(code, "c")
        assert len(targets) > 0
        assert targets[0].name == "parse_header"
        assert "strcpy" in targets[0].dangerous_calls

    def test_analyze_source_c_with_sprintf(self):
        code = """
        void log_message(char *msg) {
            char buf[256];
            sprintf(buf, msg);
        }
        """
        targets = self.analyzer.analyze_source(code, "c")
        assert len(targets) > 0
        assert "sprintf" in targets[0].dangerous_calls

    def test_analyze_source_python(self):
        code = """
        def parse_data(data):
            result = eval(data)
            return result
        """
        targets = self.analyzer.analyze_source(code, "python")
        assert isinstance(targets, list)

    def test_analyze_asm_with_strcpy(self):
        asm = """
        call strcpy
        ret
        """
        targets = self.analyzer.analyze_asm(asm)
        assert len(targets) > 0
        assert "strcpy" in targets[0].dangerous_calls

    def test_generate_corpus_parser(self):
        code = """
        void parse_packet(char *data) {
            char buf[128];
            strcpy(buf, data);
        }
        """
        targets = self.analyzer.analyze_source(code, "c")
        seeds = self.analyzer.generate_corpus(targets[0], count=5)
        assert len(seeds) > 0
        assert all(isinstance(s, bytes) for s in seeds)

    def test_target_priority(self):
        code = """
        void dangerous(char *input) {
            char buf[64];
            strcpy(buf, input);
            system(input);
        }
        """
        targets = self.analyzer.analyze_source(code, "c")
        assert targets[0].priority > 50

    def test_to_dict(self):
        code = """
        void parse(char *input) {
            char buf[64];
            strcpy(buf, input);
        }
        """
        self.analyzer.analyze_source(code, "c")
        result = self.analyzer.to_dict()
        assert "total_targets" in result
        assert "targets" in result

    def test_no_targets_in_safe_code(self):
        code = """
        int add(int a, int b) {
            return a + b;
        }
        """
        targets = self.analyzer.analyze_source(code, "c")
        assert len(targets) == 0

    def test_input_sources_detection(self):
        code = """
        void process() {
            char buf[100];
            read(0, buf, 100);
        }
        """
        targets = self.analyzer.analyze_source(code, "c")
        assert len(targets) > 0
