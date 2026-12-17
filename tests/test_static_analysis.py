"""Tests for r3con v8.1.0 static analysis modules."""
import pytest
from core.taint_analyzer import TaintAnalyzer, TaintSource, TaintSink
from core.symbolic_engine import SymbolicEngine, PathStatus
from core.call_graph import CallGraph, CallGraphBuilder


class TestTaintAnalyzer:
    def setup_method(self):
        self.analyzer = TaintAnalyzer()

    def test_detect_user_input_to_strcpy(self):
        code = """
        void process() {
            char buf[64];
            char input[100];
            gets(input);
            strcpy(buf, input);
        }
        """
        flows = self.analyzer.analyze(code, "c")
        assert len(flows) > 0
        assert flows[0].source == TaintSource.USER_INPUT
        assert flows[0].sink == TaintSink.BUFFER_OVERFLOW

    def test_detect_network_to_system(self):
        code = """
        void handle() {
            char cmd[100];
            recv(sock, cmd, 100, 0);
            system(cmd);
        }
        """
        flows = self.analyzer.analyze(code, "c")
        assert len(flows) > 0
        assert flows[0].source == TaintSource.NETWORK
        assert flows[0].sink == TaintSink.COMMAND_EXEC

    def test_no_flows_in_safe_code(self):
        code = """
        int add(int a, int b) {
            return a + b;
        }
        """
        flows = self.analyzer.analyze(code, "c")
        assert len(flows) == 0

    def test_to_dict(self):
        code = """
        void process() {
            char buf[64];
            char input[100];
            gets(input);
            strcpy(buf, input);
        }
        """
        self.analyzer.analyze(code, "c")
        result = self.analyzer.to_dict()
        assert "total_flows" in result
        assert "flows" in result
        assert "tainted_variables" in result


class TestSymbolicEngine:
    def setup_method(self):
        self.engine = SymbolicEngine()

    def test_analyze_function(self):
        code = """
        void process(int size) {
            char buf[64];
            if (size < 64) {
                strcpy(buf, "test");
            }
        }
        """
        paths = self.engine.analyze_function("process", code)
        assert isinstance(paths, list)

    def test_prove_unreachable(self):
        code = """
        void process(int size) {
            char buf[64];
            if (size < 64) {
                strcpy(buf, "test");
            }
        }
        """
        result = self.engine.prove_unreachable("process", code, "strcpy")
        assert "provable" in result
        assert "confidence" in result

    def test_to_dict(self):
        code = """
        void process(int size) {
            char buf[64];
            if (size < 64) {
                strcpy(buf, "test");
            }
        }
        """
        self.engine.analyze_function("process", code)
        result = self.engine.to_dict()
        assert "z3_available" in result
        assert "total_paths" in result
        assert "paths" in result


class TestCallGraph:
    def setup_method(self):
        self.graph = CallGraph()

    def test_add_function(self):
        self.graph.add_function("main")
        assert "main" in self.graph.functions

    def test_add_call(self):
        self.graph.add_call("main", "printf")
        assert len(self.graph.edges) == 1
        assert "printf" in self.graph.functions["main"].calls

    def test_detect_recursion(self):
        self.graph.add_call("factorial", "factorial")
        self.graph.analyze()
        assert self.graph.functions["factorial"].is_recursive

    def test_detect_dead_code(self):
        self.graph.add_function("unused_func")
        self.graph.analyze()
        assert self.graph.functions["unused_func"].is_dead

    def test_get_call_chain(self):
        self.graph.add_call("main", "foo")
        self.graph.add_call("foo", "bar")
        chains = self.graph.get_call_chain("main", "bar")
        assert len(chains) > 0
        assert chains[0] == ["main", "foo", "bar"]

    def test_to_dict(self):
        self.graph.add_call("main", "foo")
        result = self.graph.to_dict()
        assert "total_functions" in result
        assert "total_edges" in result
        assert "functions" in result


class TestCallGraphBuilder:
    def setup_method(self):
        self.builder = CallGraphBuilder()

    def test_build_from_c(self):
        code = """
        void helper() {
            printf("hello");
        }
        int main() {
            helper();
            return 0;
        }
        """
        graph = self.builder.build_from_source(code, "c")
        assert "main" in graph.functions
        assert "helper" in graph.functions

    def test_build_from_python(self):
        code = """
        def helper():
            print("hello")
        def main():
            helper()
        """
        graph = self.builder.build_from_source(code, "python")
        assert "main" in graph.functions
        assert "helper" in graph.functions
