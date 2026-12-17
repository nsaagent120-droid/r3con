"""Tests de non-régression pour les corrections 8.9.0 (zéro leurre)."""
import tempfile
from pathlib import Path

from core.taint_analyzer import TaintAnalyzer
from core.taint_multi import MultiFileTaintAnalyzer
from core.ml_scorer import MLRiskScorer
from core.cross_domain_correlator import CrossDomainCorrelator
from core.symbolic_engine import SymbolicEngine
from core.symbolic_z3 import Z3SymbolicEngine


def test_taint_propagates_through_strcpy_to_system():
    code = '''
void process() {
    char buf[64]; char input[100];
    gets(input);
    strcpy(buf, input);
    system(buf);
}
'''
    flows = TaintAnalyzer().analyze(code, 'c')
    kinds = {(f.source.value, f.sink.value, f.variable) for f in flows}
    assert ('user_input', 'command_exec', 'buf') in kinds


def test_taint_single_line_code():
    code = 'void p() { char b[64]; char i[100]; gets(i); strcpy(b, i); system(b); }'
    flows = TaintAnalyzer().analyze(code, 'c')
    kinds = {(f.source.value, f.sink.value, f.variable) for f in flows}
    assert ('user_input', 'command_exec', 'b') in kinds


def test_taint_multi_file_return():
    d = tempfile.mkdtemp()
    Path(d, 'a.c').write_text('char *get_input() { char b[100]; gets(b); return b; }')
    Path(d, 'b.c').write_text('void use() { char buf[64]; char *x = get_input(); strcpy(buf, x); }')
    flows = MultiFileTaintAnalyzer().analyze_project(d, 'c')
    assert len(flows) > 0
    assert any(f.sink.value == 'buffer_overflow' for f in flows)


def test_taint_guarded_flows_downgraded():
    code = ('int handle(const char *input, size_t len) {\n'
            '    if (!input || len == 0 || len >= 64) return -1;\n'
            '    char buf[64];\n'
            '    memcpy(buf, input, len);\n'
            '    buf[len] = 0;\n'
            '    return 0;\n'
            '}\n'
            'int main(int argc, char **argv) {\n'
            '    return handle(argv[1], 32);\n'
            '}\n')
    flows = TaintAnalyzer().analyze(code, 'c')
    assert len(flows) > 0
    assert all(f.guarded for f in flows)
    assert all(f.severity in ('medium', 'low', 'info') for f in flows)


def test_taint_unguarded_flows_full_severity():
    code = ('void handle(char *input) {\n'
            '    char buf[64];\n'
            '    strcpy(buf, input);\n'
            '    system(buf);\n'
            '}\n'
            'int main(int argc, char **argv) {\n'
            '    handle(argv[1]);\n'
            '    return 0;\n'
            '}\n')
    flows = TaintAnalyzer().analyze(code, 'c')
    assert any(f.sink.value == 'command_exec' and not f.guarded for f in flows)


def test_ml_scorer_uses_domain_param():
    ml = MLRiskScorer()
    f = {'id': 'f1', 'severity': 'critical', 'exploitability': 'confirmed',
         'cwe': 'CWE-89', 'tool_confidence': 0.9}
    assert ml.predict(f, domain='web')['features']['domain'] == 85.0
    assert ml.predict(f)['features']['domain'] == 50.0


def test_correlator_to_dict_auto():
    c = CrossDomainCorrelator()
    c.index_findings('source', [{'id': 's1', 'description': 'strcpy overflow',
                                 'severity': 'high', 'cwe': 'CWE-120'}])
    c.index_findings('binary', [{'id': 'b1', 'description': 'buffer_overflow',
                                 'severity': 'high', 'cwe': 'CWE-120'}])
    assert c.to_dict()['total_correlations'] > 0


def test_symbolic_same_line_if():
    e = SymbolicEngine()
    conds = e._extract_conditions_before('if (size < 64) { strcpy(buf, x); }', 'strcpy')
    assert conds == ['if (size < 64)']


def test_z3_bounds_check_proven():
    z = Z3SymbolicEngine()
    r = z.prove_buffer_overflow('if (size < 64) { strcpy(buf, x); }')
    assert r.result.value == 'proven'
