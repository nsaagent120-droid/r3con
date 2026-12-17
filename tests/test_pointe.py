"""Tests niveau pointe v8.10.0 : vraies preuves Z3 + vrai run AFL++."""
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

from core.symbolic_z3 import Z3SymbolicEngine, ProofResult


class TestRealZ3Proofs:
    def setup_method(self):
        self.engine = Z3SymbolicEngine()

    def test_guarded_buffer_proven_by_solver(self):
        r = self.engine.prove_buffer_overflow(
            'char buf[64]; if (size < 64) { strcpy(buf, x); }')
        assert r.result == ProofResult.PROVEN
        assert 'unsat' in r.description

    def test_unguarded_buffer_disproven_with_witness(self):
        r = self.engine.prove_buffer_overflow('char buf[64]; strcpy(buf, x);')
        assert r.result == ProofResult.DISPROVEN
        assert r.counterexample is not None
        assert int(r.counterexample["src_len"]) > 64

    def test_capacity_from_declaration(self):
        assert self.engine._buffer_capacity('char buf[128]; strcpy(buf, x);', 64) == 128


class TestRealAFLRun:
    """Run AFL++ réel de bout en bout (instrumenté, ~60s)."""

    def test_afl_finds_crashes_and_r3con_classifies(self):
        if not shutil.which("afl-cc") or not shutil.which("afl-fuzz"):
            pytest.skip("AFL++ non installé")
        tmp = Path(tempfile.mkdtemp())
        (tmp / "vuln.c").write_text(
            '#include <stdio.h>\n#include <string.h>\n'
            'int main() {\n'
            '    char buf[64];\n'
            '    if (!fgets(buf, 256, stdin)) return 0;\n'
            '    if (buf[0] == \'Q\') {\n'
            '        char dst[16];\n'
            '        strcpy(dst, buf);\n'
            '        printf("%s\\n", dst);\n'
            '    }\n    return 0;\n}\n')
        (tmp / "in").mkdir()
        (tmp / "in" / "seed").write_bytes(b"hello\n")
        out = tmp / "out"
        comp = subprocess.run(["afl-cc", "-o", str(tmp / "vuln"), str(tmp / "vuln.c")],
                              capture_output=True, timeout=120)
        assert comp.returncode == 0
        # Polling : on s'arrête dès le premier crash (robuste à la charge CPU),
        # budget max 50s pour rester sous le timeout de la suite
        import time as _time
        proc = subprocess.Popen(
            ["afl-fuzz", "-i", str(tmp / "in"), "-o", str(out), "-m", "none",
             "--", str(tmp / "vuln")],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            env={"PATH": "/usr/bin:/bin", "AFL_SKIP_CPUFREQ": "1",
                 "AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES": "1"})
        crashes = []
        try:
            deadline = _time.time() + 50
            while _time.time() < deadline:
                _time.sleep(5)
                crashes = sorted((out / "default" / "crashes").glob("id:*"))
                if crashes:
                    break
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
        assert len(crashes) > 0, "AFL++ aurait dû trouver au moins un crash"

        from core.coverage_fuzzer import CoverageGuidedFuzzer
        fz = CoverageGuidedFuzzer()
        sid = fz.create_session(str(tmp / "vuln"), str(tmp / "in"), str(out / "default"))
        cov = fz.get_coverage(sid)
        assert cov.crash_count > 0
        analyzed = fz.get_crashes(sid)
        assert analyzed[0]["signal"] == "SIGSEGV"
        assert analyzed[0]["classification"] == "buffer_overflow"
