"""Tests GDB : heap corruption, garde fonctions dangereuses, tracé d'appels."""
from modules.dynamic import gdb_analyzer
from modules.dynamic.gdb_analyzer import (
    DynamicAnalyzer, DANGEROUS_FUNCTIONS, HEAP_CORRUPTION_MARKERS,
)


def _analyzer():
    a = DynamicAnalyzer("/bin/true")
    a.available = True
    return a


# ── Heap corruption ──────────────────────────────────────────

def test_heap_detects_glibc_corruption_markers():
    analyzer = _analyzer()
    output = (
        "Program received signal SIGABRT, Aborted.\n"
        "free(): invalid next size (fast)\n"
        "corrupted size vs. prev_size while consolidating\n"
    )
    markers = analyzer._detect_heap_corruption(output)
    assert "free(): invalid next size" in markers
    assert "corrupted size vs. prev_size" in markers


def test_heap_clean_output_no_corruption():
    analyzer = _analyzer()
    output = "heap chunks: 3 chunks, size 0x290, tcache: 2 chunks"
    assert analyzer._detect_heap_corruption(output) == []
    assert analyzer._detect_heap_corruption("") == []
    assert analyzer._detect_heap_corruption(None) == []


def test_heap_corruption_markers_cover_double_free():
    joined = " ".join(HEAP_CORRUPTION_MARKERS).lower()
    assert "double free" in joined
    assert "invalid pointer" in joined
    assert "tcache" in joined


def test_analyze_heap_flags_corruption_via_mock(monkeypatch):
    analyzer = _analyzer()
    analyzer.framework = "pwndbg"

    def fake_run(script, binary=None, timeout=30):
        return "double free or corruption (out)\n#0 abort"

    monkeypatch.setattr(gdb_analyzer, "_run_gdb", fake_run)
    result = analyzer.analyze_heap(input_data="AAAA")
    assert result["corruption_detected"] is True
    assert any("double free" in m for m in result["corruption_markers"])
    assert result["executed_with_input"] is True


def test_analyze_heap_clean_run(monkeypatch):
    analyzer = _analyzer()
    analyzer.framework = "pwndbg"

    def fake_run(script, binary=None, timeout=30):
        return "tcachebins: 1 chunk"

    monkeypatch.setattr(gdb_analyzer, "_run_gdb", fake_run)
    result = analyzer.analyze_heap()
    assert result["corruption_detected"] is False
    assert result["corruption_markers"] == []
    assert result["executed_with_input"] is False


# ── Garde fonctions dangereuses ──────────────────────────────

def test_dangerous_functions_table_covers_critical_libc():
    assert DANGEROUS_FUNCTIONS["system"] == "CRITICAL"
    assert DANGEROUS_FUNCTIONS["gets"] == "CRITICAL"
    assert DANGEROUS_FUNCTIONS["strcpy"] == "HIGH"
    assert DANGEROUS_FUNCTIONS["execve"] == "CRITICAL"


def test_guard_builds_conditional_breakpoints(monkeypatch):
    analyzer = _analyzer()
    captured = {}

    def fake_run(script, binary=None, timeout=30):
        captured["script"] = script
        return (
            '[R3CON-CALL] strcpy 0x7fffffffe000 0x404000 0x0\n'
            '#0  0x00007ffff7c5a0a0 in strcpy ()\n'
            '#1  0x0000000000401136 in main ()\n'
        )

    monkeypatch.setattr(gdb_analyzer, "_run_gdb", fake_run)
    result = analyzer.guard_dangerous_functions(functions=["strcpy"])

    script = captured["script"]
    assert "set breakpoint pending on" in script
    assert "break strcpy" in script
    assert "[R3CON-CALL] strcpy" in script
    assert " continue" in script
    assert "bt 3" in script
    assert result["calls_observed"] == 1
    call = result["calls"][0]
    assert call["function"] == "strcpy"
    assert call["severity"] == "HIGH"
    assert call["caller"] == "main"
    assert call["arg0"] == "0x7fffffffe000"
    assert "strcpy" in result["dangerous_callers"]


def test_guard_rejects_invalid_function_names():
    analyzer = _analyzer()
    result = analyzer.guard_dangerous_functions(functions=["bad name; rm -rf /", "ok_func"])
    assert result["functions_guarded"] == ["ok_func"]


def test_guard_offline_when_no_gdb():
    analyzer = DynamicAnalyzer("/bin/true")
    analyzer.available = False
    result = analyzer.guard_dangerous_functions()
    assert result["available"] is False
    assert "gdb" in result["install"]


def test_guard_observes_system_call(monkeypatch):
    analyzer = _analyzer()
    analyzer._binary_is_64bit = lambda: True

    def fake_run(script, binary=None, timeout=30):
        return (
            '[R3CON-CALL] system 0x404020 0x0 0x0\n'
            '#1  0x401145 in main ()\n'
            '[R3CON-CALL] gets 0x7fffffffe200 0x0 0x0\n'
            '#1  0x401120 in helper ()\n'
        )

    monkeypatch.setattr(gdb_analyzer, "_run_gdb", fake_run)
    result = analyzer.guard_dangerous_functions(input_data="id")
    assert result["calls_observed"] == 2
    assert result["calls"][0]["severity"] == "CRITICAL"
    assert result["calls"][1]["function"] == "gets"
    assert result["calls"][1]["caller"] == "helper"
    assert set(result["dangerous_callers"]) == {"system", "gets"}
    assert result["input_tested"] == "id"


# ── Bitnesse ─────────────────────────────────────────────────

def test_binary_is_64bit_on_elf64():
    analyzer = _analyzer()
    assert analyzer._binary_is_64bit() is True


def test_binary_is_32bit_on_elf32(monkeypatch, tmp_path):
    fake = tmp_path / "elf32"
    fake.write_bytes(b"\x7fELF\x01\x01" + b"\x00" * 14)  # ELFCLASS32
    analyzer = DynamicAnalyzer("/bin/true")
    analyzer.binary = str(fake)
    assert analyzer._binary_is_64bit() is False


# ── Tracé d'appels ───────────────────────────────────────────

def test_trace_calls_invalid_function_rejected():
    analyzer = _analyzer()
    result = analyzer.trace_calls("bad name;quit")
    assert "error" in result


def test_trace_calls_parses_calls_and_registers(monkeypatch):
    analyzer = _analyzer()

    def fake_run(script, binary=None, timeout=30):
        return (
            "=> 0x401136 <main+10>:\tcall   0x4010a0 <strcpy>\n"
            '[R3CON-STEP] rdi=0x7fffffffe000 rsi=0x404000 rax=0x0\n'
            "=> 0x40113b <main+15>:\tmov    eax,0x0\n"
            '[R3CON-STEP] rdi=0x0 rsi=0x0 rax=0x404000\n'
        )

    monkeypatch.setattr(gdb_analyzer, "_run_gdb", fake_run)
    result = analyzer.trace_calls("main", max_calls=5)

    assert result["function"] == "main"
    assert result["calls_observed"] == 1
    assert "strcpy" in result["call_trace"][0]["insn"]
    assert result["register_log"][0]["rdi"] == "0x7fffffffe000"
    assert result["register_log"][1]["rax"] == "0x404000"
    assert result["steps_requested"] == 5


def test_trace_calls_offline_when_no_gdb():
    analyzer = DynamicAnalyzer("/bin/true")
    analyzer.available = False
    result = analyzer.trace_calls()
    assert result["available"] is False
