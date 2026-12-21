"""Crash detection in emulator/harness output (M10, Phase 5).

Deterministic pattern matching over captured stdout/stderr/logs:
signals, kernel oopses, assertions, sanitiser reports. ``clean`` output
is reported as no-crash — never a crash, never invented.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

_CRASH_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("segfault", re.compile(r"Segmentation fault|SIGSEGV|signal 11", re.I)),
    ("sigabrt", re.compile(r"SIGABRT|signal 6|Aborted \(core dumped\)", re.I)),
    ("sigill", re.compile(r"SIGILL|illegal instruction", re.I)),
    ("kernel-oops", re.compile(r"Kernel panic|Oops[: ]|BUG: unable to handle", re.I)),
    ("assert", re.compile(r"assertion failed|Assertion .* failed", re.I)),
    ("stack-protector", re.compile(r"stack smashing detected|stack protector", re.I)),
    (
        "asan",
        re.compile(r"ERROR: AddressSanitizer|heap-buffer-overflow|use-after-free", re.I),
    ),
    ("backtrace", re.compile(r"Backtrace:|#0\s+0x[0-9a-f]+", re.I)),
    ("abort-trap", re.compile(r"abort trap|Trace/breakpoint trap", re.I)),
)

_MAX_HITS = 8


@dataclass
class CrashReport:
    """Outcome of scanning one capture for crashes."""

    source: str
    crashed: bool = False
    signals: list[str] = field(default_factory=list)
    evidence_lines: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, object]:
        """JSON-friendly view."""
        return {
            "source": self.source,
            "crashed": self.crashed,
            "signals": list(self.signals),
            "evidence_lines": list(self.evidence_lines),
        }


def detect_crash_text(text: str, source: str = "<text>") -> CrashReport:
    """Scan captured text for crash signatures."""
    report = CrashReport(source=source)
    for name, pattern in _CRASH_PATTERNS:
        match = pattern.search(text)
        if match is None:
            continue
        report.crashed = True
        if name not in report.signals:
            report.signals.append(name)
        # grab the matching line as evidence
        line_start = text.rfind("\n", 0, match.start()) + 1
        line_end = text.find("\n", match.end())
        if line_end == -1:
            line_end = len(text)
        line = text[line_start:line_end].strip()[:300]
        if line and line not in report.evidence_lines:
            report.evidence_lines.append(line)
        if len(report.evidence_lines) >= _MAX_HITS:
            break
    return report


def detect_crash(data: bytes, source: str = "<bytes>") -> CrashReport:
    """Scan raw capture bytes (utf-8 with replacement)."""
    return detect_crash_text(data.decode("utf-8", errors="replace"), source)


def detect_crash_file(path: Path, *, max_bytes: int = 4_000_000) -> CrashReport:
    """Scan a capture file on disk."""
    try:
        data = path.read_bytes()[:max_bytes]
    except OSError as exc:
        report = CrashReport(source=str(path))
        report.evidence_lines.append(f"unreadable: {exc}")
        return report
    return detect_crash(data, source=str(path))


def classify_exit_code(returncode: int) -> CrashReport:
    """Map a process exit code to a crash verdict (139 = SIGSEGV etc.)."""
    report = CrashReport(source=f"exit:{returncode}")
    known = {
        132: "sigill",
        134: "sigabrt",
        135: "sigbus",
        136: "sigfpe",
        139: "segfault",
    }
    if returncode in known:
        report.crashed = True
        report.signals.append(known[returncode])
    elif returncode < 0:
        report.crashed = True
        report.signals.append(f"signal{-returncode}")
    return report
