"""Coverage-Guided Fuzzer v8.7.0
Fuzzing coverage-guided avec guidance IA.

Intégration réelle avec AFL++ pour :
- Coverage feedback en temps réel
- Mutation strategy adaptée
- Crash analysis automatique
"""
from __future__ import annotations

import os
import json
import re
import time
import struct
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from dataclasses import dataclass, field
from enum import Enum


class FuzzingStrategy(Enum):
    RANDOM = "random"
    BIT_FLIP = "bit_flip"
    BYTE_FLIP = "byte_flip"
    ARITHMETIC = "arithmetic"
    INTERESTING = "interesting"
    DICTIONARY = "dictionary"
    HAVOC = "havoc"
    SPLICE = "splice"


@dataclass
class CoverageInfo:
    """Information de coverage."""
    edges_hit: int = 0
    total_edges: int = 0
    new_edges: int = 0
    crash_count: int = 0
    timeout_count: int = 0
    execs_per_sec: float = 0.0
    strategy: str = "random"


@dataclass
class FuzzingSession:
    """Session de fuzzing."""
    session_id: str
    target: str
    corpus_dir: str
    output_dir: str
    strategy: FuzzingStrategy
    start_time: float = 0.0
    end_time: float = 0.0
    total_execs: int = 0
    crashes: List[str] = field(default_factory=list)
    coverage_history: List[CoverageInfo] = field(default_factory=list)


class CoverageGuidedFuzzer:
    """Fuzzer coverage-guided avec guidance IA."""

    def __init__(self, afl_path: str = "afl-fuzz"):
        self.afl_path = afl_path
        self.sessions: Dict[str, FuzzingSession] = {}
        self._current_session: Optional[FuzzingSession] = None

    def create_session(self, target: str, corpus_dir: str, output_dir: str,
                       strategy: FuzzingStrategy = FuzzingStrategy.HAVOC) -> str:
        """Crée une session de fuzzing."""
        import uuid

        session_id = str(uuid.uuid4())[:8]

        session = FuzzingSession(
            session_id=session_id,
            target=target,
            corpus_dir=corpus_dir,
            output_dir=output_dir,
            strategy=strategy,
            start_time=time.time(),
        )

        self.sessions[session_id] = session
        self._current_session = session

        return session_id

    def start_fuzzing(self, session_id: str, timeout: int = 3600,
                      memory_limit: str = "2G", dictionary: Optional[str] = None) -> bool:
        """Lance le fuzzing coverage-guided."""
        session = self.sessions.get(session_id)
        if not session:
            return False

        # Crée les répertoires
        Path(session.corpus_dir).mkdir(parents=True, exist_ok=True)
        Path(session.output_dir).mkdir(parents=True, exist_ok=True)

        # Génère le corpus initial avec l'IA
        self._generate_initial_corpus(session)

        # Construit la commande AFL++
        cmd = [
            self.afl_path,
            "-i", session.corpus_dir,
            "-o", session.output_dir,
            "-t", str(timeout * 1000),
            "-m", memory_limit,
            "-p", "fast",  # power schedule
        ]

        if dictionary:
            cmd.extend(["-x", dictionary])

        # Ajoute les options de coverage
        cmd.extend([
            "-c", "cmplog",  # cmp-log pour coverage
        ])

        cmd.append(session.target)

        # Lance AFL++
        try:
            self._afl_process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            return True
        except Exception:
            return False

    def _generate_initial_corpus(self, session: FuzzingSession) -> None:
        """Génère le corpus initial avec guidance IA."""
        from core.ai_fuzz_analyzer import AIFuzzTargetAnalyzer

        # Analyse la cible
        analyzer = AIFuzzTargetAnalyzer()

        # Lit le code source si disponible
        target_path = Path(session.target)
        if target_path.is_file():
            try:
                content = target_path.read_text(encoding="utf-8", errors="ignore")
                targets = analyzer.analyze_source(content, "c")

                # Génère des seeds pour chaque target
                for target in targets:
                    seeds = analyzer.generate_corpus(target, count=5)
                    for i, seed in enumerate(seeds):
                        seed_file = Path(session.corpus_dir) / f"seed_{target.name}_{i}.bin"
                        seed_file.write_bytes(seed)
            except OSError:
                pass

        # Si le corpus est vide, ajoute des seeds génériques
        if not any(Path(session.corpus_dir).iterdir()):
            generic_seeds = [
                b"",
                b"A",
                b"\x00",
                b"\xff",
                b"A" * 256,
                b"A" * 1024,
            ]
            for i, seed in enumerate(generic_seeds):
                seed_file = Path(session.corpus_dir) / f"generic_{i}.bin"
                seed_file.write_bytes(seed)

    def get_coverage(self, session_id: str) -> CoverageInfo:
        """Récupère les informations de coverage."""
        session = self.sessions.get(session_id)
        if not session:
            return CoverageInfo()

        info = CoverageInfo()

        # Lit les stats AFL++
        stats_file = Path(session.output_dir) / "fuzzer_stats"
        if stats_file.is_file():
            try:
                content = stats_file.read_text(encoding="utf-8")
                for line in content.splitlines():
                    if ":" in line:
                        key, value = line.split(":", 1)
                        key = key.strip()
                        value = value.strip()
                        if key == "execs_per_sec":
                            info.execs_per_sec = float(value)
                        elif key == "execs_done":
                            info.total_edges = int(value)
                        elif key in ("paths_total", "corpus_count"):
                            info.edges_hit = int(value)
                        elif key in ("unique_crashes", "saved_crashes"):
                            info.crash_count = int(value)
            except (ValueError, OSError):
                pass

        return info

    def get_crashes(self, session_id: str) -> List[Dict[str, Any]]:
        """Récupère les crashs avec analyse IA."""
        session = self.sessions.get(session_id)
        if not session:
            return []

        SIGNAL_NAMES = {"06": "SIGABRT", "08": "SIGFPE", "11": "SIGSEGV"}
        SIGNAL_HINTS = {"SIGSEGV": "likely memory corruption (buffer overflow / use-after-free)",
                        "SIGABRT": "abort (assertion failure, heap corruption detected)",
                        "SIGFPE": "arithmetic exception (division by zero)"}

        crashes = []
        crash_dir = Path(session.output_dir) / "crashes"
        if crash_dir.is_dir():
            for crash_file in crash_dir.iterdir():
                if crash_file.is_file() and crash_file.name != "README.txt":
                    sig_match = re.search(r'sig:(\d+)', crash_file.name)
                    signal = SIGNAL_NAMES.get(sig_match.group(1), "unknown") if sig_match else "unknown"
                    crash_info = {
                        "crash_id": crash_file.name,
                        "file": str(crash_file),
                        "size": crash_file.stat().st_size,
                        "signal": signal,
                        "signal_hint": SIGNAL_HINTS.get(signal, ""),
                    }

                    # Analyse avec IA (description enrichie du signal)
                    from core.ai_finding_analyzer import AIFindingAnalyzer
                    analyzer = AIFindingAnalyzer()
                    raw = crash_file.read_bytes()[:200]
                    try:
                        preview = raw.decode("utf-8", errors="ignore")[:200]
                    except Exception:
                        preview = raw.hex()[:200]
                    finding = {
                        "id": crash_file.name,
                        "description": (f"Crash {signal} in {session.target} "
                                        f"({SIGNAL_HINTS.get(signal, '')}) input={preview!r}"),
                        "code": preview,
                        "severity": "high" if signal == "SIGSEGV" else "medium",
                    }
                    analysis = analyzer.analyze(finding)
                    crash_info["classification"] = analysis.vulnerability_type
                    crash_info["severity"] = analysis.severity_adjusted
                    crash_info["root_cause"] = analysis.root_cause

                    crashes.append(crash_info)

        return crashes

    def stop_fuzzing(self, session_id: str) -> None:
        """Arrête le fuzzing."""
        if hasattr(self, '_afl_process') and self._afl_process:
            self._afl_process.terminate()
            self._afl_process.wait(timeout=10)

        session = self.sessions.get(session_id)
        if session:
            session.end_time = time.time()

    def get_session_status(self, session_id: str) -> Dict[str, Any]:
        """Retourne le statut de la session."""
        session = self.sessions.get(session_id)
        if not session:
            return {}

        coverage = self.get_coverage(session_id)
        crashes = self.get_crashes(session_id)

        duration = 0.0
        if session.start_time:
            end = session.end_time or time.time()
            duration = end - session.start_time

        return {
            "session_id": session_id,
            "target": session.target,
            "strategy": session.strategy.value,
            "running": hasattr(self, '_afl_process') and self._afl_process and self._afl_process.poll() is None,
            "duration_seconds": round(duration, 2),
            "coverage": {
                "edges_hit": coverage.edges_hit,
                "execs_per_sec": coverage.execs_per_sec,
                "crashes": coverage.crash_count,
            },
            "crashes": crashes,
        }
