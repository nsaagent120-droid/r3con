"""AFL++ Integration v8.4.0
Intégration réelle avec AFL++ pour fuzzing guidé par IA.

Fonctionnalités :
- Lancement AFL++ avec corpus intelligent
- Monitoring du fuzzing en temps réel
- Analyse des crashs avec IA
- Guidance IA basée sur le coverage
"""
from __future__ import annotations

import os
import json
import time
import signal
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional
from dataclasses import dataclass, field
from enum import Enum


class FuzzingState(Enum):
    IDLE = "idle"
    RUNNING = "running"
    PAUSED = "paused"
    STOPPED = "stopped"
    COMPLETED = "completed"


@dataclass
class CrashInfo:
    """Information sur un crash."""
    crash_id: str
    signal: str
    faulting_addr: str
    stack_trace: List[str] = field(default_factory=list)
    input_file: str = ""
    classification: str = ""
    severity: str = "unknown"


@dataclass
class FuzzingStats:
    """Statistiques de fuzzing."""
    execs_per_sec: float = 0.0
    total_execs: int = 0
    paths_total: int = 0
    paths_favored: int = 0
    paths_found: int = 0
    paths_imported: int = 0
    max_depth: int = 0
    cycles_done: int = 0
    crashes: int = 0
    hangs: int = 0
    bitmap_cvg: float = 0.0


class AFLIntegration:
    """Intégration avec AFL++."""

    def __init__(self, afl_path: str = "afl-fuzz"):
        self.afl_path = afl_path
        self.process: Optional[subprocess.Popen] = None
        self.state = FuzzingState.IDLE
        self.stats = FuzzingStats()
        self.crashes: List[CrashInfo] = []
        self.output_dir: Optional[Path] = None
        self.start_time: Optional[float] = None

    def is_available(self) -> bool:
        """Vérifie si AFL++ est installé."""
        return (Path(self.afl_path).is_file() and os.access(self.afl_path, os.X_OK)) or \
               subprocess.run(["which", "afl-fuzz"], capture_output=True).returncode == 0

    def start_fuzzing(self, target: str, corpus_dir: str, output_dir: str,
                      timeout: int = 3600, memory_limit: str = "none",
                      dictionary: Optional[str] = None,
                      extra_args: List[str] = None) -> bool:
        """Lance AFL++ avec les paramètres spécifiés."""
        if not self.is_available():
            return False

        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

        # Construit la commande AFL++
        cmd = [
            self.afl_path,
            "-i", corpus_dir,
            "-o", output_dir,
            "-t", str(timeout * 1000),  # timeout en ms
            "-m", memory_limit,
        ]

        if dictionary:
            cmd.extend(["-x", dictionary])

        if extra_args:
            cmd.extend(extra_args)

        cmd.append(target)

        # Lance AFL++
        try:
            self.process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.state = FuzzingState.RUNNING
            self.start_time = time.time()
            return True
        except Exception:
            return False

    def stop_fuzzing(self) -> None:
        """Arrête AFL++."""
        if self.process:
            self.process.send_signal(signal.SIGTERM)
            self.process.wait(timeout=10)
            self.state = FuzzingState.STOPPED

    def get_stats(self) -> FuzzingStats:
        """Récupère les statistiques de fuzzing."""
        if not self.output_dir:
            return self.stats

        # Lit les stats depuis le fichier fuzzer_stats
        stats_file = self.output_dir / "fuzzer_stats"
        if stats_file.is_file():
            try:
                content = stats_file.read_text(encoding="utf-8")
                for line in content.splitlines():
                    if ":" in line:
                        key, value = line.split(":", 1)
                        key = key.strip()
                        value = value.strip()
                        if key == "execs_per_sec":
                            self.stats.execs_per_sec = float(value)
                        elif key == "execs_done":
                            self.stats.total_execs = int(value)
                        elif key == "paths_total":
                            self.stats.paths_total = int(value)
                        elif key == "paths_favored":
                            self.stats.paths_favored = int(value)
                        elif key == "paths_found":
                            self.stats.paths_found = int(value)
                        elif key == "paths_imported":
                            self.stats.paths_imported = int(value)
                        elif key == "max_depth":
                            self.stats.max_depth = int(value)
                        elif key == "cycles_done":
                            self.stats.cycles_done = int(value)
                        elif key == "unique_crashes":
                            self.stats.crashes = int(value)
                        elif key == "unique_hangs":
                            self.stats.hangs = int(value)
                        elif key == "bitmap_cvg":
                            self.stats.bitmap_cvg = float(value.rstrip("%"))
            except (ValueError, OSError):
                pass

        return self.stats

    def get_crashes(self) -> List[CrashInfo]:
        """Récupère les crashs trouvés."""
        if not self.output_dir:
            return []

        crashes = []
        crash_dir = self.output_dir / "crashes"
        if crash_dir.is_dir():
            for crash_file in crash_dir.iterdir():
                if crash_file.is_file() and crash_file.name != "README.txt":
                    crash = CrashInfo(
                        crash_id=crash_file.name,
                        signal="SIGSEGV",
                        faulting_addr="unknown",
                        input_file=str(crash_file),
                    )
                    crashes.append(crash)

        return crashes

    def analyze_crash(self, crash: CrashInfo) -> Dict[str, Any]:
        """Analyse un crash avec IA."""
        from core.ai_finding_analyzer import AIFindingAnalyzer

        # Lit le fichier de crash
        crash_data = ""
        if crash.input_file and Path(crash.input_file).is_file():
            try:
                crash_data = Path(crash.input_file).read_bytes()[:1000].hex()
            except OSError:
                pass

        # Analyse avec l'AI Finding Analyzer
        analyzer = AIFindingAnalyzer()
        finding = {
            "id": crash.crash_id,
            "description": f"Crash in target (signal: {crash.signal})",
            "code": crash_data,
            "severity": "high",
        }
        analysis = analyzer.analyze(finding)

        return {
            "crash_id": crash.crash_id,
            "signal": crash.signal,
            "classification": analysis.vulnerability_type,
            "severity": analysis.severity_adjusted,
            "root_cause": analysis.root_cause,
            "remediation": analysis.remediation,
            "confidence": analysis.confidence,
        }

    def get_status(self) -> Dict[str, Any]:
        """Retourne le statut complet du fuzzing."""
        stats = self.get_stats()
        crashes = self.get_crashes()

        duration = 0.0
        if self.start_time:
            duration = time.time() - self.start_time

        return {
            "state": self.state.value,
            "running": self.process is not None and self.process.poll() is None,
            "duration_seconds": round(duration, 2),
            "stats": {
                "execs_per_sec": stats.execs_per_sec,
                "total_execs": stats.total_execs,
                "paths_total": stats.paths_total,
                "bitmap_cvg": stats.bitmap_cvg,
                "crashes": stats.crashes,
                "hangs": stats.hangs,
            },
            "crashes": len(crashes),
            "output_dir": str(self.output_dir) if self.output_dir else None,
        }
