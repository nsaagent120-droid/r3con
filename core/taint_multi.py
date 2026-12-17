"""Multi-File Taint Analysis v8.7.0
Analyse de taint multi-fichier pour plus de précision.

Fonctionnalités :
- Analyse cross-fichier
- Tracking de variables globales
- Détection de flux inter-fichiers
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple
from dataclasses import dataclass, field
from enum import Enum


class TaintSource(Enum):
    USER_INPUT = "user_input"
    NETWORK = "network"
    FILE = "file"
    ENV = "env"
    DATABASE = "database"
    UNKNOWN = "unknown"


class TaintSink(Enum):
    BUFFER_OVERFLOW = "buffer_overflow"
    COMMAND_EXEC = "command_exec"
    SQL_QUERY = "sql_query"
    FILE_WRITE = "file_write"
    MEMORY_WRITE = "memory_write"
    FORMAT_STRING = "format_string"
    XSS = "xss"
    PATH_TRAVERSAL = "path_traversal"


@dataclass
class TaintFlow:
    """Flux de données source → sink."""
    source: TaintSource
    sink: TaintSink
    variable: str
    source_file: str
    source_line: int
    sink_file: str
    sink_line: int
    path: List[str] = field(default_factory=list)
    severity: str = "high"
    description: str = ""


class MultiFileTaintAnalyzer:
    """Analyseur de taint multi-fichier."""

    SOURCE_PATTERNS = {
        TaintSource.USER_INPUT: [
            r"gets\s*\(", r"scanf\s*\(", r"getchar\s*\(",
            r"argv\[", r"input\s*\(", r"read\s*\(.*stdin",
            r"request\.form", r"request\.args", r"request\.json",
        ],
        TaintSource.NETWORK: [
            r"recv\s*\(", r"recvfrom\s*\(", r"read\s*\(.*socket",
            r"fread\s*\(.*socket", r"curl_easy_perform",
        ],
        TaintSource.FILE: [
            r"fopen\s*\(", r"open\s*\(", r"read\s*\(",
            r"fread\s*\(", r"fgets\s*\(", r"ifstream",
        ],
        TaintSource.ENV: [
            r"getenv\s*\(", r"environ\[", r"os\.environ",
        ],
        TaintSource.DATABASE: [
            r"mysql_query\s*\(", r"pg_query\s*\(", r"sqlite3_exec\s*\(",
            r"execute\s*\(.*\+", r"query\s*\(.*\+",
        ],
    }

    SINK_PATTERNS = {
        TaintSink.BUFFER_OVERFLOW: [
            r"strcpy\s*\(", r"strcat\s*\(", r"sprintf\s*\(",
            r"memcpy\s*\(", r"memmove\s*\(", r"strcpy_s\s*\(",
        ],
        TaintSink.COMMAND_EXEC: [
            r"system\s*\(", r"popen\s*\(", r"exec[lv]e?p?\s*\(",
            r"subprocess\.call\s*\(", r"os\.system\s*\(",
        ],
        TaintSink.SQL_QUERY: [
            r"execute\s*\(.*\+", r"query\s*\(.*\+",
            r"mysql_query\s*\(", r"pg_query\s*\(", r"sqlite3_exec\s*\(",
        ],
        TaintSink.FILE_WRITE: [
            r"fwrite\s*\(", r"write\s*\(", r"fprintf\s*\(",
            r"ofstream\s*<<", r"open\s*\(.*O_WRONLY",
        ],
        TaintSink.MEMORY_WRITE: [
            r"malloc\s*\(", r"calloc\s*\(", r"realloc\s*\(",
            r"new\s+\w+", r"make_unique",
        ],
        TaintSink.FORMAT_STRING: [
            r"printf\s*\(.*[^%]s", r"fprintf\s*\(.*[^%]s",
            r"format\s*\(.*user",
        ],
        TaintSink.XSS: [
            r"echo\s+.*\$_(GET|POST|REQUEST)",
            r"print\s+.*\$_(GET|POST|REQUEST)",
            r"innerHTML\s*=",
        ],
        TaintSink.PATH_TRAVERSAL: [
            r"fopen\s*\(.*\.\.", r"open\s*\(.*\.\.",
            r"include\s*\(.*\.\.", r"require\s*\(.*\.\.",
        ],
    }

    def __init__(self):
        self.flows: List[TaintFlow] = []
        self.global_taints: Dict[str, Tuple[TaintSource, str]] = {}
        self.file_taints: Dict[str, Dict[str, TaintSource]] = {}

    def analyze_project(self, project_dir: str, language: str = "c") -> List[TaintFlow]:
        """Analyse un projet complet (multi-fichier)."""
        self.flows = []
        self.global_taints = {}
        self.file_taints = {}

        project_path = Path(project_dir)
        if not project_path.is_dir():
            return []

        # Trouve tous les fichiers source
        source_files = self._find_source_files(project_path, language)

        # Phase 1 : Analyse de chaque fichier
        for file_path in source_files:
            self._analyze_file(file_path, language)

        # Phase 2 : Analyse cross-fichier
        self._analyze_cross_file(source_files, language)

        return self.flows

    def _find_source_files(self, project_path: Path, language: str) -> List[Path]:
        """Trouve tous les fichiers source."""
        extensions = {
            "c": [".c", ".h", ".cpp", ".cc", ".cxx"],
            "python": [".py"],
            "java": [".java"],
            "php": [".php"],
            "javascript": [".js", ".ts"],
        }

        exts = extensions.get(language, [".c"])
        files = []
        for ext in exts:
            files.extend(project_path.rglob(f"*{ext}"))

        return files

    def _analyze_file(self, file_path: Path, language: str) -> None:
        """Analyse un fichier."""
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return

        file_key = str(file_path)
        self.file_taints[file_key] = {}

        lines = content.split('\n')

        # Phase 1 : Identifier les sources
        for i, line in enumerate(lines):
            self._find_sources(line, i + 1, file_key)

        # Phase 2 : Propager le taint
        for i, line in enumerate(lines):
            self._propagate_taint(line, i + 1, file_key)

        # Phase 3 : Identifier les sinks
        for i, line in enumerate(lines):
            self._find_sinks(line, i + 1, file_key)

    def _find_sources(self, line: str, line_num: int, file_key: str) -> None:
        """Identifie les sources (tous les appels de la ligne, pas juste le 1er)."""
        assigned_var = self._extract_assigned_var(line)
        for call in re.finditer(r'(\w+)\s*\(([^)]*)\)', line):
            call_text = call.group(0)
            for source, patterns in self.SOURCE_PATTERNS.items():
                if any(re.search(p, call_text) for p in patterns):
                    if assigned_var:
                        self.file_taints[file_key][assigned_var] = source
                    for arg in self._split_args(call.group(2)):
                        self.file_taints[file_key][arg] = source
                    break

    def _split_args(self, args_str: str) -> List[str]:
        """Découpe les arguments d'un appel en noms de variables."""
        args = []
        args_str = re.sub(r'"[^"]*"', '""', args_str)
        for arg in args_str.split(','):
            for var in re.findall(r'[A-Za-z_]\w*', arg):
                if var not in args:
                    args.append(var)
        return args

    def _propagate_taint(self, line: str, line_num: int, file_key: str) -> None:
        """Propage le taint."""
        assign_match = re.match(r'\s*(\w+)\s*=\s*(\w+)', line)
        if assign_match:
            dest_var = assign_match.group(1)
            src_var = assign_match.group(2)
            if src_var in self.file_taints.get(file_key, {}):
                self.file_taints[file_key][dest_var] = self.file_taints[file_key][src_var]

    def _find_sinks(self, line: str, line_num: int, file_key: str) -> None:
        """Identifie les sinks (tous les appels de la ligne)."""
        for call in re.finditer(r'(\w+)\s*\(([^)]*)\)', line):
            call_text = call.group(0)
            args = self._split_args(call.group(2))
            for sink, patterns in self.SINK_PATTERNS.items():
                if any(re.search(p, call_text) for p in patterns):
                    for arg in args:
                        if arg in self.file_taints.get(file_key, {}):
                            source = self.file_taints[file_key][arg]
                            self.flows.append(TaintFlow(
                                source=source,
                                sink=sink,
                                variable=arg,
                                source_file=file_key,
                                source_line=line_num,
                                sink_file=file_key,
                                sink_line=line_num,
                                path=[arg],
                                severity=self._severity_for_sink(sink),
                                description=f"Taint flow: {source.value} → {sink.value} via '{arg}'",
                            ))
                    break

    def _analyze_cross_file(self, source_files: List[Path], language: str) -> None:
        """Analyse cross-fichier : propage le taint via les valeurs de retour."""
        # Indexe les fonctions qui retournent des données taintées
        tainted_return_funcs: Dict[str, TaintSource] = {}
        for file_path in source_files:
            file_key = str(file_path)
            try:
                content = file_path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            for m in re.finditer(r'(\w+)\s*\([^)]*\)\s*\{', content):
                func_name = m.group(1)
                if func_name in ("if", "for", "while", "switch"):
                    continue
                body = content[m.end():m.end() + 4000]
                for ret in re.finditer(r'return\s+(\w+)', body):
                    ret_var = ret.group(1)
                    if ret_var in self.file_taints.get(file_key, {}):
                        tainted_return_funcs[func_name] = self.file_taints[file_key][ret_var]
                        break
        if not tainted_return_funcs:
            return
        # Propage : x = tainted_func(...) contamine x, puis re-détecte les sinks
        for file_path in source_files:
            file_key = str(file_path)
            try:
                lines = file_path.read_text(encoding="utf-8", errors="ignore").split('\n')
            except OSError:
                continue
            dirty = False
            for line in lines:
                for assign in re.finditer(r'(\w+)\s*=\s*(\w+)\s*\(', line):
                    dest_var, func_name = assign.group(1), assign.group(2)
                    if func_name in tainted_return_funcs and dest_var not in self.file_taints.get(file_key, {}):
                        self.file_taints.setdefault(file_key, {})[dest_var] = tainted_return_funcs[func_name]
                        dirty = True
            if dirty:
                for i, line in enumerate(lines):
                    before = len(self.flows)
                    self._find_sinks(line, i + 1, file_key)
                    for flow in self.flows[before:]:
                        flow.path = [f"{flow.variable} (via cross-file return)"] + flow.path

    def _extract_assigned_var(self, line: str) -> str:
        """Extrait la variable assignée."""
        match = re.match(r'\s*(\w+)\s*=', line)
        return match.group(1) if match else ""

    def _extract_function_args(self, line: str) -> List[str]:
        """Extrait les arguments."""
        match = re.search(r'\w+\s*\(([^)]*)\)', line)
        if not match:
            return []
        args_str = match.group(1)
        args = []
        for arg in args_str.split(','):
            arg = arg.strip()
            words = arg.split()
            if words:
                var = words[-1]
                var = re.sub(r'[+\-*/%()\[\]]', '', var)
                if var and var.isidentifier():
                    args.append(var)
        return args

    def _severity_for_sink(self, sink: TaintSink) -> str:
        """Retourne la sévérité."""
        severity_map = {
            TaintSink.BUFFER_OVERFLOW: "high",
            TaintSink.COMMAND_EXEC: "critical",
            TaintSink.SQL_QUERY: "critical",
            TaintSink.FILE_WRITE: "medium",
            TaintSink.MEMORY_WRITE: "medium",
            TaintSink.FORMAT_STRING: "high",
            TaintSink.XSS: "high",
            TaintSink.PATH_TRAVERSAL: "high",
        }
        return severity_map.get(sink, "medium")

    def to_dict(self) -> Dict[str, Any]:
        """Exporte les résultats."""
        return {
            "total_flows": len(self.flows),
            "flows": [
                {
                    "source": f.source.value,
                    "sink": f.sink.value,
                    "variable": f.variable,
                    "source_file": f.source_file,
                    "source_line": f.source_line,
                    "sink_file": f.sink_file,
                    "sink_line": f.sink_line,
                    "severity": f.severity,
                    "description": f.description,
                }
                for f in self.flows
            ],
            "files_analyzed": len(self.file_taints),
        }
