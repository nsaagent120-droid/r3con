"""Taint Analysis Engine v8.0.0
Suivi de source → sink pour détecter les flux de données dangereux.

Exemple : entrée utilisateur → strcpy → buffer overflow
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Set, Tuple
from dataclasses import dataclass, field
from enum import Enum


class TaintSource(Enum):
    USER_INPUT = "user_input"
    NETWORK = "network"
    FILE = "file"
    ENV = "env"
    UNKNOWN = "unknown"


class TaintSink(Enum):
    BUFFER_OVERFLOW = "buffer_overflow"
    COMMAND_EXEC = "command_exec"
    SQL_QUERY = "sql_query"
    FILE_WRITE = "file_write"
    MEMORY_WRITE = "memory_write"
    FORMAT_STRING = "format_string"


@dataclass
class TaintFlow:
    """Flux de données source → sink."""
    source: TaintSource
    sink: TaintSink
    variable: str
    source_location: str
    sink_location: str
    path: List[str] = field(default_factory=list)
    severity: str = "high"
    description: str = ""
    guarded: bool = False


class TaintAnalyzer:
    """Moteur d'analyse de taint."""

    # Sources de données non fiables
    SOURCE_PATTERNS = {
        TaintSource.USER_INPUT: [
            r"gets\s*\(", r"scanf\s*\(", r"getchar\s*\(",
            r"argv\[", r"input\s*\(", r"read\s*\(.*stdin",
        ],
        TaintSource.NETWORK: [
            r"recv\s*\(", r"recvfrom\s*\(", r"read\s*\(.*socket",
            r"fread\s*\(.*socket",
        ],
        TaintSource.FILE: [
            r"fopen\s*\(", r"open\s*\(", r"read\s*\(",
            r"fread\s*\(", r"fgets\s*\(",
        ],
        TaintSource.ENV: [
            r"getenv\s*\(", r"environ\[",
        ],
    }

    # Sinks dangereux
    SINK_PATTERNS = {
        TaintSink.BUFFER_OVERFLOW: [
            r"strcpy\s*\(", r"strcat\s*\(", r"sprintf\s*\(",
            r"memcpy\s*\(", r"memmove\s*\(",
        ],
        TaintSink.COMMAND_EXEC: [
            r"system\s*\(", r"popen\s*\(", r"exec[lv]e?p?\s*\(",
        ],
        TaintSink.SQL_QUERY: [
            r"execute\s*\(.*\+", r"query\s*\(.*\+",
            r"mysql_query\s*\(", r"pg_query\s*\(",
        ],
        TaintSink.FILE_WRITE: [
            r"fwrite\s*\(", r"write\s*\(", r"fprintf\s*\(",
        ],
        TaintSink.MEMORY_WRITE: [
            r"malloc\s*\(", r"calloc\s*\(", r"realloc\s*\(",
        ],
        TaintSink.FORMAT_STRING: [
            r"printf\s*\(.*[^%]s", r"fprintf\s*\(.*[^%]s",
        ],
    }

    def __init__(self):
        self.flows: List[TaintFlow] = []
        self.tainted_vars: Dict[str, TaintSource] = {}
        self._guarded_taints: Set[str] = set()

    def analyze(self, code: str, language: str = "c") -> List[TaintFlow]:
        """Analyse le code pour détecter les flux de taint."""
        self.flows = []
        self.tainted_vars = {}

        lines = code.split('\n')

        # Phase 1 : Identifier les sources
        for i, line in enumerate(lines):
            self._find_sources(line, i + 1)

        # Gardes calculés AVANT propagation : une copie à longueur
        # validée (memcpy(dst, src, len) avec `len` gardé) contamine
        # la destination en mode "gardé" plutôt que brut
        guarded_vars = self._find_guarded_vars(code)
        self._guarded_taints: Set[str] = set()

        # Phases 2/2b en point fixe : assignations, copies, puis
        # interprocédural — répété jusqu'à stabilité (max 5 tours) car
        # l'ordre compte (ex. param contaminé APRES la copie qui l'utilise)
        func_params = self._index_functions(code)
        for _ in range(5):
            before = dict(self.tainted_vars)
            for i, line in enumerate(lines):
                self._propagate_taint(line, i + 1, guarded_vars)
            for line in lines:
                for call in re.finditer(r'(\w+)\s*\(([^)]*)\)', line):
                    callee, arg_str = call.group(1), call.group(2)
                    if callee not in func_params:
                        continue
                    actuals = self._split_args(arg_str)
                    for param, actual in zip(func_params[callee], actuals):
                        if actual in self.tainted_vars and param not in self.tainted_vars:
                            self.tainted_vars[param] = self.tainted_vars[actual]
            if self.tainted_vars == before:
                break

        # Phase 3 : Identifier les sinks
        for i, line in enumerate(lines):
            self._find_sinks(line, i + 1, guarded_vars)

        return self.flows

        return self.flows

    def _find_guarded_vars(self, code: str) -> Set[str]:
        """Variables protégées par un garde-fou.

        Seules comptent les validations : comparaisons d'intervalle
        (`len < N`, `size >= 0`), tests NULL (`!p`, `p == NULL`) ou
        longueur (`strlen(x) < N`). Un test d'égalité sur le contenu
        (`buf[0] == 'X'`) n'est PAS une validation.
        """
        guarded = set()
        for m in re.finditer(r'if\s*\(([^)]*)\)', code):
            cond = m.group(1)
            is_guard = (
                re.search(r'!\s*\w+', cond)  # !p, !len
                or re.search(r'\bNULL\b', cond)  # p == NULL
                or re.search(r'\b(strlen|sizeof|len|size|length|n)\b.{0,10}(<|<=|>|>=)', cond)
                or re.search(r'(<|<=|>|>=).{0,10}\b(len|size|length|n)\b', cond)
                or re.search(r'\b(size|len|length|n)\b\s*(<|<=|>|>=)', cond)
            )
            if is_guard:
                for var in re.findall(r'[A-Za-z_]\w*', cond):
                    guarded.add(var)
        return guarded

    def _downgrade(self, severity: str) -> str:
        order = ["critical", "high", "medium", "low", "info"]
        try:
            return order[min(order.index(severity) + 1, len(order) - 1)]
        except ValueError:
            return severity

    def _index_functions(self, code: str) -> Dict[str, List[str]]:
        """Indexe les définitions de fonctions : nom -> paramètres."""
        index = {}
        for m in re.finditer(r'\b(\w+)\s*\(([^)]*)\)\s*\{', code):
            name = m.group(1)
            if name in ("if", "for", "while", "switch"):
                continue
            params = []
            for p in m.group(2).split(','):
                p = p.strip()
                if p and p != 'void':
                    tokens = re.sub(r'[\*&]', ' ', p).split()
                    if tokens:
                        params.append(tokens[-1])
            index[name] = params
        return index

    def _find_sources(self, line: str, line_num: int) -> None:
        """Identifie les sources de données non fiables (tous les appels)."""
        assigned_var = self._extract_assigned_var(line)
        for call in re.finditer(r'(\w+)\s*\(([^)]*)\)', line):
            call_text = call.group(0)
            for source, patterns in self.SOURCE_PATTERNS.items():
                if any(re.search(p, call_text) for p in patterns):
                    if assigned_var:
                        self.tainted_vars[assigned_var] = source
                    for arg in self._split_args(call.group(2)):
                        self.tainted_vars[arg] = source
                    break

    def _split_args(self, args_str: str) -> List[str]:
        """Découpe les arguments d'un appel en noms de variables.

        Extrait TOUS les identifiants (pas seulement le dernier mot) pour
        supporter les expressions : system(buf + 1), memcpy(d, s, n * 2).
        """
        args = []
        # Retire les littéraux "..." (ex. "%s" ne doit pas donner la var "s")
        args_str = re.sub(r'"[^"]*"', '""', args_str)
        for arg in args_str.split(','):
            for var in re.findall(r'[A-Za-z_]\w*', arg):
                if var not in args:
                    args.append(var)
        return args

    # Fonctions de copie : dest (arg 0) est contaminé si une source l'est
    COPY_FUNCS = frozenset({"strcpy", "strcat", "strncpy", "strncat",
                            "memcpy", "memmove", "sprintf", "snprintf"})

    def _propagate_taint(self, line: str, line_num: int, guarded_vars=None) -> None:
        """Propage le taint à travers les assignations et les copies."""
        guarded_vars = guarded_vars or set()
        # Pattern : var = ...tainted... (n'importe où dans la ligne)
        for assign_match in re.finditer(r'(\w+)\s*=\s*([^;]+)', line):
            dest_var = assign_match.group(1)
            rhs = assign_match.group(2)
            if dest_var in ("==", "!=", "<=", ">="):
                continue
            for var, source in list(self.tainted_vars.items()):
                if re.search(rf'\b{re.escape(var)}\b', rhs):
                    self.tainted_vars[dest_var] = source
                    break
        # Sémantique de copie : strcpy(buf, input) contamine buf (tous appels).
        # Si la LONGUEUR est gardée (memcpy(dst, src, len_validé)), la
        # destination est contaminée en mode gardé.
        for call_match in re.finditer(r'(\w+)\s*\(([^)]*)\)', line):
            func_name = call_match.group(1)
            if func_name in self.COPY_FUNCS:
                args = self._split_args(call_match.group(2))
                if args:
                    for src_arg in args[1:]:
                        if src_arg in self.tainted_vars:
                            self.tainted_vars[args[0]] = self.tainted_vars[src_arg]
                            length_args = [a for a in args[2:] if a in guarded_vars]
                            if length_args:
                                self._guarded_taints.add(args[0])
                            break

    def _find_sinks(self, line: str, line_num: int, guarded_vars=None) -> None:
        """Identifie les sinks dangereux (tous les appels de la ligne)."""
        guarded_vars = guarded_vars or set()
        for call in re.finditer(r'(\w+)\s*\(([^)]*)\)', line):
            call_text = call.group(0)
            args = self._split_args(call.group(2))
            for sink, patterns in self.SINK_PATTERNS.items():
                if any(re.search(p, call_text) for p in patterns):
                    for arg in args:
                        if arg in self.tainted_vars:
                            source = self.tainted_vars[arg]
                            guarded = arg in guarded_vars or arg in self._guarded_taints
                            severity = self._severity_for_sink(sink)
                            desc = f"Taint flow: {source.value} → {sink.value} via '{arg}'"
                            if guarded:
                                severity = self._downgrade(severity)
                                desc += " [guarded: input validé en amont — vérifier]"
                            self.flows.append(TaintFlow(
                                source=source,
                                sink=sink,
                                variable=arg,
                                source_location=f"line {line_num}",
                                sink_location=f"line {line_num}",
                                path=[arg],
                                severity=severity,
                                description=desc,
                                guarded=guarded,
                            ))
                    break

    def _extract_assigned_var(self, line: str) -> str:
        """Extrait la variable assignée dans une ligne."""
        match = re.match(r'\s*(\w+)\s*=', line)
        return match.group(1) if match else ""

    def _extract_function_args(self, line: str) -> List[str]:
        """Extrait les arguments d'un appel de fonction."""
        match = re.search(r'\w+\s*\(([^)]*)\)', line)
        if not match:
            return []
        args_str = match.group(1)
        # Parse les arguments
        args = []
        for arg in args_str.split(','):
            arg = arg.strip()
            # Extrait le nom de variable (dernier mot)
            words = arg.split()
            if words:
                var = words[-1]
                # Nettoie les opérateurs
                var = re.sub(r'[+\-*/%()\[\]]', '', var)
                if var and var.isidentifier():
                    args.append(var)
        return args

    def _severity_for_sink(self, sink: TaintSink) -> str:
        """Retourne la sévérité pour un sink."""
        severity_map = {
            TaintSink.BUFFER_OVERFLOW: "high",
            TaintSink.COMMAND_EXEC: "critical",
            TaintSink.SQL_QUERY: "critical",
            TaintSink.FILE_WRITE: "medium",
            TaintSink.MEMORY_WRITE: "medium",
            TaintSink.FORMAT_STRING: "high",
        }
        return severity_map.get(sink, "medium")

    def to_dict(self) -> Dict[str, Any]:
        """Exporte les flux en dictionnaire."""
        return {
            "total_flows": len(self.flows),
            "flows": [
                {
                    "source": f.source.value,
                    "sink": f.sink.value,
                    "variable": f.variable,
                    "source_location": f.source_location,
                    "sink_location": f.sink_location,
                    "severity": f.severity,
                    "description": f.description,
                }
                for f in self.flows
            ],
            "tainted_variables": {k: v.value for k, v in self.tainted_vars.items()},
        }
