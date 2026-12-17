"""Call Graph Analyzer v8.0.0
Graphe d'appels pour analyse interprocedural.

Fonctionnalités :
- Extraction du graphe d'appels
- Détection de fonctions inatteignables
- Analyse de complexité cyclomatique
- Détection de récursion
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Set, Tuple
from dataclasses import dataclass, field
from collections import defaultdict


@dataclass
class CallEdge:
    """Arête du graphe d'appels."""
    caller: str
    callee: str
    location: str
    call_type: str = "direct"  # direct, indirect, virtual


@dataclass
class FunctionNode:
    """Nœud de fonction."""
    name: str
    location: str
    calls: List[str] = field(default_factory=list)
    called_by: List[str] = field(default_factory=list)
    complexity: int = 1
    is_recursive: bool = False
    is_dead: bool = False


class CallGraph:
    """Graphe d'appels."""

    def __init__(self):
        self.functions: Dict[str, FunctionNode] = {}
        self.edges: List[CallEdge] = []

    def add_function(self, name: str, location: str = "") -> None:
        """Ajoute une fonction au graphe."""
        if name not in self.functions:
            self.functions[name] = FunctionNode(name=name, location=location)

    def add_call(self, caller: str, callee: str, location: str = "", call_type: str = "direct") -> None:
        """Ajoute un appel au graphe."""
        self.add_function(caller)
        self.add_function(callee)

        self.edges.append(CallEdge(caller=caller, callee=callee, location=location, call_type=call_type))

        if callee not in self.functions[caller].calls:
            self.functions[caller].calls.append(callee)
        if caller not in self.functions[callee].called_by:
            self.functions[callee].called_by.append(caller)

    def analyze(self) -> Dict[str, Any]:
        """Analyse le graphe."""
        # Détection de récursion
        self._detect_recursion()

        # Calcul de la complexité cyclomatique
        self._compute_complexity()

        # Détection de code mort
        self._detect_dead_code()

        return self.to_dict()

    def _detect_recursion(self) -> None:
        """Détecte les fonctions récursives."""
        for name, func in self.functions.items():
            if name in func.calls:
                func.is_recursive = True

    def _compute_complexity(self) -> None:
        """Calcule la complexité cyclomatique."""
        for name, func in self.functions.items():
            # Complexité = 1 + nombre de décisions
            # Pour l'instant, on utilise le nombre d'appels comme proxy
            func.complexity = 1 + len(func.calls)

    def _detect_dead_code(self) -> None:
        """Détecte les fonctions inatteignables."""
        # Fonctions jamais appelées (sauf main)
        for name, func in self.functions.items():
            if not func.called_by and name not in ("main", "_start", "WinMain"):
                func.is_dead = True

    def get_call_chain(self, start: str, end: str, max_depth: int = 10) -> List[List[str]]:
        """Trouve les chaînes d'appels entre deux fonctions."""
        chains = []
        self._dfs_chains(start, end, [start], chains, 0, max_depth)
        return chains

    def _dfs_chains(self, current: str, target: str, path: List[str], chains: List[List[str]], depth: int, max_depth: int) -> None:
        """DFS pour trouver les chaînes d'appels."""
        if depth > max_depth:
            return
        if current == target:
            chains.append(path[:])
            return
        if current not in self.functions:
            return
        for callee in self.functions[current].calls:
            if callee not in path:  # Évite les cycles
                path.append(callee)
                self._dfs_chains(callee, target, path, chains, depth + 1, max_depth)
                path.pop()

    def to_dict(self) -> Dict[str, Any]:
        """Exporte le graphe en dictionnaire."""
        return {
            "total_functions": len(self.functions),
            "total_edges": len(self.edges),
            "functions": {
                name: {
                    "location": f.location,
                    "calls": f.calls,
                    "called_by": f.called_by,
                    "complexity": f.complexity,
                    "is_recursive": f.is_recursive,
                    "is_dead": f.is_dead,
                }
                for name, f in self.functions.items()
            },
            "edges": [
                {
                    "caller": e.caller,
                    "callee": e.callee,
                    "location": e.location,
                    "type": e.call_type,
                }
                for e in self.edges
            ],
        }


class CallGraphBuilder:
    """Builder pour le graphe d'appels."""

    def __init__(self):
        self.graph = CallGraph()

    def build_from_source(self, code: str, language: str = "c") -> CallGraph:
        """Construit le graphe depuis le code source."""
        if language == "c":
            self._build_from_c(code)
        elif language == "python":
            self._build_from_python(code)
        return self.graph

    def _build_from_c(self, code: str) -> None:
        """Construit le graphe depuis du C."""
        # Extraction des fonctions
        func_pattern = r'(\w+)\s*\([^)]*\)\s*\{'
        funcs = list(re.finditer(func_pattern, code))

        for i, func_match in enumerate(funcs):
            func_name = func_match.group(1)
            if func_name in ("if", "for", "while", "switch"):
                continue

            # Détermine le corps de la fonction
            start = func_match.end()
            brace_count = 1
            pos = start
            while pos < len(code) and brace_count > 0:
                if code[pos] == '{':
                    brace_count += 1
                elif code[pos] == '}':
                    brace_count -= 1
                pos += 1
            body = code[start:pos]

            self.graph.add_function(func_name, f"line {code[:func_match.start()].count(chr(10)) + 1}")

            # Extraction des appels
            call_pattern = r'(\w+)\s*\('
            for call_match in re.finditer(call_pattern, body):
                callee = call_match.group(1)
                if callee not in ("if", "for", "while", "switch", "return", "sizeof"):
                    self.graph.add_call(func_name, callee)

    def _build_from_python(self, code: str) -> None:
        """Construit le graphe depuis du Python."""
        # Extraction des fonctions
        func_pattern = r'def\s+(\w+)\s*\('
        funcs = list(re.finditer(func_pattern, code))

        for func_match in funcs:
            func_name = func_match.group(1)
            self.graph.add_function(func_name)

            # Détermine le corps (indentation)
            start = func_match.end()
            lines = code[start:].split('\n')
            body_lines = []
            for line in lines[1:]:
                if line.startswith(' ') or line.startswith('\t') or not line.strip():
                    body_lines.append(line)
                else:
                    break
            body = '\n'.join(body_lines)

            # Extraction des appels
            call_pattern = r'(\w+)\s*\('
            for call_match in re.finditer(call_pattern, body):
                callee = call_match.group(1)
                if callee not in ("if", "for", "while", "return", "print", "len", "range"):
                    self.graph.add_call(func_name, callee)
