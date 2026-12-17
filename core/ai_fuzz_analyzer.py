"""AI Fuzz Target Analyzer v8.0.0
Analyse IA du code source/ASM pour identifier les targets de fuzzing.

Fonctionnalités :
- Identification des fonctions dangereuses
- Analyse des formats attendus
- Génération de seeds intelligents
- Stratégie de mutation adaptée
"""
from __future__ import annotations

import re
import hashlib
from typing import Any, Dict, List, Optional, Tuple
from dataclasses import dataclass, field
from enum import Enum


class FuzzTargetType(Enum):
    PARSER = "parser"
    DECODER = "decoder"
    CRYPTO = "crypto"
    NETWORK = "network"
    FILE = "file"
    FORMAT = "format"
    UNKNOWN = "unknown"


@dataclass
class FuzzTarget:
    """Target de fuzzing identifié par l'IA."""
    name: str
    target_type: FuzzTargetType
    location: str
    function_signature: str
    dangerous_calls: List[str] = field(default_factory=list)
    input_sources: List[str] = field(default_factory=list)
    format_hints: List[str] = field(default_factory=list)
    priority: int = 0
    seed_strategy: str = "random"
    mutation_strategy: str = "bit_flip"


class AIFuzzTargetAnalyzer:
    """Analyser IA pour identifier les targets de fuzzing."""

    # Patterns de fonctions dangereuses
    DANGEROUS_FUNCTIONS = {
        "strcpy": "buffer_overflow",
        "strcat": "buffer_overflow",
        "sprintf": "buffer_overflow",
        "gets": "buffer_overflow",
        "scanf": "buffer_overflow",
        "memcpy": "buffer_overflow",
        "memmove": "buffer_overflow",
        "system": "command_injection",
        "popen": "command_injection",
        "exec": "command_injection",
    }

    # Patterns de parsing
    PARSER_PATTERNS = [
        (r"parse_(header|packet|message|request|response)", "parser"),
        (r"read_(config|file|input|data)", "parser"),
        (r"decode_(json|xml|base64|hex)", "decoder"),
        (r"deserialize|unmarshal", "decoder"),
        (r"process_(packet|message|request)", "parser"),
        (r"handle_(input|data|packet)", "parser"),
    ]

    # Patterns de format
    FORMAT_PATTERNS = [
        (r"%[sdxX]", "printf_format"),
        (r"0x[0-9a-fA-F]+", "hex"),
        (r"\\x[0-9a-fA-F]{2}", "escape_sequence"),
        (r"\\d{4}-\\d{2}-\\d{2}", "date"),
        (r"[A-Za-z0-9+/]{20,}={0,2}", "base64"),
    ]

    def __init__(self):
        self.targets: List[FuzzTarget] = []

    def analyze_source(self, code: str, language: str = "c") -> List[FuzzTarget]:
        """Analyse du code source pour identifier les targets de fuzzing."""
        self.targets = []

        # Extraction des fonctions
        functions = self._extract_functions(code, language)

        for func_name, func_body in functions:
            target = self._analyze_function(func_name, func_body, code)
            if target:
                self.targets.append(target)

        # Tri par priorité
        self.targets.sort(key=lambda t: t.priority, reverse=True)

        return self.targets

    def analyze_asm(self, asm: str) -> List[FuzzTarget]:
        """Analyse du code assembleur pour identifier les targets de fuzzing."""
        self.targets = []

        # Recherche de calls dangereux
        for func_name, vuln_type in self.DANGEROUS_FUNCTIONS.items():
            if func_name in asm:
                # Trouve la fonction contenant ce call
                target = FuzzTarget(
                    name=f"asm_{func_name}",
                    target_type=FuzzTargetType.UNKNOWN,
                    location="asm",
                    function_signature="",
                    dangerous_calls=[func_name],
                    priority=80,
                    seed_strategy="dangerous_function",
                )
                self.targets.append(target)

        return self.targets

    def generate_corpus(self, target: FuzzTarget, count: int = 10) -> List[bytes]:
        """Génère un corpus de seeds pour un target."""
        seeds = []

        # Seeds basés sur le type de target
        if target.target_type == FuzzTargetType.PARSER:
            seeds.extend(self._generate_parser_seeds(target, count))
        elif target.target_type == FuzzTargetType.DECODER:
            seeds.extend(self._generate_decoder_seeds(target, count))
        elif target.target_type == FuzzTargetType.CRYPTO:
            seeds.extend(self._generate_crypto_seeds(target, count))
        elif target.target_type == FuzzTargetType.NETWORK:
            seeds.extend(self._generate_network_seeds(target, count))
        elif target.target_type == FuzzTargetType.FILE:
            seeds.extend(self._generate_file_seeds(target, count))
        else:
            seeds.extend(self._generate_generic_seeds(target, count))

        return seeds[:count]

    def _extract_functions(self, code: str, language: str) -> List[Tuple[str, str]]:
        """Extrait les fonctions du code source."""
        functions = []

        if language == "c":
            # Pattern pour fonctions C
            pattern = r'(\w+)\s*\([^)]*\)\s*\{([^}]*(?:\{[^}]*\}[^}]*)*)\}'
            matches = re.finditer(pattern, code, re.DOTALL)
            for m in matches:
                func_name = m.group(1)
                func_body = m.group(0)
                if func_name not in ("if", "for", "while", "switch", "return"):
                    functions.append((func_name, func_body))

        elif language == "python":
            # Pattern pour fonctions Python
            pattern = r'def\s+(\w+)\s*\([^)]*\):'
            matches = re.finditer(pattern, code)
            for m in matches:
                func_name = m.group(1)
                # Extrait le corps (indentation)
                start = m.start()
                lines = code[start:].split('\n')
                body_lines = [lines[0]]
                for line in lines[1:]:
                    if line.startswith(' ') or line.startswith('\t') or not line.strip():
                        body_lines.append(line)
                    else:
                        break
                func_body = '\n'.join(body_lines)
                functions.append((func_name, func_body))

        return functions

    def _analyze_function(self, func_name: str, func_body: str, full_code: str) -> Optional[FuzzTarget]:
        """Analyse une fonction pour déterminer si c'est un target de fuzzing."""
        dangerous_calls = []
        input_sources = []
        format_hints = []

        # Recherche de fonctions dangereuses
        for func, vuln_type in self.DANGEROUS_FUNCTIONS.items():
            if re.search(rf'\b{func}\s*\(', func_body):
                dangerous_calls.append(func)

        # Recherche de patterns de parsing
        target_type = FuzzTargetType.UNKNOWN
        for pattern, type_name in self.PARSER_PATTERNS:
            if re.search(pattern, func_name, re.IGNORECASE):
                target_type = FuzzTargetType.PARSER
                break

        # Recherche de sources d'input
        input_patterns = [
            (r'recv\s*\(', 'network'),
            (r'read\s*\(', 'file'),
            (r'fread\s*\(', 'file'),
            (r'getchar\s*\(', 'stdin'),
            (r'argv\[', 'argv'),
            (r'getenv\s*\(', 'env'),
        ]
        for pattern, source in input_patterns:
            if re.search(pattern, func_body):
                input_sources.append(source)

        # Recherche de hints de format
        for pattern, hint in self.FORMAT_PATTERNS:
            if re.search(pattern, func_body):
                format_hints.append(hint)

        # Détermine le type si pas encore fait
        if target_type == FuzzTargetType.UNKNOWN:
            if dangerous_calls:
                target_type = FuzzTargetType.FORMAT
            elif input_sources:
                target_type = FuzzTargetType.PARSER

        # Calcule la priorité
        priority = len(dangerous_calls) * 30 + len(input_sources) * 15 + len(format_hints) * 5

        # Si rien d'intéressant, retourne None
        if priority == 0:
            return None

        # Détermine la stratégie de mutation
        mutation_strategy = self._select_mutation_strategy(target_type, dangerous_calls)

        return FuzzTarget(
            name=func_name,
            target_type=target_type,
            location=full_code[:200],
            function_signature=func_body[:100],
            dangerous_calls=dangerous_calls,
            input_sources=input_sources,
            format_hints=format_hints,
            priority=priority,
            seed_strategy=target_type.value,
            mutation_strategy=mutation_strategy,
        )

    def _select_mutation_strategy(self, target_type: FuzzTargetType, dangerous_calls: List[str]) -> str:
        """Sélectionne la stratégie de mutation."""
        if "strcpy" in dangerous_calls or "sprintf" in dangerous_calls:
            return "boundary_values"
        elif target_type == FuzzTargetType.PARSER:
            return "format_aware"
        elif target_type == FuzzTargetType.DECODER:
            return "bit_flip"
        elif target_type == FuzzTargetType.CRYPTO:
            return "boundary_values"
        else:
            return "random"

    def _generate_parser_seeds(self, target: FuzzTarget, count: int) -> List[bytes]:
        """Génère des seeds pour un parser."""
        seeds = []
        # Seeds de base
        seeds.append(b"")
        seeds.append(b"A")
        seeds.append(b"\x00")
        seeds.append(b"\xff")
        # Seeds avec formats
        for hint in target.format_hints:
            if hint == "printf_format":
                seeds.append(b"%s%d%x")
            elif hint == "hex":
                seeds.append(b"0x41414141")
        # Seeds de boundary
        seeds.append(b"A" * 256)
        seeds.append(b"A" * 1024)
        return seeds

    def _generate_decoder_seeds(self, target: FuzzTarget, count: int) -> List[bytes]:
        """Génère des seeds pour un decoder."""
        seeds = []
        seeds.append(b"")
        seeds.append(b"\x00\x00\x00\x00")
        seeds.append(b"\xff\xff\xff\xff")
        seeds.append(b"AAAA")
        seeds.append(b"\x89PNG\r\n\x1a\n")
        seeds.append(b"\x1f\x8b\x08")  # gzip
        return seeds

    def _generate_crypto_seeds(self, target: FuzzTarget, count: int) -> List[bytes]:
        """Génère des seeds pour la crypto."""
        seeds = []
        seeds.append(b"")
        seeds.append(b"\x00" * 16)
        seeds.append(b"\xff" * 16)
        seeds.append(b"A" * 32)
        return seeds

    def _generate_network_seeds(self, target: FuzzTarget, count: int) -> List[bytes]:
        """Génère des seeds pour le réseau."""
        seeds = []
        # HTTP
        seeds.append(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        # DNS
        seeds.append(b"\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        # TCP SYN
        seeds.append(b"\x02\x00\x00\x00")
        return seeds

    def _generate_file_seeds(self, target: FuzzTarget, count: int) -> List[bytes]:
        """Génère des seeds pour les fichiers."""
        seeds = []
        # ELF
        seeds.append(b"\x7fELF\x02\x01\x01" + b"\x00" * 9)
        # PE
        seeds.append(b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff")
        # PNG
        seeds.append(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
        # JPEG
        seeds.append(b"\xff\xd8\xff\xe0\x00\x10JFIF")
        return seeds

    def _generate_generic_seeds(self, target: FuzzTarget, count: int) -> List[bytes]:
        """Génère des seeds génériques."""
        seeds = []
        seeds.append(b"")
        seeds.append(b"A")
        seeds.append(b"\x00")
        seeds.append(b"A" * 100)
        return seeds

    def to_dict(self) -> Dict[str, Any]:
        """Exporte les targets en dictionnaire."""
        return {
            "total_targets": len(self.targets),
            "targets": [
                {
                    "name": t.name,
                    "type": t.target_type.value,
                    "priority": t.priority,
                    "dangerous_calls": t.dangerous_calls,
                    "input_sources": t.input_sources,
                    "format_hints": t.format_hints,
                    "seed_strategy": t.seed_strategy,
                    "mutation_strategy": t.mutation_strategy,
                }
                for t in self.targets
            ],
        }
