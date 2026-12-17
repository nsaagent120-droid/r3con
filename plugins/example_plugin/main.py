"""Example r3con Plugin v8.5.0
Exemple de plugin pour le système de marketplace r3con.

Ce plugin démontre comment créer un plugin tiers qui :
- Analyse une cible
- Retourne des findings au format r3con
- S'intègre avec l'orchestrateur
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List


def initialize(config: Dict[str, Any] = None) -> "ExamplePlugin":
    """Initialise le plugin."""
    return ExamplePlugin(config or {})


class ExamplePlugin:
    """Plugin d'exemple pour r3con."""

    def __init__(self, config: Dict[str, Any]):
        self.config = config
        self.name = "example_plugin"
        self.version = "1.0.0"

    def analyze(self, target: str, **kwargs) -> Dict[str, Any]:
        """Analyse une cible et retourne des findings."""
        findings = []

        # Vérifie si la cible est un fichier
        target_path = Path(target)
        if not target_path.is_file():
            return {
                "status": "error",
                "error": f"Target not found: {target}",
                "findings": [],
            }

        # Lit le fichier
        try:
            content = target_path.read_text(encoding="utf-8", errors="ignore")
        except OSError as exc:
            return {
                "status": "error",
                "error": str(exc),
                "findings": [],
            }

        # Analyse : recherche de patterns dangereux
        dangerous_patterns = [
            (r"eval\s*\(", "Code Injection", "critical"),
            (r"exec\s*\(", "Code Execution", "critical"),
            (r"system\s*\(", "Command Injection", "critical"),
            (r"strcpy\s*\(", "Buffer Overflow", "high"),
            (r"strcat\s*\(", "Buffer Overflow", "high"),
            (r"sprintf\s*\(", "Buffer Overflow", "high"),
            (r"gets\s*\(", "Buffer Overflow", "high"),
            (r"password\s*=\s*['\"]", "Hardcoded Credentials", "high"),
            (r"secret\s*=\s*['\"]", "Hardcoded Credentials", "high"),
            (r"api_key\s*=\s*['\"]", "Hardcoded Credentials", "high"),
        ]

        for pattern, finding_type, severity in dangerous_patterns:
            matches = list(re.finditer(pattern, content, re.IGNORECASE))
            for match in matches:
                line_num = content[:match.start()].count('\n') + 1
                findings.append({
                    "id": f"example_{len(findings)}",
                    "type": finding_type,
                    "description": f"Found {finding_type} pattern: {match.group()}",
                    "severity": severity,
                    "file": str(target_path),
                    "line": line_num,
                    "code": match.group(),
                    "recommendation": "Review and fix this pattern",
                })

        return {
            "status": "ok",
            "plugin": self.name,
            "version": self.version,
            "target": str(target_path),
            "findings": findings,
            "total_findings": len(findings),
        }

    def get_info(self) -> Dict[str, Any]:
        """Retourne les informations du plugin."""
        return {
            "name": self.name,
            "version": self.version,
            "description": "Example plugin for r3con",
            "author": "r3con",
        }
