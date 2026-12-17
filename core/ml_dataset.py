"""Dataset ML par supervision faible v8.11.0
Construit un dataset d'entraînement réel à partir de code source :
scan avec l'analyseur statique r3con → findings → labels faibles.

Supervision faible = les labels viennent d'un enseignant déterministe
(sévérité × exploitabilité × CWE critique), PAS d'annotations humaines.
Honnête sur l'étiquette : utile pour calibrer le scorer sur du code réel,
pas pour découvrir de nouvelles classes de bugs.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Tuple


TEACHER_WEIGHTS = {
    "severity": {"critical": 100, "high": 75, "medium": 50, "low": 25, "info": 10},
    "exploitability": {"confirmed": 100, "likely": 80, "possible": 60,
                       "theoretical": 40, "unknown": 30},
}

CRITICAL_CWES = frozenset({"CWE-78", "CWE-89", "CWE-94", "CWE-798", "CWE-22",
                           "CWE-416", "CWE-120", "CWE-787"})


def teacher_label(finding: Dict) -> float:
    """Label faible 0-100 pour un finding."""
    sev = TEACHER_WEIGHTS["severity"].get(finding.get("severity", "low").lower(), 25)
    exp = TEACHER_WEIGHTS["exploitability"].get(
        finding.get("exploitability", "unknown").lower(), 30)
    score = 0.55 * sev + 0.35 * exp
    if finding.get("cwe") in CRITICAL_CWES:
        score += 10
    prov = finding.get("provenance", {})
    tools = prov.get("corroborating_tools", [])
    if isinstance(tools, list) and len(tools) > 1:
        score += 5
    return max(0.0, min(100.0, score))


def build_from_findings(findings: List[Dict]) -> Tuple[List[Dict], List[float]]:
    """Convertit des findings r3con en dataset (X, y)."""
    labels = [teacher_label(f) for f in findings]
    return findings, labels


def build_from_source_dir(source_dir: str, language: str = "c",
                          extensions: Tuple[str, ...] = (".c", ".h", ".cpp")) -> Tuple[List[Dict], List[float]]:
    """Scanne un répertoire de code réel et construit un dataset."""
    from modules.audit.static_analyzer import StaticAnalyzer

    root = Path(source_dir)
    if not root.is_dir():
        return [], []
    analyzer = StaticAnalyzer(lang=language)
    findings: List[Dict] = []
    for ext in extensions:
        for path in sorted(root.rglob(f"*{ext}")):
            try:
                code = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            for item in analyzer.analyze(code) or []:
                if isinstance(item, dict):
                    item = dict(item)
                    item.setdefault("file", str(path))
                    item.setdefault("domain", "source")
                    findings.append(item)
    return build_from_findings(findings)


def dataset_stats(findings: List[Dict], labels: List[float]) -> Dict[str, Any]:
    """Statistiques du dataset."""
    if not labels:
        return {"samples": 0}
    buckets = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for label in labels:
        if label >= 80:
            buckets["critical"] += 1
        elif label >= 60:
            buckets["high"] += 1
        elif label >= 40:
            buckets["medium"] += 1
        else:
            buckets["low"] += 1
    files = {f.get("file", "?") for f in findings if isinstance(f, dict)}
    return {"samples": len(labels),
            "mean_label": round(sum(labels) / len(labels), 2),
            "buckets": buckets, "files": len(files)}
