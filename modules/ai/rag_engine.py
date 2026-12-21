"""RAGEngine — synthèse déterministe de findings (offline-first).

Ce module fournit l'API historiquement importée par ``r3con ai summarize``.
Il ne contacte aucun fournisseur IA : la synthèse est calculée localement à
partir des findings (compteurs, types, fichiers, remédiations). Cela garantit
un comportement reproductible même sans clé API ni réseau.
"""
from __future__ import annotations

from collections import Counter
from typing import Any, Dict, Iterable, List

from .smart_rag import SmartRAG


def _as_findings(value: Any) -> List[Dict[str, Any]]:
    """Accepte une liste, un dict {findings:[...]} ou un rapport r3con."""
    if isinstance(value, list):
        return [f for f in value if isinstance(f, dict)]
    if isinstance(value, dict):
        for key in ("findings", "results", "reports"):
            nested = value.get(key)
            if isinstance(nested, list):
                return [f for f in nested if isinstance(f, dict)]
        return []
    return []


class RAGEngine:
    """Petit moteur RAG local + synthèse de findings."""

    def __init__(self, use_ai: bool = False):
        self.use_ai = use_ai
        self._rag = SmartRAG()

    def add_findings(self, findings: Iterable[Dict[str, Any]]) -> None:
        self._rag.add_findings(list(findings))

    def query(self, question: str, context: Dict[str, Any] | None = None) -> Dict[str, Any]:
        return self._rag.query(question, context=context)

    def summarize_findings(self, findings: Any) -> str:
        """Produit une synthèse structurée, sans appel réseau."""
        items = _as_findings(findings)
        if not items:
            return "No findings to summarize."

        severities = Counter(
            str(f.get("severity", "info")).upper() for f in items
        )
        types = Counter(
            str(f.get("type") or f.get("finding_type") or "unknown")
            for f in items
        )
        files = Counter(
            str(f.get("file") or f.get("target") or "?") for f in items
        )

        lines = [
            f"Findings: {len(items)}",
            "Severities: " + ", ".join(
                f"{sev}={count}"
                for sev, count in sorted(
                    severities.items(),
                    key=lambda kv: (kv[0] not in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"), kv[0]),
                )
            ),
            "",
            "Top types:",
        ]
        for name, count in types.most_common(5):
            lines.append(f"  - {name}: {count}")

        lines.append("")
        lines.append("Top targets:")
        for name, count in files.most_common(5):
            lines.append(f"  - {name}: {count}")

        top = sorted(
            items,
            key=lambda f: (
                {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}.get(
                    str(f.get("severity", "info")).upper(), 4
                ),
                str(f.get("description", "")),
            ),
        )[:5]
        if top:
            lines.append("")
            lines.append("Priority findings:")
            for f in top:
                sev = str(f.get("severity", "info")).upper()
                desc = str(f.get("description") or f.get("message") or "")[:120]
                lines.append(f"  [{sev}] {desc}")

        recommendations = [
            str(f.get("recommendation"))
            for f in top
            if f.get("recommendation")
        ]
        if recommendations:
            lines.append("")
            lines.append("Recommendations:")
            for rec in dict.fromkeys(recommendations):
                lines.append(f"  - {rec}")

        return "\n".join(lines)


__all__ = ["RAGEngine"]
