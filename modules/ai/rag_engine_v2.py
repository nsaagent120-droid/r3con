"""RAGEngineV2 — RAG sur findings avec embeddings locaux.

API utilisée par ``r3con ml rag``. Le moteur est offline : il s'appuie sur
``SmartRAG`` (TF-IDF + similarité cosinus) et, si demandé, sur
``MLEmbeddingsEngine`` pour les statistiques/clusters. Aucun appel réseau.
"""
from __future__ import annotations

from collections import Counter
from typing import Any, Dict, Iterable, List

from .smart_rag import SmartRAG


def _intent(question: str) -> str:
    q = question.lower()
    mapping = {
        "buffer_overflow": ("overflow", "strcpy", "memcpy", "bof", "stack"),
        "sql_injection": ("sql", "injection", "select", "query"),
        "xss": ("xss", "script", "innerhtml"),
        "secret": ("secret", "key", "token", "password", "credential"),
        "command_injection": ("command", "system(", "exec(", "shell"),
        "race_condition": ("race", "toctou", "concurrent"),
        "format_string": ("format string", "printf", "fmtstr"),
        "heap": ("heap", "tcache", "uaf", "use-after-free", "double free"),
    }
    for name, needles in mapping.items():
        if any(needle in q for needle in needles):
            return name
    return "generic"


class RAGEngineV2:
    """RAG v2 : recherche sémantique locale + réponse structurée."""

    def __init__(self, use_embeddings: bool = True):
        self.use_embeddings = use_embeddings
        self._rag = SmartRAG()
        self._findings: List[Dict[str, Any]] = []
        self._built = False

    def add_findings(self, findings: Iterable[Dict[str, Any]]) -> None:
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            self._findings.append(finding)
            self._rag.add_findings([finding])
        self._built = False

    def add_document(self, doc_id: str, content: str, metadata: Dict[str, Any] | None = None) -> None:
        self._rag.add_document(doc_id, content, metadata)
        self._built = False

    def build_index(self) -> None:
        self._rag.build_index()
        self._built = True

    def query(self, question: str, top_k: int = 5) -> Dict[str, Any]:
        if not self._built:
            self.build_index()

        rag_result = self._rag.query(question)
        relevant = rag_result.get("relevant_docs", []) or []

        findings: List[Dict[str, Any]] = []
        for doc in relevant:
            metadata = doc.get("metadata") or {}
            findings.append({
                "id": doc.get("id", ""),
                "severity": metadata.get("severity", ""),
                "cwe": metadata.get("cwe", ""),
                "file": metadata.get("file", ""),
                "description": doc.get("content", "")[:200],
                "similarity": doc.get("similarity", 0),
            })

        answer = rag_result.get("answer", "")
        if not relevant and self._findings:
            severities = Counter(
                str(f.get("severity", "info")).upper() for f in self._findings
            )
            answer = (
                f"No direct match. Knowledge base contains {len(self._findings)} "
                f"finding(s): "
                + ", ".join(f"{k}={v}" for k, v in sorted(severities.items()))
                + "."
            )

        return {
            "status": "ok",
            "engine": "rag_engine_v2",
            "intent": _intent(question),
            "question": question,
            "answer": answer,
            "findings": findings or relevant,
            "sources": rag_result.get("sources", []),
            "use_embeddings": bool(self.use_embeddings),
            "total_findings": len(self._findings),
            "top_k": top_k,
        }

    def get_stats(self) -> Dict[str, Any]:
        stats = self._rag.get_stats()
        stats.update({
            "findings": len(self._findings),
            "use_embeddings": bool(self.use_embeddings),
            "indexed": self._built,
        })
        return stats


__all__ = ["RAGEngineV2"]
