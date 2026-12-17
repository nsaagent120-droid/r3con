"""Smart RAG v2 v8.0.0
RAG avec embeddings sémantiques pour recherche intelligente.

Améliorations v2 :
- Embeddings sémantiques (TF-IDF + cosine similarity)
- Recherche par similarité (pas juste keywords)
- Contexte enrichi automatiquement
- Ranking intelligent des résultats
"""
from __future__ import annotations

import re
import math
import json
from typing import Any, Dict, List, Tuple
from collections import Counter
from pathlib import Path


class SmartRAG:
    """RAG Engine v2 avec embeddings sémantiques."""

    def __init__(self):
        self.documents: List[Dict] = []
        self.embeddings: List[Dict[str, float]] = []
        self.vocabulary: set = set()
        self.idf: Dict[str, float] = {}

    def add_document(self, doc_id: str, content: str, metadata: Dict = None) -> None:
        """Ajoute un document à la base de connaissances."""
        doc = {
            "id": doc_id,
            "content": content,
            "metadata": metadata or {},
        }
        self.documents.append(doc)
        # Met à jour le vocabulaire
        tokens = self._tokenize(content)
        self.vocabulary.update(tokens)

    def add_findings(self, findings: List[Dict]) -> None:
        """Ajoute des findings à la base de connaissances."""
        for f in findings:
            content = f"{f.get('type', '')} {f.get('description', '')} {f.get('code', '')}"
            self.add_document(
                doc_id=f.get("id", ""),
                content=content,
                metadata={
                    "severity": f.get("severity", ""),
                    "cwe": f.get("cwe", ""),
                    "file": f.get("file", ""),
                }
            )

    def build_index(self) -> None:
        """Construit l'index TF-IDF."""
        # Calcule l'IDF
        doc_count = len(self.documents)
        term_doc_count: Counter = Counter()

        for doc in self.documents:
            terms = self._tokenize(doc["content"])
            unique_terms = set(terms)
            for term in unique_terms:
                term_doc_count[term] += 1

        self.idf = {
            term: math.log(doc_count / (count + 1)) + 1
            for term, count in term_doc_count.items()
        }

        # Calcule les embeddings TF-IDF
        self.embeddings = []
        for doc in self.documents:
            embedding = self._compute_embedding(doc["content"])
            self.embeddings.append(embedding)

    def search(self, query: str, top_k: int = 5) -> List[Dict]:
        """Recherche sémantique par similarité cosinus."""
        if not self.embeddings:
            self.build_index()

        query_embedding = self._compute_embedding(query)

        # Calcule la similarité cosinus
        similarities: List[Tuple[int, float]] = []
        for i, doc_embedding in enumerate(self.embeddings):
            sim = self._cosine_similarity(query_embedding, doc_embedding)
            similarities.append((i, sim))

        # Trie par similarité décroissante
        similarities.sort(key=lambda x: x[1], reverse=True)

        # Retourne les top-k résultats
        results = []
        for idx, sim in similarities[:top_k]:
            if sim > 0:
                doc = self.documents[idx]
                results.append({
                    "id": doc["id"],
                    "content": doc["content"][:500],
                    "metadata": doc["metadata"],
                    "similarity": round(sim, 4),
                })

        return results

    def query(self, question: str, context: Dict = None) -> Dict[str, Any]:
        """Répond à une question en utilisant le RAG sémantique."""
        # Recherche les documents pertinents
        relevant_docs = self.search(question, top_k=5)

        # Construit le contexte enrichi
        enriched_context = self._build_context(question, relevant_docs, context)

        # Génère la réponse
        answer = self._generate_answer(question, enriched_context, relevant_docs)

        return {
            "status": "ok",
            "engine": "smart_rag_v2",
            "question": question,
            "answer": answer,
            "sources": [d["id"] for d in relevant_docs],
            "relevant_docs": relevant_docs,
            "context_size": len(enriched_context),
        }

    def _tokenize(self, text: str) -> List[str]:
        """Tokenise un texte."""
        # Nettoyage et tokenisation
        text = text.lower()
        text = re.sub(r'[^\w\s]', ' ', text)
        tokens = text.split()

        # Filtre les stop words
        stop_words = {"the", "a", "an", "is", "are", "was", "were", "be", "been",
                      "being", "have", "has", "had", "do", "does", "did", "will",
                      "would", "could", "should", "may", "might", "must", "shall",
                      "can", "need", "dare", "ought", "used", "to", "of", "in",
                      "for", "on", "with", "at", "by", "from", "as", "into",
                      "through", "during", "before", "after", "above", "below",
                      "between", "under", "and", "but", "or", "nor", "not",
                      "so", "yet", "both", "either", "neither", "each", "every",
                      "all", "any", "few", "more", "most", "other", "some",
                      "such", "no", "only", "own", "same", "than", "too", "very",
                      "just", "because", "if", "when", "where", "while", "that",
                      "this", "these", "those", "it", "its", "i", "me", "my",
                      "we", "our", "you", "your", "he", "him", "his", "she",
                      "her", "they", "them", "their", "what", "which", "who",
                      "whom", "how", "why", "there", "here", "now", "then",
                      "once", "again", "further", "also", "too", "very", "s",
                      "t", "don", "should've", "ain", "aren", "couldn", "didn",
                      "doesn", "hadn", "hasn", "haven", "isn", "ma", "mightn",
                      "mustn", "needn", "shan", "shouldn", "wasn", "weren",
                      "won", "wouldn"}

        return [t for t in tokens if t not in stop_words and len(t) > 2]

    def _compute_embedding(self, text: str) -> Dict[str, float]:
        """Calcule l'embedding TF-IDF d'un texte."""
        tokens = self._tokenize(text)
        tf = Counter(tokens)

        embedding = {}
        for term, count in tf.items():
            if term in self.idf:
                embedding[term] = count * self.idf[term]

        return embedding

    def _cosine_similarity(self, vec1: Dict[str, float], vec2: Dict[str, float]) -> float:
        """Calcule la similarité cosinus entre deux vecteurs."""
        # Produit scalaire
        dot_product = sum(vec1.get(term, 0) * vec2.get(term, 0) for term in set(vec1) | set(vec2))

        # Normes
        norm1 = math.sqrt(sum(v ** 2 for v in vec1.values()))
        norm2 = math.sqrt(sum(v ** 2 for v in vec2.values()))

        if norm1 == 0 or norm2 == 0:
            return 0.0

        return dot_product / (norm1 * norm2)

    def _build_context(self, question: str, relevant_docs: List[Dict], context: Dict) -> str:
        """Construit le contexte enrichi."""
        parts = []

        # Ajoute la question
        parts.append(f"Question: {question}")

        # Ajoute les documents pertinents
        if relevant_docs:
            parts.append("\nRelevant findings:")
            for i, doc in enumerate(relevant_docs, 1):
                parts.append(f"{i}. [{doc['metadata'].get('severity', 'N/A')}] {doc['content'][:200]}")

        # Ajoute le contexte additionnel
        if context:
            parts.append(f"\nAdditional context: {json.dumps(context, default=str)[:500]}")

        return "\n".join(parts)

    def _generate_answer(self, question: str, context: str, relevant_docs: List[Dict]) -> str:
        """Génère une réponse basée sur le contexte."""
        if not relevant_docs:
            return "No relevant information found in the knowledge base."

        # Extraction d'informations clés
        severities = [d["metadata"].get("severity", "N/A") for d in relevant_docs]
        cwes = [d["metadata"].get("cwe", "") for d in relevant_docs if d["metadata"].get("cwe")]

        # Construction de la réponse
        answer_parts = []
        answer_parts.append(f"Based on {len(relevant_docs)} relevant finding(s):")
        answer_parts.append("")

        for i, doc in enumerate(relevant_docs, 1):
            sev = doc["metadata"].get("severity", "N/A")
            cwe = doc["metadata"].get("cwe", "N/A")
            content = doc["content"][:150]
            answer_parts.append(f"{i}. [{sev}] {content}")
            if cwe != "N/A":
                answer_parts.append(f"   CWE: {cwe}")
            answer_parts.append("")

        # Résumé
        critical_count = severities.count("critical")
        high_count = severities.count("high")
        if critical_count > 0:
            answer_parts.append(f"Summary: {critical_count} critical, {high_count} high severity finding(s) found.")
        elif high_count > 0:
            answer_parts.append(f"Summary: {high_count} high severity finding(s) found.")
        else:
            answer_parts.append("Summary: No critical or high severity findings in the relevant set.")

        return "\n".join(answer_parts)

    def get_stats(self) -> Dict[str, Any]:
        """Retourne les statistiques du RAG."""
        return {
            "total_documents": len(self.documents),
            "vocabulary_size": len(self.vocabulary),
            "indexed": len(self.embeddings) > 0,
        }
