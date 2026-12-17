"""ML-Based Risk Scoring Engine v8.0.0
Score de risque prédictif pour les findings de sécurité.

Utilise des features extraites des findings pour calculer :
- Un score de risque global (0-100)
- Une priorité de remédiation
- Une prédiction d'exploitabilité
"""
from __future__ import annotations

import math
import hashlib
from typing import Any, Dict, List, Optional
from dataclasses import dataclass


@dataclass
class RiskScore:
    """Score de risque calculé pour un finding."""
    finding_id: str
    overall_score: float  # 0-100
    exploitability: float  # 0-100
    impact: float  # 0-100
    confidence: float  # 0-100
    priority: str  # critical, high, medium, low
    factors: Dict[str, float]
    recommendations: List[str]


class RiskScorer:
    """Moteur de scoring de risque basé sur features."""

    # Poids des features pour le calcul du score
    WEIGHTS = {
        "severity": 0.25,
        "exploitability": 0.20,
        "corroboration": 0.15,
        "cw_severity": 0.15,
        "domain_criticality": 0.10,
        "tool_confidence": 0.10,
        "historical": 0.05,
    }

    # Mapping sévérité → score
    SEVERITY_SCORES = {
        "critical": 100,
        "high": 75,
        "medium": 50,
        "low": 25,
        "info": 10,
    }

    # CWE critiques (exploitabilité élevée)
    CRITICAL_CWES = {
        "CWE-78": 95,   # OS Command Injection
        "CWE-89": 95,   # SQL Injection
        "CWE-94": 90,   # Code Injection
        "CWE-798": 90,  # Hardcoded Credentials
        "CWE-22": 85,   # Path Traversal
        "CWE-416": 80,  # Use After Free
        "CWE-120": 80,  # Buffer Overflow
        "CWE-125": 75,  # Out-of-bounds Read
        "CWE-787": 75,  # Out-of-bounds Write
        "CWE-352": 70,  # CSRF
        "CWE-434": 70,  # Unrestricted Upload
        "CWE-306": 65,  # Missing Authentication
        "CWE-862": 65,  # Missing Authorization
    }

    # Domaines critiques
    DOMAIN_CRITICALITY = {
        "binary": 0.9,
        "firmware": 0.85,
        "apk": 0.8,
        "network": 0.75,
        "source": 0.7,
        "web": 0.85,
        "cloud": 0.8,
        "malware": 0.9,
    }

    def score_finding(self, finding: Dict, domain: str = "unknown") -> RiskScore:
        """Calcule le score de risque d'un finding."""
        factors = {}

        # Sévérité
        sev = finding.get("severity", "low").lower()
        factors["severity"] = self.SEVERITY_SCORES.get(sev, 25)

        # Exploitabilité
        expl = finding.get("exploitability", "unknown")
        factors["exploitability"] = self._score_exploitability(expl)

        # Corroboration
        factors["corroboration"] = self._score_corroboration(finding)

        # CWE
        cwe = finding.get("cwe", "")
        factors["cw_severity"] = self.CRITICAL_CWES.get(cwe, 40)

        # Domaine
        factors["domain_criticality"] = self.DOMAIN_CRITICALITY.get(domain, 0.5) * 100

        # Confiance de l'outil
        factors["tool_confidence"] = finding.get("tool_confidence", 0.5) * 100

        # Historique (fallback)
        factors["historical"] = 50.0  # Neutre par défaut

        # Score global pondéré
        overall = sum(factors[k] * self.WEIGHTS[k] for k in self.WEIGHTS)

        # Exploitabilité et impact
        exploitability = (factors["exploitability"] * 0.4 +
                         factors["cw_severity"] * 0.3 +
                         factors["severity"] * 0.3)
        impact = (factors["severity"] * 0.4 +
                 factors["domain_criticality"] * 0.3 +
                 factors["corroboration"] * 0.3)

        # Priorité
        priority = self._priority_from_score(overall)

        # Recommandations
        recommendations = self._generate_recommendations(finding, factors, overall)

        return RiskScore(
            finding_id=finding.get("id", ""),
            overall_score=round(overall, 2),
            exploitability=round(exploitability, 2),
            impact=round(impact, 2),
            confidence=round(factors["tool_confidence"], 2),
            priority=priority,
            factors={k: round(v, 2) for k, v in factors.items()},
            recommendations=recommendations,
        )

    def _score_exploitability(self, expl: str) -> float:
        mapping = {
            "confirmed": 100,
            "likely": 80,
            "possible": 60,
            "theoretical": 40,
            "unknown": 30,
        }
        return mapping.get(expl, 30)

    def _score_corroboration(self, finding: Dict) -> float:
        prov = finding.get("provenance", {})
        tools = prov.get("corroborating_tools", [])
        if isinstance(tools, list):
            count = len(tools)
        elif isinstance(tools, str):
            count = len(tools.split(","))
        else:
            count = 0
        return min(100, count * 25)

    def _priority_from_score(self, score: float) -> str:
        if score >= 80:
            return "critical"
        elif score >= 60:
            return "high"
        elif score >= 40:
            return "medium"
        else:
            return "low"

    def _generate_recommendations(self, finding: Dict, factors: Dict, overall: float) -> List[str]:
        recs = []
        if factors["exploitability"] < 50:
            recs.append("Vérifier manuellement l'exploitabilité")
        if factors["corroboration"] < 30:
            recs.append("Confirmer avec un second outil")
        if factors["cw_severity"] >= 75:
            recs.append("Priorité de remédiation immédiate (CWE critique)")
        if overall >= 80:
            recs.append("Escalade équipe sécurité recommandée")
        return recs

    def rank_findings(self, findings: List[Dict], domain: str = "unknown") -> List[RiskScore]:
        """Classe les findings par score de risque décroissant."""
        scores = [self.score_finding(f, domain) for f in findings]
        return sorted(scores, key=lambda s: s.overall_score, reverse=True)

    def to_dict(self, finding: Dict, domain: str = "unknown") -> Dict[str, Any]:
        """Exporte le score en dictionnaire."""
        score = self.score_finding(finding, domain)
        return {
            "finding_id": score.finding_id,
            "overall_score": score.overall_score,
            "exploitability": score.exploitability,
            "impact": score.impact,
            "confidence": score.confidence,
            "priority": score.priority,
            "factors": score.factors,
            "recommendations": score.recommendations,
        }
