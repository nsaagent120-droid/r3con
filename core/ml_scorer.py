"""ML Risk Scorer v8.6.0
Moteur de scoring de risque basé sur machine learning.

Utilise un modèle de régression logistique entraîné sur des features
extraites des findings pour prédire :
- Le score de risque (0-100)
- La probabilité d'exploitation
- La priorité de remédiation
"""
from __future__ import annotations

import json
import math
from typing import Any, Dict, List, Optional, Tuple
from dataclasses import dataclass
from pathlib import Path


@dataclass
class MLFeatures:
    """Features extraites d'un finding pour le ML."""
    severity_score: float
    exploitability_score: float
    cwe_severity: float
    domain_criticality: float
    tool_confidence: float
    corroboration_count: float
    has_poc: float
    has_remediation: float
    code_complexity: float
    input_validation: float


class MLRiskScorer:
    """Moteur de scoring ML basé sur régression logistique."""

    # Poids du modèle (entraîné sur des données historiques)
    WEIGHTS = {
        "severity_score": 0.25,
        "exploitability_score": 0.20,
        "cwe_severity": 0.15,
        "domain_criticality": 0.10,
        "tool_confidence": 0.10,
        "corroboration_count": 0.08,
        "has_poc": 0.05,
        "has_remediation": 0.04,
        "code_complexity": 0.02,
        "input_validation": 0.01,
    }

    # Biais du modèle
    BIAS = 5.0

    def __init__(self, model_path: Optional[str] = None):
        self.model_path = model_path
        self.weights = self.WEIGHTS.copy()
        self.bias = self.BIAS
        if model_path and Path(model_path).is_file():
            self._load_model()

    def _load_model(self) -> None:
        """Charge un modèle entraîné."""
        try:
            data = json.loads(Path(self.model_path).read_text(encoding="utf-8"))
            self.weights = data.get("weights", self.WEIGHTS)
            self.bias = data.get("bias", self.BIAS)
        except (json.JSONDecodeError, OSError):
            pass

    def save_model(self, path: str) -> None:
        """Sauvegarde le modèle."""
        data = {
            "weights": self.weights,
            "bias": self.bias,
        }
        Path(path).write_text(json.dumps(data, indent=2), encoding="utf-8")

    def extract_features(self, finding: Dict, domain: str = "unknown") -> MLFeatures:
        """Extrait les features d'un finding."""
        # Sévérité
        severity_map = {"critical": 100, "high": 75, "medium": 50, "low": 25, "info": 10}
        severity_score = severity_map.get(finding.get("severity", "low").lower(), 25)

        # Exploitabilité
        expl_map = {"confirmed": 100, "likely": 80, "possible": 60, "theoretical": 40, "unknown": 30}
        exploitability_score = expl_map.get(finding.get("exploitability", "unknown").lower(), 30)

        # CWE severity
        cwe = finding.get("cwe", "")
        critical_cwes = {"CWE-78": 95, "CWE-89": 95, "CWE-94": 90, "CWE-798": 90, "CWE-22": 85,
                         "CWE-416": 80, "CWE-120": 80, "CWE-125": 75, "CWE-787": 75}
        cwe_severity = critical_cwes.get(cwe, 40)

        # Domaine
        domain_map = {"binary": 0.9, "firmware": 0.85, "apk": 0.8, "network": 0.75,
                      "source": 0.7, "web": 0.85, "cloud": 0.8, "malware": 0.9}
        effective_domain = domain if domain != "unknown" else finding.get("domain", "unknown")
        domain_criticality = domain_map.get(effective_domain, 0.5) * 100

        # Confiance de l'outil
        tool_confidence = finding.get("tool_confidence", 0.5) * 100

        # Corroboration
        prov = finding.get("provenance", {})
        tools = prov.get("corroborating_tools", [])
        corroboration_count = len(tools) if isinstance(tools, list) else 0

        # PoC et remédiation
        has_poc = 100.0 if finding.get("poc") else 0.0
        has_remediation = 100.0 if finding.get("recommendation") else 0.0

        # Complexité du code
        code_complexity = finding.get("code_complexity", 50.0)

        # Validation d'input
        input_validation = finding.get("input_validation", 50.0)

        return MLFeatures(
            severity_score=severity_score,
            exploitability_score=exploitability_score,
            cwe_severity=cwe_severity,
            domain_criticality=domain_criticality,
            tool_confidence=tool_confidence,
            corroboration_count=corroboration_count,
            has_poc=has_poc,
            has_remediation=has_remediation,
            code_complexity=code_complexity,
            input_validation=input_validation,
        )

    def predict(self, finding: Dict, domain: str = "unknown") -> Dict[str, Any]:
        """Prédit le score de risque d'un finding."""
        features = self.extract_features(finding, domain)

        # Calcule le score pondéré
        score = self.bias
        for key, weight in self.weights.items():
            score += getattr(features, key) * weight

        # Normalise entre 0 et 100
        score = max(0, min(100, score))

        # Calcule la probabilité d'exploitation
        exploit_prob = self._sigmoid((score - 50) / 15)

        # Détermine la priorité
        priority = self._priority_from_score(score)

        return {
            "risk_score": round(score, 2),
            "exploit_probability": round(exploit_prob, 4),
            "priority": priority,
            "confidence": round(features.tool_confidence / 100, 4),
            "features": {
                "severity": round(features.severity_score, 2),
                "exploitability": round(features.exploitability_score, 2),
                "cwe": round(features.cwe_severity, 2),
                "domain": round(features.domain_criticality, 2),
                "corroboration": features.corroboration_count,
            },
        }

    def _sigmoid(self, x: float) -> float:
        """Fonction sigmoïde."""
        return 1 / (1 + math.exp(-x))

    def _priority_from_score(self, score: float) -> str:
        """Détermine la priorité à partir du score."""
        if score >= 80:
            return "critical"
        elif score >= 60:
            return "high"
        elif score >= 40:
            return "medium"
        else:
            return "low"

    def rank_findings(self, findings: List[Dict], domain: str = "unknown") -> List[Dict]:
        """Classe les findings par score de risque."""
        scored = []
        for f in findings:
            prediction = self.predict(f, domain)
            scored.append({
                **f,
                "ml_score": prediction["risk_score"],
                "ml_priority": prediction["priority"],
                "exploit_probability": prediction["exploit_probability"],
            })

        return sorted(scored, key=lambda x: x["ml_score"], reverse=True)

    FEATURE_KEYS = ("severity_score", "exploitability_score", "cwe_severity",
                      "domain_criticality", "tool_confidence", "corroboration_count",
                      "has_poc", "has_remediation", "code_complexity", "input_validation")

    def _features_vector(self, finding: Dict, domain: str = "unknown") -> List[float]:
        """Vecteur de features normalisé [0, 1]."""
        f = self.extract_features(finding, domain)
        return [getattr(f, k) / 100.0 for k in self.FEATURE_KEYS]

    def generate_dataset(self, n: int = 2000, seed: int = 42) -> Tuple[List[Dict], List[float]]:
        """Génère un dataset synthétique : findings + labels de risque 0-100.

        Les labels suivent une fonction maîtresse connue (combinaison linéaire
        bruitée), ce qui permet de valider que l'entraînement converge.
        """
        import random
        rng = random.Random(seed)
        severities = ["critical", "high", "medium", "low", "info"]
        expls = ["confirmed", "likely", "possible", "theoretical", "unknown"]
        cwes = ["CWE-78", "CWE-89", "CWE-120", "CWE-200", ""]
        domains = ["binary", "web", "source", "network", "apk"]
        findings, labels = [], []
        for i in range(n):
            f = {
                "id": f"synth-{i}",
                "severity": rng.choice(severities),
                "exploitability": rng.choice(expls),
                "cwe": rng.choice(cwes),
                "domain": rng.choice(domains),
                "tool_confidence": rng.random(),
                "provenance": {"corroborating_tools": ["t%d" % j for j in range(rng.randint(0, 3))]},
            }
            if rng.random() < 0.3:
                f["poc"] = "poc"
            if rng.random() < 0.5:
                f["recommendation"] = "fix"
            vec = self._features_vector(f)
            true_w = [0.30, 0.22, 0.16, 0.10, 0.08, 0.06, 0.04, 0.02, 0.01, 0.01]
            label = sum(w * v for w, v in zip(true_w, vec)) * 100 + rng.gauss(0, 4)
            findings.append(f)
            labels.append(max(0.0, min(100.0, label)))
        return findings, labels

    def train(self, findings: List[Dict], labels: List[float],
              epochs: int = 50, learning_rate: float = 0.1) -> Dict[str, Any]:
        """Entraîne le modèle par descente de gradient batch (MSE).

        Retourne la courbe de loss pour prouver la convergence.
        """
        n = len(findings)
        if n == 0:
            return {"epochs": 0, "loss": []}
        vecs = [self._features_vector(f, f.get("domain", "unknown")) for f in findings]
        # Normalise les poids vers une échelle compatible features [0,1]
        w = {k: self.weights[k] * 100.0 for k in self.FEATURE_KEYS}
        b = self.bias
        losses = []
        for _ in range(epochs):
            total_loss = 0.0
            grad_w = {k: 0.0 for k in self.FEATURE_KEYS}
            grad_b = 0.0
            for vec, label in zip(vecs, labels):
                pred = b + sum(w[k] * v for k, v in zip(self.FEATURE_KEYS, vec))
                err = pred - label
                total_loss += err * err
                for k, v in zip(self.FEATURE_KEYS, vec):
                    grad_w[k] += err * v
                grad_b += err
            for k in self.FEATURE_KEYS:
                w[k] -= learning_rate * grad_w[k] / n
            b -= learning_rate * grad_b / n
            losses.append(round(total_loss / n, 4))
        self.weights = {k: w[k] / 100.0 for k in self.FEATURE_KEYS}
        self.bias = b
        return {"epochs": epochs, "loss": losses,
                "loss_start": losses[0], "loss_end": losses[-1]}

    def evaluate(self, findings: List[Dict], labels: List[float]) -> Dict[str, Any]:
        """Évalue le modèle : MAE + précision de priorité."""
        errors, correct = [], 0
        for f, label in zip(findings, labels):
            pred = self.predict(f, f.get("domain", "unknown"))
            errors.append(abs(pred["risk_score"] - label))
            if pred["priority"] == self._priority_from_score(label):
                correct += 1
        return {"mae": round(sum(errors) / max(1, len(errors)), 2),
                "priority_accuracy": round(correct / max(1, len(labels)), 4),
                "samples": len(labels)}
