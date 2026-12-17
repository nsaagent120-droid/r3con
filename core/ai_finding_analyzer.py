"""AI Finding Analyzer v8.0.0
Analyse IA active des findings de sécurité.

Fonctionnalités :
- Classification automatique des vulnérabilités
- Génération de PoC/Démo d'exploitation
- Recommandations de remédiation intelligentes
- Analyse de root cause
"""
from __future__ import annotations

import re
import json
from typing import Any, Dict, List, Optional
from dataclasses import dataclass, field


@dataclass
class FindingAnalysis:
    """Résultat de l'analyse IA d'un finding."""
    finding_id: str
    vulnerability_type: str
    root_cause: str
    exploitability: str
    impact: str
    severity_adjusted: str
    poc_template: str
    remediation: List[str]
    references: List[str]
    confidence: float


class AIFindingAnalyzer:
    """Analyseur IA de findings de sécurité."""

    # Patterns de vulnérabilités connues
    VULN_PATTERNS = {
        "buffer_overflow": {
            "patterns": [r"strcpy|strcat|sprintf|gets|scanf", r"memcpy|memmove", r"buffer.*overflow"],
            "cwe": "CWE-120",
            "poc": "python3 -c 'print(\"A\"*1000)' | ./target",
            "remediation": [
                "Utiliser strncpy/strncat au lieu de strcpy/strcat",
                "Ajouter des vérifications de taille avant les copies",
                "Utiliser des buffers dynamiques avec vérification",
            ],
        },
        "command_injection": {
            "patterns": [r"system\s*\(", r"exec[lv]e?p?\s*\(", r"popen\s*\(", r"os\.system"],
            "cwe": "CWE-78",
            "poc": "; cat /etc/passwd; #",
            "remediation": [
                "Éviter system/exec avec entrées utilisateur",
                "Utiliser subprocess avec liste d'arguments",
                "Échapper toutes les entrées utilisateur",
            ],
        },
        "sql_injection": {
            "patterns": [r"execute\s*\(.*\+", r"query\s*\(.*\+", r"SELECT.*\+.*FROM"],
            "cwe": "CWE-89",
            "poc": "' OR '1'='1' --",
            "remediation": [
                "Utiliser des requêtes paramétrées",
                "Utiliser un ORM",
                "Valider et échapper toutes les entrées",
            ],
        },
        "path_traversal": {
            "patterns": [r"fopen\s*\(.*\.\.", r"open\s*\(.*\.\.", r"include\s*\(.*\.\."],
            "cwe": "CWE-22",
            "poc": "../../../../etc/passwd",
            "remediation": [
                "Utiliser realpath() et vérifier le chemin",
                "Whitelister les chemins autorisés",
                "Utiliser des IDs au lieu de chemins",
            ],
        },
        "use_after_free": {
            "patterns": [r"free\s*\(.*\);", r"UAF|use.after.free"],
            "cwe": "CWE-416",
            "poc": "heap_uaf_exploit.py",
            "remediation": [
                "Mettre le pointeur à NULL après free",
                "Utiliser des smart pointers (C++)",
                "Utiliser un garbage collector",
            ],
        },
        "integer_overflow": {
            "patterns": [r"malloc\s*\(.*\*", r"alloca\s*\(.*\*", r"int.*overflow"],
            "cwe": "CWE-190",
            "poc": "trigger_integer_overflow.py",
            "remediation": [
                "Vérifier les débordements d'entiers avant allocation",
                "Utiliser des types size_t",
                "Ajouter des assertions de taille",
            ],
        },
        "format_string": {
            "patterns": [r"printf\s*\(.*user", r"fprintf\s*\(.*user", r"format.*string"],
            "cwe": "CWE-134",
            "poc": "%x %x %x %x %x %x %x %x",
            "remediation": [
                "Utiliser printf(\"%s\", user_input) au lieu de printf(user_input)",
                "Valider le format de la chaîne",
            ],
        },
        "race_condition": {
            "patterns": [r"access\s*\(.*\);.*open", r"TOCTOU|race.*condition"],
            "cwe": "CWE-362",
            "poc": "race_condition_exploit.py",
            "remediation": [
                "Utiliser des opérations atomiques",
                "Utiliser des verrous (mutex)",
                "Utiliser O_NOFOLLOW",
            ],
        },
        "hardcoded_credentials": {
            "patterns": [r"password\s*=\s*['\"]", r"secret\s*=\s*['\"]", r"api_key\s*=\s*['\"]"],
            "cwe": "CWE-798",
            "poc": "grep -r 'password=' .",
            "remediation": [
                "Utiliser des variables d'environnement",
                "Utiliser un gestionnaire de secrets",
                "Ne jamais coder en dur les credentials",
            ],
        },
        "crypto_weakness": {
            "patterns": [r"MD5|SHA1|DES|RC4", r"rand\(\)|srand\("],
            "cwe": "CWE-327",
            "poc": "crack_weak_crypto.py",
            "remediation": [
                "Utiliser SHA-256 ou supérieur",
                "Utiliser AES-GCM au lieu de DES/RC4",
                "Utiliser /dev/urandom pour l'aléatoire",
            ],
        },
    }

    # Références de sécurité
    SECURITY_REFERENCES = {
        "CWE-120": "https://cwe.mitre.org/data/definitions/120.html",
        "CWE-78": "https://cwe.mitre.org/data/definitions/78.html",
        "CWE-89": "https://cwe.mitre.org/data/definitions/89.html",
        "CWE-22": "https://cwe.mitre.org/data/definitions/22.html",
        "CWE-416": "https://cwe.mitre.org/data/definitions/416.html",
        "CWE-190": "https://cwe.mitre.org/data/definitions/190.html",
        "CWE-134": "https://cwe.mitre.org/data/definitions/134.html",
        "CWE-362": "https://cwe.mitre.org/data/definitions/362.html",
        "CWE-798": "https://cwe.mitre.org/data/definitions/798.html",
        "CWE-327": "https://cwe.mitre.org/data/definitions/327.html",
    }

    def analyze(self, finding: Dict) -> FindingAnalysis:
        """Analyse un finding et retourne une analyse IA complète."""
        finding_id = finding.get("id", "")
        description = finding.get("description", "")
        code_snippet = finding.get("code", "")
        severity = finding.get("severity", "low").lower()

        # Classification du type de vulnérabilité
        vuln_type = self._classify_vulnerability(description, code_snippet)

        # Analyse de la root cause
        root_cause = self._analyze_root_cause(description, code_snippet, vuln_type)

        # Évaluation de l'exploitabilité
        exploitability = self._assess_exploitability(finding, vuln_type)

        # Évaluation de l'impact
        impact = self._assess_impact(finding, vuln_type)

        # Ajustement de la sévérité
        severity_adjusted = self._adjust_severity(severity, vuln_type, exploitability)

        # Génération du PoC
        poc_template = self._generate_poc(vuln_type, finding)

        # Recommandations de remédiation
        remediation = self._generate_remediation(vuln_type, finding)

        # Références
        references = self._get_references(vuln_type)

        # Score de confiance
        confidence = self._compute_confidence(finding, vuln_type)

        return FindingAnalysis(
            finding_id=finding_id,
            vulnerability_type=vuln_type,
            root_cause=root_cause,
            exploitability=exploitability,
            impact=impact,
            severity_adjusted=severity_adjusted,
            poc_template=poc_template,
            remediation=remediation,
            references=references,
            confidence=confidence,
        )

    def _classify_vulnerability(self, description: str, code_snippet: str) -> str:
        """Classifie le type de vulnérabilité."""
        text = (description + " " + code_snippet).lower()

        for vuln_type, info in self.VULN_PATTERNS.items():
            for pattern in info["patterns"]:
                if re.search(pattern, text, re.IGNORECASE):
                    return vuln_type

        return "unknown"

    def _analyze_root_cause(self, description: str, code_snippet: str, vuln_type: str) -> str:
        """Analyse la cause racine de la vulnérabilité."""
        if vuln_type == "buffer_overflow":
            return "Manque de vérification de taille avant copie mémoire"
        elif vuln_type == "command_injection":
            return "Exécution de commandes système avec entrées non validées"
        elif vuln_type == "sql_injection":
            return "Concatenation directe d'entrées utilisateur dans requêtes SQL"
        elif vuln_type == "path_traversal":
            return "Manque de validation des chemins de fichiers"
        elif vuln_type == "use_after_free":
            return "Utilisation de mémoire après libération"
        elif vuln_type == "integer_overflow":
            return "Débordement d'entier avant allocation mémoire"
        elif vuln_type == "format_string":
            return "Utilisation de chaînes de format non contrôlées"
        elif vuln_type == "race_condition":
            return "Condition de concurrence entre vérification et utilisation"
        elif vuln_type == "hardcoded_credentials":
            return "Credentials codés en dur dans le code source"
        elif vuln_type == "crypto_weakness":
            return "Utilisation d'algorithmes cryptographiques faibles"
        else:
            return "Cause non identifiée - analyse manuelle requise"

    def _assess_exploitability(self, finding: Dict, vuln_type: str) -> str:
        """Évalue l'exploitabilité."""
        severity = finding.get("severity", "low").lower()
        exploitability = finding.get("exploitability", "unknown").lower()

        if exploitability in ("confirmed", "likely"):
            return exploitability

        # Heuristiques basées sur le type
        high_exploit = {"buffer_overflow", "command_injection", "sql_injection", "use_after_free"}
        medium_exploit = {"path_traversal", "format_string", "integer_overflow"}

        if vuln_type in high_exploit and severity in ("critical", "high"):
            return "likely"
        elif vuln_type in medium_exploit and severity in ("critical", "high", "medium"):
            return "possible"
        elif severity == "critical":
            return "possible"
        else:
            return "theoretical"

    def _assess_impact(self, finding: Dict, vuln_type: str) -> str:
        """Évale l'impact potentiel."""
        severity = finding.get("severity", "low").lower()

        if severity == "critical":
            return "Compromission totale du système possible"
        elif severity == "high":
            return "Exécution de code ou fuite de données sensible"
        elif severity == "medium":
            return "Fuite d'informations ou déni de service"
        else:
            return "Impact limité"

    def _adjust_severity(self, severity: str, vuln_type: str, exploitability: str) -> str:
        """Ajuste la sévérité basée sur l'analyse."""
        # Upgrade si exploitabilité élevée
        if exploitability == "confirmed" and severity in ("medium", "low"):
            return "high"
        elif exploitability == "likely" and severity == "low":
            return "medium"

        # Downgrade si exploitabilité faible
        if exploitability == "theoretical" and severity == "critical":
            return "high"

        return severity

    def _generate_poc(self, vuln_type: str, finding: Dict) -> str:
        """Génère un template de PoC."""
        if vuln_type in self.VULN_PATTERNS:
            return self.VULN_PATTERNS[vuln_type]["poc"]
        return "Manual exploitation required"

    def _generate_remediation(self, vuln_type: str, finding: Dict) -> List[str]:
        """Génère des recommandations de remédiation."""
        if vuln_type in self.VULN_PATTERNS:
            return self.VULN_PATTERNS[vuln_type]["remediation"]
        return ["Analyse manuelle requise pour déterminer la remédiation appropriée"]

    def _get_references(self, vuln_type: str) -> List[str]:
        """Retrouve les références de sécurité."""
        if vuln_type in self.VULN_PATTERNS:
            cwe = self.VULN_PATTERNS[vuln_type]["cwe"]
            if cwe in self.SECURITY_REFERENCES:
                return [self.SECURITY_REFERENCES[cwe]]
        return []

    def _compute_confidence(self, finding: Dict, vuln_type: str) -> float:
        """Calcule le score de confiance de l'analyse."""
        confidence = 0.5

        # Bonus pour classification connue
        if vuln_type != "unknown":
            confidence += 0.3

        # Bonus pour sévérité élevée
        severity = finding.get("severity", "low").lower()
        if severity in ("critical", "high"):
            confidence += 0.1

        # Bonus pour corroboration
        prov = finding.get("provenance", {})
        tools = prov.get("corroborating_tools", [])
        if isinstance(tools, list) and len(tools) > 1:
            confidence += 0.1

        return min(1.0, confidence)

    def analyze_batch(self, findings: List[Dict]) -> List[FindingAnalysis]:
        """Analyse un lot de findings."""
        return [self.analyze(f) for f in findings]

    def to_dict(self, analysis: FindingAnalysis) -> Dict[str, Any]:
        """Exporte l'analyse en dictionnaire."""
        return {
            "finding_id": analysis.finding_id,
            "vulnerability_type": analysis.vulnerability_type,
            "root_cause": analysis.root_cause,
            "exploitability": analysis.exploitability,
            "impact": analysis.impact,
            "severity_adjusted": analysis.severity_adjusted,
            "poc_template": analysis.poc_template,
            "remediation": analysis.remediation,
            "references": analysis.references,
            "confidence": round(analysis.confidence, 3),
        }
