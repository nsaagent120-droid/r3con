"""Rapport de conformité firmware SALOMON (CRA / ETSI EN 303 645 / IEC 62443).

Ce module produit le livrable décrit par SALOMON, marque du groupe Citadel :
un rapport de pré-audit firmware destiné aux fabricants d'objets connectés,
d'équipements industriels et de routeurs. Il répond à la promesse commerciale :

  - SBOM reconstruit depuis le binaire (bibliothèques et versions) ;
  - CVE correspondantes, triées par exploitabilité ;
  - secrets codés en dur, cryptographie faible et protections absentes ;
  - rapport de conformité exportable CRA / ETSI EN 303 645 / IEC 62443 ;
  - analyse locale hors ligne, sans exécution de la cible.

Le rapport est volontairement honnête : chaque exigence non testée est marquée
« Non évalué » ou « À vérifier », et le document est présenté comme un
**pré-audit**, jamais comme une certification.

Entrée acceptée : objet JSON riche (``firmware``, ``sbom``, ``cves``,
``secrets``, ``crypto``, ``protections``, ``findings``, ``observations``,
``report_meta``) ou, par rétro-compatibilité, une liste de constats r3con.
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
SEV_FR = {
    "CRITICAL": "Critique",
    "HIGH": "Élevée",
    "MEDIUM": "Moyenne",
    "LOW": "Faible",
    "INFO": "Informationnelle",
}
_SEV_ALIASES = {
    "CRIT": "CRITICAL", "CRITICAL": "CRITICAL", "CRITIQUE": "CRITICAL",
    "HIGH": "HIGH", "ÉLEVÉE": "HIGH", "ELEVEE": "HIGH", "ÉLEVÉ": "HIGH",
    "MED": "MEDIUM", "MEDIUM": "MEDIUM", "MOYENNE": "MEDIUM", "MOYEN": "MEDIUM",
    "LOW": "LOW", "FAIBLE": "LOW",
    "INFO": "INFO", "INFORMATIONAL": "INFO", "INFORMATION": "INFO",
    "INFORMATIONNELLE": "INFO",
}

# Ordre de tri par exploitabilité : le plus dangereux d'abord.
_EXPLOIT_ORDER = {
    "confirmed": 0, "likely": 1, "possible": 2,
    "theoretical": 3, "unreachable": 4, "unknown": 5,
}
_EXPLOIT_FR = {
    "confirmed": "Confirmée",
    "likely": "Probable",
    "possible": "Possible",
    "theoretical": "Théorique",
    "unreachable": "Non atteignable",
    "unknown": "Inconnue",
}
_EXPLOIT_ALIASES = {
    "CONFIRMED": "confirmed", "CONFIRMEE": "confirmed", "CONFIRMÉE": "confirmed",
    "EXPLOITED": "confirmed", "ACTIVE": "confirmed", "ACTIF": "confirmed",
    "LIKELY": "likely", "PROBABLE": "likely", "HIGH": "likely",
    "POSSIBLE": "possible", "MEDIUM": "possible", "MOYEN": "possible",
    "THEORETICAL": "theoretical", "THEORIQUE": "theoretical",
    "THÉORIQUE": "theoretical", "UNLIKELY": "theoretical", "LOW": "theoretical",
    "UNREACHABLE": "unreachable", "NOT_REACHABLE": "unreachable",
    "INATTEIGNABLE": "unreachable",
    "UNKNOWN": "unknown", "INCONNUE": "unknown", "": "unknown",
}

# Offres SALOMON : on choisit l'offre selon la mission, on ne mélange pas les livrables.
# - preaudit   : pré-audit CRA (SBOM, CVE, secrets, crypto, protections, conformité)
# - approfondi : pré-audit + revue experte manuelle (reverse, cas critiques)
# - intrusion  : recherche de vulnérabilités et intrusion AUTORISÉE (preuve minimale)
# - reverse    : reverse engineering bas niveau (firmware, pilote, noyau, protocole)
_OFFERS: Dict[str, Dict[str, str]] = {
    "preaudit": {"label": "Pré-audit CRA", "title": "Rapport de conformité firmware — SALOMON"},
    "approfondi": {"label": "Audit approfondi (revue experte)",
                   "title": "Rapport d’audit approfondi — SALOMON"},
    "intrusion": {"label": "Recherche de vulnérabilités & intrusion autorisée",
                  "title": "Rapport de recherche de vulnérabilités et d’intrusion autorisée — SALOMON"},
    "reverse": {"label": "Reverse engineering",
                "title": "Rapport de reverse engineering — SALOMON"},
}
_OFFER_ALIASES = {
    "": "preaudit", "PREAUDIT": "preaudit", "PRÉAUDIT": "preaudit",
    "PRE_AUDIT": "preaudit", "CRA": "preaudit", "CONFORMITE": "preaudit",
    "CONFORMITÉ": "preaudit", "FIRMWARE": "preaudit",
    "APPROFONDI": "approfondi", "AUDIT_APPROFONDI": "approfondi",
    "EXPERT": "approfondi", "REVUE_EXPERTE": "approfondi",
    "INTRUSION": "intrusion", "PENTEST": "intrusion", "TEST_INTRUSION": "intrusion",
    "OFFENSIF": "intrusion", "VULN": "intrusion", "VULNERABILITE": "intrusion",
    "VULNÉRABILITÉ": "intrusion", "RECHERCHE_VULN": "intrusion",
    "REVERSE": "reverse", "REVERSE_ENGINEERING": "reverse",
    "RETRO_INGENIERIE": "reverse", "RÉTRO_INGÉNIERIE": "reverse", "RE": "reverse",
}
_OFFENSIVE_OFFERS = ("intrusion", "reverse")

# Types de cibles SALOMON : systèmes embarqués et objets connectés, industriels ou non.
# Le firmware n'est qu'un cas particulier (pilotes, noyau, protocoles, binaires…).
_TARGET_TYPES: Dict[str, Dict[str, str]] = {
    "firmware": {"label": "Firmware", "noun": "firmware"},
    "driver": {"label": "Pilote (driver)", "noun": "pilote"},
    "kernel": {"label": "Module noyau", "noun": "module noyau"},
    "protocole": {"label": "Protocole / capture réseau", "noun": "protocole"},
    "binaire": {"label": "Binaire embarqué", "noun": "binaire"},
    "embarque": {"label": "Système embarqué / objet connecté", "noun": "système embarqué"},
    "industriel": {"label": "Objet connecté industriel", "noun": "équipement industriel connecté"},
}
_TARGET_ALIASES = {
    "": "firmware", "FIRMWARE": "firmware", "IMAGE": "firmware",
    "DRIVER": "driver", "PILOTE": "driver", "SYS": "driver", "KO": "kernel",
    "KERNEL": "kernel", "NOYAU": "kernel", "MODULE": "kernel",
    "PROTOCOLE": "protocole", "PROTOCOL": "protocole", "PCAP": "protocole",
    "RESEAU": "protocole", "RÉSEAU": "protocole",
    "BINAIRE": "binaire", "BINARY": "binaire", "ELF": "binaire", "PE": "binaire",
    "EXE": "binaire", "BIN": "firmware",
    "EMBARQUE": "embarque", "EMBARQUÉ": "embarque", "IOT": "embarque",
    "OBJET_CONNECTE": "embarque", "CONNECTE": "embarque",
    "INDUSTRIEL": "industriel", "OT": "industriel", "ICS": "industriel",
    "SCADA": "industriel",
}

# Matrice probabilité / impact par niveau de sévérité (offres offensives).
_RISK_MATRIX = {
    "CRITICAL": ("Élevée", "Critique"),
    "HIGH": ("Élevée", "Majeur"),
    "MEDIUM": ("Moyenne", "Modéré"),
    "LOW": ("Faible", "Mineur"),
    "INFO": ("Faible", "Informationnel"),
}

_STATUS_CONFORME = "Conforme"
_STATUS_PARTIEL = "Partiel"
_STATUS_NON_CONFORME = "Non conforme"
_STATUS_NON_EVALUE = "Non évalué"
_STATUS_A_VERIFIER = "À vérifier"

# En dessous de ce taux de couverture, aucun verdict de conformité n'est publié :
# un score calculé sur une minorité d'exigences n'a pas de sens.
_MIN_COVERAGE = 75

_DEFAULT_METADATA: Dict[str, Any] = {
    "title": "Rapport de conformité firmware — SALOMON",
    "mission_ref": "",
    "client": "",
    "author": "Équipe SALOMON — Sécurité firmware & conformité CRA",
    "classification": "Confidentiel — diffusion restreinte",
    "version": "1.0",
    "date": "",
    "scope": "",
    "engagement_dates": "",
    "authorization_ref": "",
    "data_retention": "Suppression des artefacts clients 30 jours après livraison.",
    "exclusions": "Analyse statique hors ligne ; aucune exploitation dynamique non autorisée.",
    "assumptions": "Firmware fourni par le client, environnement d'analyse isolé.",
    "standards": "CRA (UE) 2024/2847 · ETSI EN 303 645 · IEC 62443",
    "disclaimer": (
        "Pré-audit technique. Ce document ne constitue ni une certification, ni un avis "
        "juridique. La conformité réglementaire finale doit être validée par un organisme "
        "accrédité et un juriste."
    ),
    "retest_date": "",
    "retest_method": "Nouvelle analyse de la version corrigée et comparaison des constats.",
    # Offres offensives (intrusion autorisée / reverse) : jamais sans autorisation écrite.
    "offer": "preaudit",
    "target_type": "firmware",
    "techniques_allowed": "Analyse statique et dynamique en laboratoire isolé, sur le périmètre autorisé uniquement.",
    "techniques_forbidden": "Aucune action hors périmètre, aucune persistance réelle, aucune atteinte à la disponibilité.",
    "stop_rules": "Arrêt immédiat en cas d’impact réel, de données personnelles exposées ou de dérive hors périmètre.",
    "emergency_contact": "",
    "disclosure": "Divulgation responsable et coordonnée : aucun constat non corrigé n’est publié.",
}

# Exigences de conformité évaluables. La correspondance est indicative et
# volontairement prudente : elle sert de grille de lecture, pas de certification.
_REQUIREMENTS: List[Dict[str, str]] = [
    {"key": "sbom", "standard": "CRA", "ref": "CRA — Inventaire logiciel",
     "name": "SBOM lisible par machine",
     "expectation": "Inventaire des composants et versions, exportable (CycloneDX/SPDX)."},
    {"key": "known_vulns", "standard": "CRA", "ref": "CRA — Vulnérabilités connues",
     "name": "Absence de vulnérabilités connues exploitables",
     "expectation": "Les composants ne présentent pas de CVE exploitable non corrigée."},
    {"key": "secure_defaults", "standard": "CRA", "ref": "CRA — Paramètres par défaut",
     "name": "Paramètres par défaut sûrs",
     "expectation": "Aucun mot de passe ou secret universel/par défaut."},
    {"key": "secure_update", "standard": "CRA", "ref": "CRA — Mises à jour",
     "name": "Mises à jour de sécurité protégées",
     "expectation": "Mises à jour signées et vérifiées, pas de canal clair non authentifié."},
    {"key": "data_protection", "standard": "CRA", "ref": "CRA — Données",
     "name": "Confidentialité et intégrité des données",
     "expectation": "Cryptographie à l'état de l'art, pas de secret en clair."},
    {"key": "attack_surface", "standard": "CRA", "ref": "CRA — Surface d'attaque",
     "name": "Surface d'attaque minimisée",
     "expectation": "Pas de service de debug ou d'administration exposé inutilement."},
    {"key": "integrity", "standard": "CRA", "ref": "CRA — Intégrité",
     "name": "Intégrité logicielle",
     "expectation": "Vérification de signature/intégrité active, non désactivable."},
    {"key": "access_control", "standard": "CRA", "ref": "CRA — Accès",
     "name": "Accès non autorisé empêché",
     "expectation": "Authentification robuste, pas de compte ou backdoor par défaut."},

    {"key": "etsi_default_pw", "standard": "ETSI EN 303 645", "ref": "ETSI 5.1 — Mots de passe",
     "name": "Pas de mot de passe par défaut universel",
     "expectation": "Chaque appareil possède un secret unique ou aucune authentification par défaut."},
    {"key": "etsi_sensitive_params", "standard": "ETSI EN 303 645", "ref": "ETSI 5.4 — Paramètres sensibles",
     "name": "Stockage sécurisé des paramètres sensibles",
     "expectation": "Clés, jetons et secrets protégés, jamais en clair dans le firmware."},
    {"key": "etsi_secure_comms", "standard": "ETSI EN 303 645", "ref": "ETSI 5.5 — Communications",
     "name": "Communications sécurisées",
     "expectation": "TLS récent, chiffrement authentifié, pas de protocole obsolète."},
    {"key": "etsi_attack_surface", "standard": "ETSI EN 303 645", "ref": "ETSI 5.6 — Surface d'attaque",
     "name": "Surface d'attaque minimisée",
     "expectation": "Services exposés limités au strict nécessaire, debug désactivé."},
    {"key": "etsi_integrity", "standard": "ETSI EN 303 645", "ref": "ETSI 5.7 — Intégrité",
     "name": "Intégrité du logiciel vérifiée",
     "expectation": "Le firmware et les mises à jour sont vérifiés avant exécution."},

    {"key": "iec_auth", "standard": "IEC 62443", "ref": "IEC 62443 — SR 1.1",
     "name": "Identification et authentification",
     "expectation": "Authentification des utilisateurs et comptes sans secret par défaut."},
    {"key": "iec_patch", "standard": "IEC 62443", "ref": "IEC 62443 — Gestion des correctifs",
     "name": "Gestion des correctifs",
     "expectation": "Composants à jour, correctifs de sécurité appliqués et suivis."},
    {"key": "iec_hardening", "standard": "IEC 62443", "ref": "IEC 62443 — Durcissement",
     "name": "Durcissement de la configuration",
     "expectation": "Protections mémoire et durcissement système activés."},
    {"key": "iec_crypto", "standard": "IEC 62443", "ref": "IEC 62443 — SR 4.1",
     "name": "Confidentialité de l'information",
     "expectation": "Algorithmes et tailles de clés conformes à l'état de l'art."},
    {"key": "iec_least_privilege", "standard": "IEC 62443", "ref": "IEC 62443 — SR 7.2",
     "name": "Moindre privilège",
     "expectation": "Pas de binaire setuid inutile ni de permission world-writable."},
]

_PROTECTIONS_EXPECTED = {
    "ASLR": "Actif",
    "NX": "Activé",
    "PIE": "Activé",
    "Canary": "Activé",
    "RELRO": "Complet",
    "FORTIFY": "Activé",
}


# --------------------------------------------------------------------------- utils
def _norm_sev(value: Any) -> str:
    key = str(value or "INFO").strip().upper().replace("-", "_")
    return _SEV_ALIASES.get(key, "INFO")


def _norm_exploit(value: Any) -> str:
    key = str(value or "unknown").strip().upper().replace("-", "_").replace(" ", "_")
    return _EXPLOIT_ALIASES.get(key, "unknown")


def _sev_from_cvss(score: Optional[float]) -> str:
    if score is None:
        return "INFO"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return "INFO"


def _as_float(value: Any) -> Optional[float]:
    if value in (None, "", "N/A", "n/a"):
        return None
    if isinstance(value, dict):
        value = value.get("score") or value.get("base_score")
    try:
        return round(float(value), 1)
    except (TypeError, ValueError):
        return None


_SECRET_ASSIGN_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|apikey|credential|credentials|"
    r"private[_-]?key|access[_-]?key|psk)\b\s*[:=]\s*(['\"]?)([^\s'\",;]{3,})\2"
)
_AWS_KEY_RE = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{5,}\b")
_PEM_RE = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
    re.DOTALL,
)
_URL_CRED_RE = re.compile(r"\b(https?://[A-Za-z0-9_.\-]+:)([^@\s/]{3,})@")


def _mask_secrets(text: str) -> str:
    """Masque toute valeur secrète avant insertion dans le rapport.

    Dernier rempart : même un constat produit par un autre module ne peut pas
    faire fuiter un mot de passe, une clé AWS, un JWT ou une clé PEM.
    """
    if not text:
        return text
    text = _PEM_RE.sub("-----BEGIN PRIVATE KEY-----<REDACTED>", text)
    text = _URL_CRED_RE.sub(r"\1<REDACTED>@", text)
    text = _AWS_KEY_RE.sub("<REDACTED:aws_access_key>", text)
    text = _JWT_RE.sub("<REDACTED:jwt>", text)
    text = _SECRET_ASSIGN_RE.sub(lambda m: f"{m.group(1)}=<REDACTED>", text)
    return text


def _text(value: Any, limit: Optional[int] = None) -> str:
    text = _mask_secrets(" ".join(str(value or "").split()))
    if limit and len(text) > limit:
        text = text[: limit - 1] + "…"
    return text


def _esc(value: Any, limit: Optional[int] = None) -> str:
    """Échappe une valeur pour une cellule de tableau Markdown."""
    return _text(value, limit).replace("|", "\\|")


def _short(value: Any, limit: int = 90) -> str:
    return _text(value, limit)


def _plural(count: int, singular: str, plural: Optional[str] = None) -> str:
    return singular if count <= 1 else (plural or singular + "s")


def _file_hashes(path: str) -> Dict[str, str]:
    """Calcule MD5/SHA-1/SHA-256 en une passe. MD5 sert à l'identification."""
    p = Path(path)
    if not p.is_file():
        return {}
    md5, sha1, sha256 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
    try:
        with p.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                md5.update(chunk)
                sha1.update(chunk)
                sha256.update(chunk)
    except OSError:
        return {}
    size = p.stat().st_size
    return {
        "md5": md5.hexdigest(),
        "sha1": sha1.hexdigest(),
        "sha256": sha256.hexdigest(),
        "size": str(size),
    }


def _human_size(size: int) -> str:
    value = float(size)
    for unit in ("o", "Ko", "Mo", "Go", "To"):
        if value < 1024:
            return f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} Po"


def _fingerprint(value: Any) -> str:
    """Empreinte courte d'un secret : permet de le suivre sans le divulguer."""
    text = str(value or "")
    if not text:
        return "—"
    return hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()[:12]


def _references(item: Dict[str, Any]) -> Dict[str, List[str]]:
    refs = item.get("references")
    out: Dict[str, List[str]] = {"cwe": [], "cve": [], "attack": [], "ref": []}
    if isinstance(refs, dict):
        for key in out:
            value = refs.get(key)
            if isinstance(value, (list, tuple)):
                out[key] = [str(v) for v in value if v]
            elif value:
                out[key] = [str(value)]
    for key in ("cwe", "cve", "reference"):
        value = item.get(key)
        if value:
            target = "ref" if key == "reference" else key
            text = str(value)
            if key == "cwe" and text.isdigit():
                text = f"CWE-{int(text)}"
            if text not in out[target]:
                out[target].append(text)
    return out


def _norm_offer(value: Any) -> str:
    key = str(value or "").strip().upper().replace("-", "_").replace(" ", "_")
    return _OFFER_ALIASES.get(key, "preaudit")


def _norm_target_type(value: Any) -> str:
    key = str(value or "").strip().upper().replace("-", "_").replace(" ", "_")
    return _TARGET_ALIASES.get(key, "firmware")


def _is_secret_like(item: Dict[str, Any]) -> bool:
    blob = " ".join(str(item.get(k, "")) for k in (
        "type", "finding_type", "description", "secret_type")).lower()
    return ("secret" in blob or "credential" in blob or "mot de passe" in blob
            or "password" in blob or "clé privée" in blob or "private_key" in blob
            or "private key" in blob or "api key" in blob or "api_key" in blob
            or "apikey" in blob or "aws key" in blob or "access key" in blob
            or "hardcoded" in blob)


def _evidence_raw(item: Dict[str, Any], limit: int = 800) -> str:
    """Preuve brute d'un constat. Les secrets ne sont JAMAIS reproduits en clair."""
    secret_value = item.get("match") or item.get("value") or item.get("secret")
    evidence = item.get("evidence")
    if _is_secret_like(item):
        if not secret_value and isinstance(evidence, dict):
            for key in ("code", "string", "message", "matched", "value"):
                if evidence.get(key):
                    secret_value = evidence[key]
                    break
        if secret_value:
            return f"Valeur masquée — empreinte SHA-256 : {_fingerprint(secret_value)}"
        return "Valeur masquée — secret codé en dur détecté."
    if isinstance(evidence, dict):
        for key in ("code", "stdout", "observed", "message", "detail", "payload", "string"):
            if evidence.get(key):
                return _mask_secrets(str(evidence[key])[:limit])
        if evidence:
            return _mask_secrets(json.dumps(evidence, ensure_ascii=False, default=str)[:limit])
    if isinstance(evidence, str) and evidence:
        return _mask_secrets(evidence[:limit])
    for key in ("code", "matched", "proof", "code_snippet"):
        if item.get(key):
            return _mask_secrets(str(item[key])[:limit])
    return "—"


def _finding_location(item: Dict[str, Any]) -> str:
    loc = item.get("location")
    bits: List[str] = []
    if isinstance(loc, dict):
        for key in ("file", "function", "offset", "address"):
            if loc.get(key):
                bits.append(str(loc[key]))
        if loc.get("line"):
            bits.append(f"L{loc['line']}")
    for key, prefix in (("file", ""), ("function", "fn:"), ("line", "L"), ("offset", "@")):
        value = item.get(key)
        if value not in (None, "") and str(value) not in bits:
            bits.append(f"{prefix}{value}")
    return " ".join(bits) if bits else "—"


def _finding_impact(item: Dict[str, Any]) -> str:
    blob = " ".join(str(item.get(k, "")) for k in ("finding_type", "type", "description")).lower()
    if any(k in blob for k in ("buffer", "overflow", "format", "heap", "uaf", "rop", "shellcode", "memory")):
        return ("Atteinte à l’intégrité mémoire pouvant mener à l’exécution de code "
                "ou au déni de service sur l’équipement connecté.")
    if "injection" in blob or "sqli" in blob:
        return "Accès ou modification non autorisés aux données ; contournement de contrôles."
    if "xss" in blob:
        return "Détournement de session et vol de données côté utilisateur."
    if any(k in blob for k in ("secret", "credential", "password", "clé")):
        return "Compromission d’identifiants : accès non autorisé à l’équipement ou au service."
    if any(k in blob for k in ("telnet", "gdbserver", "jtag", "uart", "debug", "backdoor")):
        return "Accès d’administration ou de débogage exposé, contournant l’authentification."
    if any(k in blob for k in ("crypto", "md5", "sha1", "des", "rc4", "ecb")):
        return "Affaiblissement de la confidentialité et de l’intégrité des échanges."
    if any(k in blob for k in ("protocol", "protocole", "dns", "exfil")):
        return "Canal de communication non authentifié ou exfiltration de données possible."
    if any(k in blob for k in ("config", "hardening", "protection", "setuid")):
        return "Réduction des défenses en profondeur ; facilitation d’autres attaques."
    return "Impact à confirmer selon le contexte d’exploitation sur l’équipement."


def _finding_recommendation(item: Dict[str, Any]) -> str:
    rec = str(item.get("recommendation") or item.get("fix") or "").strip()
    if rec:
        return rec
    blob = " ".join(str(item.get(k, "")) for k in ("finding_type", "type")).lower()
    if "secret" in blob or "credential" in blob or "hardcoded" in blob:
        return "Révoquer le secret, le retirer du composant et imposer un secret unique par appareil."
    if "buffer" in blob or "overflow" in blob:
        return "Bornes strictes sur les copies, remplacer les API non sûres, activer les protections compilateur."
    if "format" in blob:
        return "Passer un format constant et interdire l’entrée utilisateur comme chaîne de format."
    if "heap" in blob or "use-after-free" in blob or "uaf" in blob:
        return "Corriger la durée de vie mémoire, mettre les pointeurs à NULL après libération, ASAN en laboratoire."
    if "telnet" in blob or "debug" in blob or "gdb" in blob or "jtag" in blob:
        return "Désactiver les interfaces de débogage et d’administration en production."
    if "crypto" in blob or "md5" in blob or "des" in blob or "rc4" in blob:
        return "Migrer vers AES-GCM et SHA-256+, clés gérées hors du composant."
    if "injection" in blob:
        return "Validation stricte des entrées, requêtes paramétrées, moindre privilège."
    return "Analyser, corriger, puis vérifier par un test de non-régression et un retest."


def _matches(items: Iterable[Dict[str, Any]], *keywords: str) -> Optional[Dict[str, Any]]:
    for item in items or []:
        if not isinstance(item, dict):
            continue
        blob = " ".join(str(item.get(k, "")) for k in (
            "type", "finding_type", "description", "recommendation",
            "cwe", "name", "secret_type", "evidence",
        )).lower()
        if any(k.lower() in blob for k in keywords):
            return item
    return None


# --------------------------------------------------------------------------- generator
class SalomonReportGenerator:
    """Génère le rapport de conformité firmware SALOMON."""

    # ------------------------------------------------------------------ entrée
    def build_payload(
        self,
        data: Optional[Dict[str, Any]] = None,
        findings: Optional[List[Dict[str, Any]]] = None,
        target: str = "Cible non précisée",
        metadata: Optional[Dict[str, Any]] = None,
        observations: Optional[Dict[str, Any]] = None,
        run_meta: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = dict(data or {})
        payload.setdefault("target", target)
        if findings is not None:
            payload.setdefault("findings", list(findings))
        payload.setdefault("findings", [])
        payload.setdefault("observations", dict(observations or {}))
        payload.setdefault("report_meta", dict(run_meta or {}))

        mission = dict(payload.get("mission") or {})
        merged_meta = {**_DEFAULT_METADATA, **mission,
                       **(payload.get("metadata") or {}), **(metadata or {})}
        # Offre et type de cible : métadonnées de mission, repli racine du payload.
        offer_raw = (merged_meta.get("offer") or merged_meta.get("offer_type")
                     or merged_meta.get("type_offre") or payload.get("offer")
                     or payload.get("offer_type"))
        merged_meta["offer"] = _norm_offer(offer_raw)
        merged_meta["offer_label"] = _OFFERS[merged_meta["offer"]]["label"]
        target_raw = (merged_meta.get("target_type") or merged_meta.get("type_cible")
                      or merged_meta.get("cible_type") or payload.get("target_type")
                      or payload.get("type_cible"))
        merged_meta["target_type"] = _norm_target_type(target_raw)
        merged_meta["target_label"] = _TARGET_TYPES[merged_meta["target_type"]]["label"]
        merged_meta["target_noun"] = _TARGET_TYPES[merged_meta["target_type"]]["noun"]
        # Titre par défaut adapté à l'offre (un titre explicite reste prioritaire).
        if not (metadata or {}).get("title") and not (payload.get("metadata") or {}).get("title") \
                and not mission.get("title"):
            if merged_meta["offer"] != "preaudit":
                merged_meta["title"] = _OFFERS[merged_meta["offer"]]["title"]
            elif merged_meta["target_type"] != "firmware":
                merged_meta["title"] = f"Rapport de conformité {merged_meta['target_noun']} — SALOMON"
        merged_meta["date"] = merged_meta.get("date") or datetime.now(timezone.utc).strftime("%Y-%m-%d")
        if not merged_meta.get("scope"):
            merged_meta["scope"] = str(payload.get("target") or target)
        payload["metadata"] = merged_meta

        # CVE locales hors ligne : si le SBOM est présent, qu'aucune CVE n'est
        # fournie et qu'un index OSV local existe, on corrèle automatiquement
        # (nom + version du composant). Sans index, rien ne change (Non évalué).
        if not payload.get("cves") and not payload.get("cves_evaluated"):
            try:
                from modules.knowledge.cve_correlation import (
                    correlate_payload,
                    load_index,
                )

                _sbom_obj = payload.get("sbom")
                if isinstance(_sbom_obj, dict):
                    _components = _sbom_obj.get("components") or []
                elif isinstance(_sbom_obj, list):
                    _components = _sbom_obj
                else:
                    _components = []
                _index = load_index()
                # Corréler sans inventaire n'a aucun sens : on ne marque pas
                # l'évaluation comme faite, pour que la conformité reste « Non évalué ».
                if _components and _index.get("packages"):
                    payload["cves"] = correlate_payload(payload, index=_index)
                    payload["cves_evaluated"] = True
                    _totals = {}
                    for _cve in payload["cves"]:
                        _totals[_cve.get("component")] = _cve.get("_matches_total", 1)
                    _total_matches = sum(_totals.values())
                    payload["cves_source"] = "index OSV local (" + ", ".join(
                        _index.get("sources") or ["source inconnue"]) + (
                        f"), top 25 par composant sur {_total_matches} correspondance(s)"
                        if _total_matches > len(payload["cves"]) else ")")
                    _meta = payload.setdefault("report_meta", {})
                    _tools = _meta.setdefault("tool_versions", {})
                    if isinstance(_tools, dict):
                        _tools.setdefault("cve-correlator", "osv-local")
            except Exception:
                pass

        # Scanners CVE externes (Grype/Trivy/cve-bin-tool) : fusionnés avec la
        # corrélation OSV locale, sans écraser les correspondances déjà trouvées.
        _external = payload.get("cves_external")
        if isinstance(_external, list) and _external:
            _existing = payload.get("cves") or []
            _seen = set()
            for _cve in _existing:
                if isinstance(_cve, dict):
                    _seen.add((str(_cve.get("id") or _cve.get("cve_id") or "").upper(),
                               str(_cve.get("component") or "").lower()))
            _merged = list(_existing)
            _added = 0
            for _cve in _external:
                if not isinstance(_cve, dict):
                    continue
                _key = (str(_cve.get("id") or _cve.get("cve_id") or "").upper(),
                        str(_cve.get("component") or "").lower())
                if not _key[0] or _key in _seen:
                    continue
                _seen.add(_key)
                _merged.append(_cve)
                _added += 1
            payload["cves"] = _merged
            if _merged:
                payload["cves_evaluated"] = True
            _sources = sorted({str(c.get("source") or "externe")
                               for c in _external if isinstance(c, dict)})
            if _sources:
                _current = payload.get("cves_source")
                payload["cves_source"] = (
                    (_current + " + ") if _current else ""
                ) + "scanners externes (" + ", ".join(_sources) + ")"
            _meta = payload.setdefault("report_meta", {})
            _tools = _meta.setdefault("tool_versions", {})
            if isinstance(_tools, dict):
                for _src in _sources:
                    _tools.setdefault(_src, "présent")
                if _added:
                    _tools.setdefault("cve-merge", f"+{_added} externes")

        # Rétro-compatibilité : les protections peuvent venir des observations.
        obs = payload.get("observations") or {}
        if not payload.get("protections") and isinstance(obs, dict):
            payload["protections"] = obs.get("protections") or obs.get("checksec") or {}
        if not payload.get("firmware") and isinstance(obs, dict) and obs:
            payload["firmware"] = obs
        return payload

    def _firmware(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        firmware = payload.get("firmware")
        if not isinstance(firmware, dict):
            firmware = {}
        firmware = dict(firmware)
        target = payload.get("target")
        if target and not firmware.get("path"):
            firmware["path"] = str(target)
        # Complète les empreintes si le fichier est présent localement.
        if not firmware.get("sha256"):
            hashes = _file_hashes(str(firmware.get("path") or ""))
            for key, value in hashes.items():
                firmware.setdefault(key, value)
        try:
            if not firmware.get("size_human") and firmware.get("size"):
                firmware["size_human"] = _human_size(int(firmware["size"]))
        except (TypeError, ValueError):
            pass
        if not firmware.get("size_human") and firmware.get("sha256"):
            try:
                firmware["size_human"] = _human_size(int(firmware["size"]))
            except (TypeError, ValueError):
                pass
        return firmware

    @staticmethod
    def _sbom(payload: Dict[str, Any]) -> List[Dict[str, Any]]:
        raw = payload.get("sbom")
        if isinstance(raw, dict):
            raw = raw.get("components") or raw.get("packages") or []
        if not isinstance(raw, list):
            return []
        return [c for c in raw if isinstance(c, dict)]

    @staticmethod
    def _cves(payload: Dict[str, Any]) -> List[Dict[str, Any]]:
        raw = payload.get("cves") or payload.get("vulnerabilities")
        if isinstance(raw, dict):
            raw = raw.get("cves") or raw.get("vulnerabilities") or []
        if not isinstance(raw, list):
            return []
        cves = []
        for entry in raw:
            if not isinstance(entry, dict):
                continue
            cve = dict(entry)
            cvss = _as_float(cve.get("cvss") or cve.get("score"))
            cve["_cvss"] = cvss
            cve["_sev"] = _norm_sev(cve.get("severity")) if cve.get("severity") else _sev_from_cvss(cvss)
            cve["_exploit"] = _norm_exploit(cve.get("exploitability") or cve.get("exploit"))
            cves.append(cve)
        cves.sort(key=lambda c: (
            _EXPLOIT_ORDER.get(c["_exploit"], 5),
            {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}.get(c["_sev"], 5),
            -(c["_cvss"] or 0.0),
        ))
        return cves

    @staticmethod
    def _secrets(payload: Dict[str, Any]) -> List[Dict[str, Any]]:
        raw = payload.get("secrets")
        if isinstance(raw, dict):
            raw = raw.get("findings") or raw.get("secrets") or []
        if not isinstance(raw, list) or not raw:
            findings = payload.get("findings") or []
            raw = [f for f in findings if isinstance(f, dict) and any(
                k in " ".join(str(f.get(x, "")) for x in ("finding_type", "type", "description")).lower()
                for k in ("secret", "credential", "hardcoded", "mot de passe", "password")
            )]
        return [s for s in raw if isinstance(s, dict)]

    @staticmethod
    def _crypto(payload: Dict[str, Any]) -> List[Dict[str, Any]]:
        raw = payload.get("crypto")
        if isinstance(raw, dict):
            raw = raw.get("findings") or raw.get("crypto") or []
        if not isinstance(raw, list) or not raw:
            findings = payload.get("findings") or []
            raw = [f for f in findings if isinstance(f, dict) and any(
                k in " ".join(str(f.get(x, "")) for x in ("finding_type", "type", "description", "cwe")).lower()
                for k in ("crypto", "md5", "sha1", "sha-1", "des", "rc4", "ecb", "weak_random", "hardcoded_key")
            )]
        return [c for c in raw if isinstance(c, dict)]

    @staticmethod
    def _protections(payload: Dict[str, Any]) -> Dict[str, Any]:
        raw = payload.get("protections") or {}
        return dict(raw) if isinstance(raw, dict) else {}

    @staticmethod
    def _findings(payload: Dict[str, Any]) -> List[Dict[str, Any]]:
        raw = payload.get("findings") or []
        return [f for f in raw if isinstance(f, dict)] if isinstance(raw, list) else []

    @staticmethod
    def _tests_done(payload: Dict[str, Any]) -> set[str]:
        meta = payload.get("metadata") or {}
        raw = payload.get("tests_done") or meta.get("tests_done") or []
        if isinstance(raw, str):
            raw = [raw]
        return {str(x).strip().lower() for x in raw if x}

    # ------------------------------------------------------------------ contexte
    def _context(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        sbom = self._sbom(payload)
        cves = self._cves(payload)
        secrets = self._secrets(payload)
        crypto = self._crypto(payload)
        findings = self._findings(payload)
        protections = self._protections(payload)
        firmware = self._firmware(payload)
        tests = self._tests_done(payload)
        services = [str(s) for s in (firmware.get("service_hints") or firmware.get("services") or [])]
        flags = {
            "sbom": bool(sbom),
            "cves": bool(payload.get("cves_evaluated")) or bool(cves) or
                    any(k in tests for k in ("cve", "vulnérabilités", "vulnerabilities", "sca")),
            "secrets": bool(payload.get("secrets_evaluated")) or bool(secrets) or
                       any(k in tests for k in ("secrets", "credentials")),
            "crypto": bool(payload.get("crypto_evaluated")) or bool(crypto) or
                      any(k in tests for k in ("crypto", "cryptographie")),
            "protections": bool(protections),
            "network": bool(services) or any(k in tests for k in ("réseau", "network", "surface")),
            "code": any(f.get("file") or f.get("line") or (f.get("location") or {}).get("line")
                        for f in findings) or any(k in tests for k in ("code", "audit applicatif")),
            "updates": any(k in tests for k in ("updates", "mises à jour")),
            "integrity": any(k in tests for k in ("integrity", "intégrité")),
        }
        meta = payload.get("metadata") or {}
        return {
            "sbom": sbom, "cves": cves, "secrets": secrets, "crypto": crypto,
            "findings": findings, "protections": protections, "firmware": firmware,
            "services": services, "tests": tests, "flags": flags,
            "cves_source": payload.get("cves_source", ""),
            "firmstrike": (payload.get("firmstrike")
                           if isinstance(payload.get("firmstrike"), dict) else {}),
            "offer": meta.get("offer", "preaudit"),
            "offer_label": meta.get("offer_label", _OFFERS["preaudit"]["label"]),
            "target_type": meta.get("target_type", "firmware"),
            "target_label": meta.get("target_label", _TARGET_TYPES["firmware"]["label"]),
            "target_noun": meta.get("target_noun", "firmware"),
            "offensive": meta.get("offer") in _OFFENSIVE_OFFERS,
        }

    @staticmethod
    def _reachable(cve: Dict[str, Any]) -> bool:
        exploit = cve.get("_exploit")
        if exploit in ("confirmed", "likely"):
            return True
        return exploit == "possible" and (cve.get("_cvss") or 0) >= 7.0

    def _evaluate(self, key: str, ctx: Dict[str, Any]) -> Tuple[str, str]:
        flags = ctx["flags"]
        cves = ctx["cves"]
        secrets = ctx["secrets"]
        crypto = ctx["crypto"]
        findings = ctx["findings"]
        protections = ctx["protections"]
        services = [s.lower() for s in ctx["services"]]

        default_creds = _matches(secrets, "default", "par défaut", "universel", "admin:admin", "root:root") \
            or _matches(findings, "default credential", "default password", "default cred", "mot de passe par défaut")
        weak_comm = _matches(crypto, "ssl", "tls", "md5", "sha1", "des", "rc4", "ecb", "cbc") \
            or _matches(findings, "old openssl", "tls", "ssl")
        insecure_update = _matches(findings, "insecure update", "http://", "no verify", "skip verify",
                                   "verification disabled", "signature") \
            or any("telnet" in s for s in services)
        debug_exposed = _matches(findings, "telnet", "gdbserver", "jtag", "uart", "debug server", "backdoor") \
            or any(s in ("telnetd", "gdbserver", "telnet") for s in services)
        privilege_issue = _matches(findings, "setuid", "suid", "world-writable", "chmod 777", "root shell")
        missing_protections = [
            k for k, expected in _PROTECTIONS_EXPECTED.items()
            if str(protections.get(k, "")).strip().lower() not in
            ("", "yes", "true", "full", "complet", "enabled", "activé", "active", "actif")
        ] if protections else []
        reachable = [c for c in cves if self._reachable(c)]
        reachable_high = [c for c in reachable if c["_sev"] in ("CRITICAL", "HIGH")]

        if key == "sbom":
            if not flags["sbom"]:
                return _STATUS_NON_EVALUE, "Aucun SBOM n'a été fourni ou reconstruit."
            with_version = [c for c in ctx["sbom"] if str(c.get("version") or "").lower() not in ("", "inconnue", "unknown")]
            if not with_version:
                return _STATUS_PARTIEL, f"{len(ctx['sbom'])} composant(s) détecté(s), versions incomplètes."
            return _STATUS_CONFORME, f"{len(with_version)} composant(s) avec version recensé(s)."

        if key in ("known_vulns", "iec_patch"):
            # Sans inventaire logiciel versionné, une corrélation CVE n'a pas de
            # base : la marquer « Conforme » serait une fausse assurance.
            if not flags["sbom"] or not ctx["sbom"]:
                return _STATUS_NON_EVALUE, \
                    "Aucun inventaire logiciel versionné (SBOM) : CVE non corrélables."
            if not flags["cves"]:
                return _STATUS_NON_EVALUE, "Aucune correspondance CVE n'a été exécutée."
            if reachable_high:
                return _STATUS_NON_CONFORME, \
                    f"{len(reachable_high)} CVE critique(s)/élevée(s) exploitable(s) : " + \
                    ", ".join(str(c.get("id") or c.get("cve_id") or "?") for c in reachable_high[:5])
            if cves:
                return _STATUS_PARTIEL, f"{len(cves)} CVE connue(s), aucune critique exploitable retenue."
            return _STATUS_CONFORME, "Aucune CVE connue identifiée pour les composants recensés."

        if key in ("secure_defaults", "etsi_default_pw", "access_control", "iec_auth"):
            if default_creds:
                return _STATUS_NON_CONFORME, "Secret ou identifiant par défaut détecté."
            if flags["secrets"]:
                return _STATUS_CONFORME, "Aucun secret par défaut universel détecté."
            return _STATUS_NON_EVALUE, "Recherche de secrets par défaut non exécutée."

        if key in ("secure_update",):
            if insecure_update and _matches(findings, "insecure update", "http://", "no verify",
                                            "skip verify", "verification disabled"):
                return _STATUS_NON_CONFORME, "Mise à jour ou vérification de signature non sécurisée."
            if flags["updates"]:
                return _STATUS_CONFORME, "Mécanisme de mise à jour évalué sans faiblesse majeure."
            return _STATUS_NON_EVALUE, "Mécanisme de mise à jour non évalué."

        if key in ("data_protection", "iec_crypto"):
            if crypto:
                return _STATUS_NON_CONFORME, f"{len(crypto)} faiblesse(s) cryptographique(s) détectée(s)."
            if flags["crypto"]:
                return _STATUS_CONFORME, "Aucune faiblesse cryptographique détectée."
            return _STATUS_NON_EVALUE, "Analyse cryptographique non exécutée."

        if key in ("attack_surface", "etsi_attack_surface"):
            if debug_exposed:
                return _STATUS_NON_CONFORME, "Service de debug ou d'administration exposé (telnet/gdbserver/UART)."
            if services:
                return _STATUS_PARTIEL, "Services exposés recensés : " + ", ".join(sorted(set(services))[:6])
            extraction = ctx["firmware"].get("extraction")
            rootfs = extraction.get("rootfs_present") if isinstance(extraction, dict) else None
            # Une liste vide sur un blob monolithique ne prouve pas l'absence de
            # service : elle prouve qu'on n'a pas pu énumérer la surface d'attaque.
            if rootfs is True or flags["sbom"]:
                return _STATUS_CONFORME, "Aucun service exposé critique détecté dans le périmètre inventorié."
            if flags["network"]:
                return _STATUS_NON_EVALUE, ("Énumération des services non fiable : aucun système "
                                            "de fichiers racine ni inventaire extrait.")
            return _STATUS_NON_EVALUE, "Surface d'attaque réseau non évaluée."

        if key in ("integrity", "etsi_integrity"):
            if _matches(findings, "verification disabled", "no verify", "skip verify", "insecure update"):
                return _STATUS_NON_CONFORME, "Vérification d'intégrité ou de signature désactivée."
            if flags["integrity"]:
                return _STATUS_CONFORME, "Intégrité logicielle évaluée sans faiblesse majeure."
            return _STATUS_NON_EVALUE, "Vérification d'intégrité non évaluée."

        if key == "etsi_sensitive_params":
            if secrets:
                return _STATUS_NON_CONFORME, f"{len(secrets)} secret(s) codé(s) en dur détecté(s)."
            if flags["secrets"]:
                return _STATUS_CONFORME, "Aucun secret codé en dur détecté."
            return _STATUS_NON_EVALUE, "Recherche de secrets non exécutée."

        if key == "etsi_secure_comms":
            if weak_comm or insecure_update:
                return _STATUS_NON_CONFORME, "Protocole ou chiffrement de communication obsolète."
            if flags["crypto"]:
                return _STATUS_CONFORME, "Aucune faiblesse de communication détectée."
            return _STATUS_NON_EVALUE, "Communications non évaluées."

        if key == "iec_hardening":
            if not flags["protections"]:
                return _STATUS_NON_EVALUE, "Protections binaires non évaluées."
            if missing_protections:
                return _STATUS_NON_CONFORME, "Protections absentes ou partielles : " + ", ".join(missing_protections)
            return _STATUS_CONFORME, "Protections mémoire attendues activées."

        if key == "iec_least_privilege":
            if privilege_issue:
                return _STATUS_NON_CONFORME, "Élément à privilèges excessifs détecté."
            if flags["code"]:
                return _STATUS_CONFORME, "Aucun défaut de privilège détecté dans le périmètre analysé."
            return _STATUS_NON_EVALUE, "Analyse des privilèges non exécutée."

        return _STATUS_A_VERIFIER, "Exigence organisationnelle à confirmer avec le fabricant."

    def _conformity(self, ctx: Dict[str, Any]) -> List[Dict[str, str]]:
        results = []
        for req in _REQUIREMENTS:
            status, evidence = self._evaluate(req["key"], ctx)
            results.append({**req, "status": status, "evidence": evidence})
        return results

    @staticmethod
    def _conformity_score(results: List[Dict[str, str]]) -> Dict[str, Any]:
        points = {_STATUS_CONFORME: 1.0, _STATUS_PARTIEL: 0.5, _STATUS_NON_CONFORME: 0.0}
        counted = [r for r in results if r["status"] in points]
        total = len(results)
        total_points = sum(points[r["status"]] for r in counted)
        score = round(100 * total_points / len(counted)) if counted else None
        counts = {status: sum(1 for r in results if r["status"] == status)
                  for status in (_STATUS_CONFORME, _STATUS_PARTIEL, _STATUS_NON_CONFORME,
                                 _STATUS_NON_EVALUE, _STATUS_A_VERIFIER)}
        # Couverture = part des exigences réellement évaluées. Sans elle, un score
        # élevé sur 3 exigences sur 12 laisserait croire à une conformité établie.
        coverage = round(100 * len(counted) / total) if total else 0
        return {"score": score, "counts": counts, "evaluated": len(counted),
                "total": total, "coverage": coverage}

    @staticmethod
    def _verdict(score: Optional[int], counts: Dict[str, int],
                 coverage: Optional[int] = None, evaluated: Optional[int] = None,
                 total: Optional[int] = None) -> str:
        # Une non-conformité établie reste vraie même si la couverture est
        # partielle : on ne la masque jamais derrière « Non évaluable ».
        if counts.get(_STATUS_NON_CONFORME, 0):
            if score is None or score < 60:
                return "Non conforme — corrections prioritaires requises"
            return "Conformité partielle — corrections à planifier avant revue finale"
        # Couverture insuffisante : un score sans base suffisante ne doit pas
        # passer pour un verdict de conformité.
        if coverage is not None and coverage < _MIN_COVERAGE:
            detail = f" ({evaluated}/{total} exigences évaluées)" \
                if evaluated is not None and total else f" ({coverage} %)"
            return ("Non évaluable en l'état — couverture insuffisante" + detail)
        if score is None:
            return "Non évalué — données insuffisantes pour conclure"
        if score >= 85:
            return "Conformité satisfaisante (pré-audit) — prêt pour revue finale"
        if score >= 60:
            return "Conformité partielle — corrections à planifier avant revue finale"
        return "Non conforme — corrections prioritaires requises"

    # ------------------------------------------------- offres offensives (intrusion / reverse)
    @staticmethod
    def _finding_counts(ctx: Dict[str, Any]) -> Dict[str, int]:
        counts = {sev: 0 for sev in SEV_ORDER}
        for f in ctx.get("findings", []):
            counts[_norm_sev(f.get("severity"))] += 1
        return counts

    def _offensive_verdict(self, ctx: Dict[str, Any]) -> str:
        counts = self._finding_counts(ctx)
        reachable = [c for c in ctx.get("cves", []) if self._reachable(c)]
        if counts["CRITICAL"] or any(c["_sev"] == "CRITICAL" for c in reachable):
            return "Critique — compromission possible, correction immédiate requise"
        if counts["HIGH"] or reachable:
            return "Élevé — vulnérabilités importantes, correction prioritaire"
        if ctx.get("findings") or ctx.get("cves"):
            return "Modéré — corrections à planifier et à vérifier par retest"
        return "Aucun constat critique retenu — durcissement recommandé"

    def _executive_offensive(self, payload, ctx) -> str:
        meta = payload["metadata"]
        firmware = ctx["firmware"]
        counts = self._finding_counts(ctx)
        reachable = [c for c in ctx["cves"] if self._reachable(c)]
        missing = self._missing_protections(ctx["protections"])
        top_actions = self._top_actions(ctx, ctx["cves"], reachable, missing)
        noun = ctx.get("target_noun", "firmware")
        if ctx.get("offer") == "reverse":
            objectif = ("comprendre le fonctionnement interne de la cible sans code source "
                        "(architecture, fonctions, flux, protocoles), rechercher les "
                        "vulnérabilités bas niveau et qualifier leur impact réel")
        else:
            objectif = ("rechercher les vulnérabilités et valider leur impact réel, de façon "
                        "contrôlée et reproductible, dans le strict périmètre autorisé")
        lines = [
            "## 1. Synthèse exécutive",
            "",
            f"SALOMON a analysé le {noun} `{firmware.get('path') or payload.get('target')}` "
            f"pour le compte de **{meta.get('client') or 'son fabricant'}**, dans le cadre de "
            f"l'offre **{ctx.get('offer_label')}**. L'objectif est de {objectif}.",
            "",
            "| Indicateur | Valeur |",
            "| --- | --- |",
            f"| Constats retenus | {len(ctx['findings'])} |",
            f"| Critiques / élevés / moyens / faibles / informationnels | "
            f"{counts['CRITICAL']} / {counts['HIGH']} / {counts['MEDIUM']} / "
            f"{counts['LOW']} / {counts['INFO']} |",
            f"| CVE exploitables retenues | {len(reachable)} |",
            f"| Secrets codés en dur | {len(ctx['secrets'])} |",
            f"| Faiblesses cryptographiques | {len(ctx['crypto'])} |",
            f"| Protections absentes/partielles | {len(missing)} |",
            f"| Composants recensés (SBOM) | {len(ctx['sbom'])} |",
            "",
            f"**Verdict : {self._offensive_verdict(ctx)}.**",
            "",
        ]
        if counts["CRITICAL"] or any(c["_sev"] == "CRITICAL" for c in reachable):
            lines.append("- **Action immédiate requise** : au moins un constat critique peut "
                         "conduire à une compromission de l’équipement connecté.")
        elif counts["HIGH"] or reachable:
            lines.append("- **Priorité élevée** : les constats élevés et les CVE exploitables "
                         "doivent être corrigés avant toute mise en production.")
        elif ctx["findings"]:
            lines.append("- Aucun constat critique retenu : traiter les constats moyens, "
                         "durcir, puis retester.")
        else:
            lines.append("- Aucun constat retenu sur le périmètre analysé à ce stade.")
        if top_actions:
            lines += ["", "### Actions prioritaires", "",
                      "| # | Action | Priorité |", "| --- | --- | --- |"]
            for i, (action, priority) in enumerate(top_actions, 1):
                lines.append(f"| {i} | {_esc(action)} | {priority} |")
        lines += [
            "",
            "### Ce que le client obtient",
            "",
            "- les **constats techniques détaillés** avec preuve minimale et reproductible ;",
            "- la **classification du risque** et l’ordre de correction ;",
            "- les **preuves contrôlées** hachées (SHA-256) sans divulgation inutile ;",
            "- un **plan de correction priorisé**, la méthode de retest et la divulgation coordonnée.",
        ]
        return "\n".join(lines)

    def _scope_offensive(self, payload, ctx) -> str:
        meta = payload["metadata"]
        firmware = ctx["firmware"]
        rows = [
            ("Client / fabricant", meta.get("client")),
            ("Référence mission", meta.get("mission_ref")),
            ("Cible / périmètre", firmware.get("path") or payload.get("target")),
            ("Type de cible", ctx.get("target_label")),
            ("Empreinte SHA-256", firmware.get("sha256")),
            ("Autorisation (référence écrite)", meta.get("authorization_ref")),
            ("Période d'intervention", meta.get("engagement_dates")),
            ("Techniques autorisées", meta.get("techniques_allowed")),
            ("Techniques interdites", meta.get("techniques_forbidden")),
            ("Règles d'arrêt", meta.get("stop_rules")),
            ("Contact d'urgence", meta.get("emergency_contact")),
            ("Divulgation", meta.get("disclosure")),
            ("Conservation des données", meta.get("data_retention")),
            ("Exclusions", meta.get("exclusions")),
            ("Hypothèses", meta.get("assumptions")),
        ]
        lines = ["## 2. Périmètre, autorisation et règles d’engagement", "",
                 "| Élément | Valeur |", "| --- | --- |"]
        for label, value in rows:
            lines.append(f"| {label} | {_esc(value) if value else '—'} |")
        lines += [
            "",
            "> Aucune action hors du périmètre écrit. Toute découverte est arrêtée à la "
            "preuve minimale nécessaire ; aucune donnée réelle n’est exfiltrée ni conservée.",
        ]
        return "\n".join(lines)

    @staticmethod
    def _toolchain_lines(payload) -> List[str]:
        """Bloc « Chaîne outillée » : seuls les outils réellement exécutés sont cités."""
        chain = payload.get("toolchain") if isinstance(payload.get("toolchain"), dict) else {}
        if not chain.get("requested"):
            return []
        runs = [r for r in (chain.get("runs") or []) if isinstance(r, dict)]
        executed = sorted({str(r.get("tool")) for r in runs
                           if r.get("status") in ("ok", "partial") and r.get("tool")})
        failed = sorted({str(r.get("tool")) for r in runs
                         if r.get("status") in ("error", "timeout", "failed") and r.get("tool")})
        missing = sorted({str(r.get("tool")) for r in runs
                          if r.get("status") == "missing" and r.get("tool")})
        lines = ["", "**Chaîne outillée (`--deep`) :**", ""]
        if executed:
            lines.append("- Outils exécutés : " + ", ".join(executed) + ".")
        if failed:
            lines.append("- Outils en échec (résultat non retenu) : " + ", ".join(failed) + ".")
        if missing:
            lines.append("- Outils absents (étapes non exécutées) : " + ", ".join(missing) + ".")
        lines.append("- Aucun résultat n'est extrapolé : seuls les artefacts produits "
                     "par ces outils sont utilisés.")
        return lines

    @staticmethod
    def _attack_plan_lines(payload) -> List[str]:
        """Chaîne d'exploitation et plan par étapes — planification seule."""
        chain = payload.get("attack_chain") if isinstance(payload.get("attack_chain"), dict) else {}
        plan = payload.get("attack_plan") if isinstance(payload.get("attack_plan"), dict) else {}
        if not chain and not plan:
            return []
        lines = ["", "**Chaîne d'exploitation planifiée (aucune action exécutée) :**", ""]
        steps = [s for s in (chain.get("steps") or []) if isinstance(s, dict)]
        if steps:
            lines += [
                "| # | Maillon | Constat | Sévérité | Prérequis |",
                "| --- | --- | --- | --- | --- |",
            ]
            for index, step in enumerate(steps[:12], start=1):
                state = "satisfait" if step.get("satisfied") else "manquant"
                lines.append(
                    f"| {index} | {_esc(step.get('kind'))} | "
                    f"{_esc(step.get('title') or step.get('finding_id'))} | "
                    f"{_esc(step.get('severity') or '—')} | {state} |")
            lines.append("")
            if chain.get("complete"):
                lines.append("Chaîne complète : tous les prérequis sont présents.")
            else:
                blockers = ", ".join(str(b) for b in (chain.get("blockers") or []))
                lines.append(
                    "Chaîne **incomplète** : maillons bloqués faute de prérequis — "
                    f"{_esc(blockers)}. Aucune conclusion d'exploitabilité n'en est tirée.")
        stages = [s for s in (plan.get("stages") or []) if isinstance(s, dict)]
        if stages:
            lines += ["", "| Étape | Contenu | Exécution |", "| --- | --- | --- |"]
            for stage in stages[:10]:
                mode = ("hors ligne" if stage.get("offline_capable")
                        else "live — périmètre signé + confirmation requis")
                lines.append(
                    f"| {_esc(stage.get('id'))} | {_esc(stage.get('title'))} | {mode} |")
            if plan.get("estimated_minutes"):
                lines.append("")
                lines.append(f"Durée estimée : {plan['estimated_minutes']} min — "
                             f"{plan.get('offline_stages', 0)}/{len(stages)} étapes hors ligne.")
        lines += [
            "",
            "> Planification uniquement : SALOMON n'exécute aucune étape réseau, "
            "matérielle ou d'exploitation. Toute étape live exige un périmètre signé "
            "et une confirmation opérateur explicite.",
        ]
        return lines

    def _method_offensive(self, payload, ctx) -> str:
        meta = payload.get("report_meta") or {}
        reverse = ctx.get("offer") == "reverse"
        lines = [
            "## 3. Méthodologie, preuve et chaîne d’attaque",
            "",
            ("Le reverse engineering est conduit **hors ligne, en laboratoire isolé**, "
             "sans exécuter la cible sur un système réel."
             if reverse else
             "L’intervention est **autorisée, contrôlée et reproductible**, en laboratoire "
             "isolé ou sur le périmètre écrit uniquement."),
            "",
            "| Étape | Contenu |",
            "| --- | --- |",
            "| 1. Inventaire | Interfaces, services, protocoles, composants et protections |",
            "| 2. Cartographie | Fonctions, flux de données, surfaces d’entrée |",
            "| 3. Analyse bas niveau | Désassemblage, décompilation, chaînes, structures |",
            "| 4. Recherche de vulnérabilités | Mémoire, protocoles, logique, configuration |",
            "| 5. Validation contrôlée | " + ("Confirmations en laboratoire uniquement"
                                             if reverse else
                                             "Preuve minimale d’impact, sans persistance réelle") + " |",
            "| 6. Rapport et retest | Constats, preuves hachées, correction, vérification |",
            "",
            "**Règles de preuve appliquées :**",
            "",
            "1. chaque constat s’appuie sur un artefact reproductible (adresse, fonction, trace) ;",
            "2. la preuve est **minimale et nécessaire** — aucune donnée personnelle superflue ;",
            "3. les secrets découverts ne sont jamais reproduits en clair ni réutilisés ;",
            "4. un constat n’est retenu que s’il est cohérent entre plusieurs observations ;",
            "5. les résultats non confirmés sont marqués (statut, confiance, exploitabilité).",
        ]
        lines += self._toolchain_lines(payload)
        lines += self._attack_plan_lines(payload)
        if meta:
            tools = meta.get("tool_versions") or {}
            lines += ["", "**Traçabilité de l’exécution :**", ""]
            if meta.get("r3con_version"):
                lines.append(f"- Moteur : r3con v{meta['r3con_version']} "
                             f"(schéma {meta.get('schema_version', '2.1')}).")
            if meta.get("generated_utc"):
                lines.append(f"- Horodatage : {meta['generated_utc']}.")
            if meta.get("profile"):
                lines.append(f"- Profil : `{meta['profile']}`.")
            if tools:
                lines.append("- Outils : " + ", ".join(
                    f"{k}={str(v).splitlines()[0][:40]}" for k, v in tools.items()) + ".")
        return "\n".join(lines)

    def _plan_test_offensive(self, ctx) -> str:
        tests = ctx.get("tests", set())
        findings = ctx.get("findings", [])
        plan = [
            ("Reconnaissance et inventaire d’interfaces",
             "Interfaces réseau, série, USB, débogage, services exposés.",
             ("recon", "interface", "service", "port", "scan", "uart", "jtag", "usb")),
            ("Cartographie bas niveau (reverse)",
             "Fonctions, flux, structures, protections et débogage retiré ou non.",
             ("reverse", "disasm", "ghidra", "r2", "fonction", "protection", "checksec")),
            ("Recherche de vulnérabilités mémoire et logique",
             "Débordements, format string, heap, injection, authentification.",
             ("buffer", "overflow", "format", "heap", "uaf", "injection", "auth", "logic")),
            ("Analyse des protocoles et du réseau",
             "Flux, chiffrement, authentification, exfiltration, rejeu.",
             ("protocol", "protocole", "network", "réseau", "pcap", "dns", "c2", "tls", "ssl")),
            ("Cryptographie et secrets",
             "Algorithmes faibles, clés codées en dur, PRNG prévisible.",
             ("crypto", "secret", "credential", "password", "md5", "hardcoded")),
            ("Fuzzing en laboratoire isolé",
             "Crashs reproductibles sur entrées malformées, sans système réel.",
             ("fuzz", "crash", "asan")),
            ("Validation contrôlée de l’impact (si autorisée)",
             "Preuve minimale d’exploitation, règles d’arrêt respectées.",
             ("exploit", "rce", "shellcode", "privilege", "intrusion", "telnet", "backdoor")),
            ("Retest et vérification des corrections",
             "Rejeu des constats sur la version corrigée.",
             ("retest",)),
        ]
        lines = ["## 4. Plan de test et surface d’attaque", "",
                 "| # | Catégorie | Objectif | Statut | Constats |",
                 "| --- | --- | --- | --- | --- |"]
        for i, (name, objective, keys) in enumerate(plan, 1):
            matched = [f for f in findings if any(
                k in " ".join(str(f.get(x, "")) for x in ("finding_type", "type", "description")).lower()
                for k in keys)]
            if matched:
                status = "Réalisé"
            elif name.lower() in tests or any(k in name.lower() for k in tests if k):
                status = "Réalisé — aucun constat"
            else:
                status = "À confirmer / non applicable"
            lines.append(f"| {i} | {name} | {objective} | {status} | {len(matched)} |")
        services = ctx.get("services") or []
        firmware = ctx.get("firmware") or {}
        arches = ", ".join(firmware.get("arch_hints") or [])
        lines += ["", f"- Architecture / format : {_esc(arches) if arches else '—'}",
                  f"- Services et interfaces détectés : "
                  f"{_esc(', '.join(sorted(set(services)))) if services else '—'}",
                  "",
                  "> Une catégorie marquée « À confirmer / non applicable » n’a pas été "
                  "prouvée : elle ne doit jamais être présentée comme réalisée."]
        extracted = firmware.get("extracted") if isinstance(firmware.get("extracted"), dict) else {}
        if extracted and extracted.get("files"):
            lines += ["",
                      f"- **Fichiers extraits :** {extracted.get('files')} fichier(s) "
                      "analysés (noyau, pilotes, scripts, binaires).",
                      ]
            modules = extracted.get("kernel_modules") or []
            if modules:
                lines.append(f"- Modules noyau / pilotes détectés : "
                             f"{_esc(', '.join(Path(str(m)).name for m in modules[:10]))}")
        fs_sum = ctx.get("firmstrike") or {}
        if fs_sum:
            lines += ["",
                      "- **Analyse FIRMSTRIKE :** "
                      f"{fs_sum.get('secrets', 0)} secret(s) (valeur jamais affichée), "
                      f"{fs_sum.get('crypto_patterns', 0)} motif(s) crypto, "
                      f"{fs_sum.get('key_material', 0)} matériel(s) de clé, "
                      f"{fs_sum.get('endpoints', 0)} endpoint(s), "
                      f"{fs_sum.get('components', 0)} composant(s), "
                      f"{fs_sum.get('copyleft', 0)} licence(s) copyleft."]
        return "\n".join(lines)

    def _risk_section(self, ctx) -> str:
        counts = self._finding_counts(ctx)
        total = sum(counts.values())
        score = sum({"CRITICAL": 10, "HIGH": 5, "MEDIUM": 2, "LOW": 1, "INFO": 0}[s] * n
                    for s, n in counts.items())
        if counts["CRITICAL"]:
            overall = "Critique"
        elif counts["HIGH"] or score >= 20:
            overall = "Élevée"
        elif counts["MEDIUM"] or score >= 5:
            overall = "Moyenne"
        else:
            overall = "Faible"
        lines = ["## 5. Classification du risque", "",
                 f"Niveau de risque global : **{overall}** (score {score}, {total} constat(s)).",
                 "",
                 "| Sévérité | Nombre | Probabilité | Impact |",
                 "| --- | --- | --- | --- |"]
        for sev in SEV_ORDER:
            prob, impact = _RISK_MATRIX[sev]
            lines.append(f"| {SEV_FR[sev]} | {counts[sev]} | {prob} | {impact} |")
        lines += [
            "",
            "**Échelle :** Critique = compromission directe de l’équipement ; Élevée = impact "
            "majeur probable ; Moyenne = impact modéré sous conditions ; Faible = impact limité ; "
            "Informationnelle = observation de durcissement.",
        ]
        return "\n".join(lines)

    @staticmethod
    def _finding_ref(item: Dict[str, Any], index: int) -> str:
        raw = str(item.get("id") or "").strip()
        return raw if raw and len(raw) <= 24 else f"R3C-{index:03d}"

    def _findings_section(self, ctx) -> str:
        findings = ctx.get("findings", [])
        if not findings:
            return ("## 6. Constats techniques détaillés\n\n"
                    "Aucun constat retenu sur le périmètre autorisé analysé.")
        ordered = sorted(range(len(findings)),
                         key=lambda i: SEV_ORDER.index(_norm_sev(findings[i].get("severity"))))
        lines = ["## 6. Constats techniques détaillés"]
        for sev in SEV_ORDER:
            group = [findings[i] for i in ordered if _norm_sev(findings[i].get("severity")) == sev]
            if not group:
                continue
            lines += ["", f"### 6.{SEV_ORDER.index(sev) + 1} Sévérité {SEV_FR[sev]} "
                          f"({len(group)} constat(s))"]
            for item in group:
                idx = findings.index(item) + 1
                fid = self._finding_ref(item, idx)
                title = _short(item.get("finding_type") or item.get("type")
                               or item.get("description") or "Observation de sécurité", 100)
                refs = _references(item)
                cvss = _as_float(item.get("cvss"))
                conf = item.get("confidence")
                conf_text = f"{float(conf):.2f}" if isinstance(conf, (int, float)) else "—"
                lines += [
                    "",
                    f"#### {fid} — {title}",
                    "",
                    f"- **Sévérité :** {SEV_FR[sev]}",
                    f"- **Emplacement :** `{_finding_location(item)}`",
                    f"- **Outil :** {item.get('tool') or 'r3con'}"
                    f"{(' · v' + str(item.get('tool_version'))) if item.get('tool_version') else ''}",
                    f"- **Confiance :** {conf_text}",
                    f"- **CWE :** {', '.join(refs['cwe']) or '—'}",
                    f"- **CVSS :** {cvss if cvss is not None else '—'}",
                ]
                if item.get("exploitability"):
                    lines.append(f"- **Exploitabilité :** "
                                 f"{_norm_exploit(item.get('exploitability'))}")
                if item.get("status"):
                    lines.append(f"- **Statut :** {item['status']}")
                # La description d'un secret ne doit jamais porter la valeur brute
                # (scan_vulns y colle la chaîne correspondante) : on la remplace.
                if _is_secret_like(item):
                    description_text = ("Secret codé en dur détecté — valeur masquée, "
                                        "empreinte uniquement (§7).")
                else:
                    description_text = _text(item.get("description") or "—")
                lines += [
                    "",
                    "**Description.**", "",
                    description_text,
                    "",
                    "**Impact.**", "",
                    _finding_impact(item),
                    "",
                    "**Preuve contrôlée.**", "",
                    "```", _evidence_raw(item), "```",
                    "",
                    "**Recommandation de correction.**", "",
                    _finding_recommendation(item),
                ]
                extra = []
                if refs["cve"]:
                    extra.append("CVE : " + ", ".join(refs["cve"]))
                if refs["attack"]:
                    extra.append("ATT&CK : " + ", ".join(refs["attack"]))
                if refs["ref"]:
                    extra.append("Réf. : " + ", ".join(refs["ref"]))
                if extra:
                    lines += ["", "**Références :** " + " · ".join(extra)]
        return "\n".join(lines)

    def _evidence_section(self, ctx) -> str:
        findings = ctx.get("findings", [])
        lines = ["## 7. Preuves et artefacts contrôlés", ""]
        if not findings:
            lines.append("Aucun artefact de preuve à inventorier.")
            return "\n".join(lines)
        lines += ["| ID | Artefact / preuve | Empreinte (SHA-256 tronquée) |",
                  "| --- | --- | --- |"]
        for i, item in enumerate(findings, 1):
            proof = _evidence_raw(item, 3000)
            digest = hashlib.sha256(proof.encode("utf-8", errors="ignore")).hexdigest()[:16]
            lines.append(f"| {self._finding_ref(item, i)} | {_esc(_short(proof, 120))} | `{digest}` |")
        lines += ["", "> Les empreintes vérifient l’intégrité des preuves conservées sans en "
                      "divulguer le contenu complet. Les secrets ne sont jamais reproduits."]
        return "\n".join(lines)

    def _recommendations_offensive(self, ctx, payload) -> str:
        meta = payload.get("metadata") or {}
        findings = ctx.get("findings", [])
        priority = {"CRITICAL": "P1 — Immédiat", "HIGH": "P1 — Immédiat",
                    "MEDIUM": "P2 — Court terme", "LOW": "P3 — Planifié",
                    "INFO": "P3 — Planifié"}
        lines = ["## 8. Recommandations de correction", ""]
        if not findings:
            lines += ["Aucune correction prioritaire ; maintenir le durcissement et planifier "
                      "les points « À confirmer » du plan de test (§4).", ""]
        else:
            for sev in SEV_ORDER:
                group = [f for f in findings if _norm_sev(f.get("severity")) == sev]
                if not group:
                    continue
                lines += [f"### {priority[sev]} ({SEV_FR[sev]})", ""]
                for item in group:
                    fid = self._finding_ref(item, findings.index(item) + 1)
                    title = _short(item.get("finding_type") or item.get("type") or "Constat", 80)
                    lines.append(f"- **{fid} — {title}** : {_finding_recommendation(item)}")
                lines.append("")
        lines += [
            "### Plan de retest et divulgation",
            "",
            f"- **Méthode :** {meta.get('retest_method')}",
            f"- **Date cible :** {meta.get('retest_date') or 'à planifier'}",
            "- **Critère de clôture :** chaque constat critique/élevé est corrigé ou accepté "
            "explicitement, puis vérifié par retest sur la version corrigée.",
            f"- **Divulgation :** {meta.get('disclosure')}",
            "",
            "> P1 avant toute mise en production ; P2 avant revue finale ; P3 planifié. "
            "Aucun constat exploitable n’est publié avant correction coordonnée.",
        ]
        return "\n".join(lines)

    def _limits_offensive(self, payload, ctx) -> str:
        meta = payload.get("metadata") or {}
        reverse = ctx.get("offer") == "reverse"
        mode = ("Analyse de reverse engineering en laboratoire isolé : aucune cible réelle "
                "n’a été exécutée hors environnement contrôlé."
                if reverse else
                "Intervention limitée au périmètre écrit : aucune action hors autorisation.")
        return "\n".join([
            "## 10. Limites et réserves",
            "",
            f"- {mode}",
            "- Les résultats marqués hypothèse ou à faible confiance ne constituent pas des "
            "preuves d’exploitation confirmées.",
            "- L’absence de constat ne garantit pas l’absence de vulnérabilité (faux négatifs).",
            "- Une preuve minimale valide l’impact dans le périmètre testé ; elle ne décrit "
            "pas nécessairement toutes les variantes d’attaque.",
            "- Toute correction doit être vérifiée par un retest (§8).",
            f"- Réserves particulières : {meta.get('assumptions') or 'aucune'}.",
        ])

    # ------------------------------------------------------------------ rapport
    def generate_markdown(
        self,
        findings: Optional[List[Dict[str, Any]]] = None,
        target: str = "Cible non précisée",
        metadata: Optional[Dict[str, Any]] = None,
        observations: Optional[Dict[str, Any]] = None,
        run_meta: Optional[Dict[str, Any]] = None,
        data: Optional[Dict[str, Any]] = None,
    ) -> str:
        payload = self.build_payload(data, findings, target, metadata, observations, run_meta)
        md, _ctx, _score, _verdict, _stats = self._render(payload)
        return md

    def _render(self, payload: Dict[str, Any]) -> Tuple[
            str, Dict[str, Any], Dict[str, Any], str, Dict[str, Any]]:
        """Construit le rapport et ses métriques en un seul passage."""
        ctx = self._context(payload)
        conformity = self._conformity(ctx)
        score = self._conformity_score(conformity)
        verdict = self._verdict(score["score"], score["counts"],
                                coverage=score["coverage"],
                                evaluated=score["evaluated"], total=score["total"])
        if ctx.get("offensive"):
            verdict = self._offensive_verdict(ctx)
        stats = self._stats(ctx, score, verdict)

        if ctx.get("offensive"):
            parts = [
                self._cover(payload, ctx, score, verdict),
                self._executive_offensive(payload, ctx),
                self._scope_offensive(payload, ctx),
                self._method_offensive(payload, ctx),
                self._plan_test_offensive(ctx),
                self._risk_section(ctx),
                self._findings_section(ctx),
                self._evidence_section(ctx),
                self._recommendations_offensive(ctx, payload),
                self._limits_offensive(payload, ctx),
                self._annexes(ctx, payload, stats, number=11),
            ]
        else:
            parts = [
                self._cover(payload, ctx, score, verdict),
                self._executive(payload, ctx, score, verdict),
                self._scope(payload, ctx),
                self._method(payload),
                self._firmware_section(ctx),
                self._sbom_section(ctx),
                self._cve_section(ctx),
                self._secrets_section(ctx),
                self._crypto_protections(ctx),
                self._conformity_section(conformity, score, verdict),
                self._recommendations(ctx, conformity, payload),
                self._limits(payload),
                self._annexes(ctx, payload, stats),
            ]
        md = "\n\n".join(p for p in parts if p).strip() + "\n"
        return md, ctx, score, verdict, stats

    @staticmethod
    def _stats(ctx: Dict[str, Any], score: Dict[str, Any], verdict: str) -> Dict[str, Any]:
        cves = ctx["cves"]
        return {
            "offer": ctx.get("offer", "preaudit"),
            "offer_label": ctx.get("offer_label", ""),
            "target_type": ctx.get("target_type", "firmware"),
            "target_label": ctx.get("target_label", ""),
            "components": len(ctx["sbom"]),
            "cves": len(cves),
            "reachable_cves": sum(1 for c in cves if SalomonReportGenerator._reachable(c)),
            "secrets": len(ctx["secrets"]),
            "crypto": len(ctx["crypto"]),
            "findings": len(ctx["findings"]),
            "conformity_score": score["score"],
            "conformity_counts": score["counts"],
            "evaluated": score["evaluated"],
            "requirements": score["total"],
            "coverage": score["coverage"],
            "verdict": verdict,
        }

    # -- couverture ---------------------------------------------------------
    def _cover(self, payload, ctx, score, verdict) -> str:
        meta = payload["metadata"]
        firmware = ctx["firmware"]
        sha = firmware.get("sha256") or "non calculée"
        noun = ctx.get("target_noun", "firmware")
        target_label = ctx.get("target_label", "Firmware")
        verdict_label = "Verdict de mission" if ctx.get("offensive") else "Verdict de pré-audit"
        disclaimer = meta.get("disclaimer")
        if ctx.get("offensive"):
            disclaimer = (
                "Mission autorisée uniquement, sur le périmètre écrit. "
                f"{meta.get('disclosure', '')} {disclaimer or ''}".strip()
            )
        return "\n".join([
            f"# {meta['title']}",
            "",
            f"**Client / fabricant :** {meta.get('client') or '—'}  ",
            f"**Référence mission :** {meta.get('mission_ref') or '—'}  ",
            f"**Offre SALOMON :** {meta.get('offer_label') or ctx.get('offer_label')}  ",
            f"**Type de cible :** {target_label}  ",
            f"**{target_label} analysé :** `{firmware.get('path') or payload.get('target')}`  ",
            f"**Empreinte SHA-256 :** `{sha}`  ",
            f"**Référentiels :** {meta.get('standards')}  ",
            f"**Classification :** {meta.get('classification')}  ",
            f"**Date :** {meta.get('date')} · **Version :** {meta.get('version')}  ",
            f"**Auteur :** {meta.get('author')}  ",
            f"**{verdict_label} :** {verdict}  ",
            "",
            f"> **Analyse locale hors ligne.** Le {noun} n'est pas transmis à un tiers. "
            "Ce rapport est un pré-audit technique : il ne vaut pas certification et ne "
            "remplace pas une validation par un organisme accrédité. "
            f"{disclaimer}",
        ])

    # -- 1 ------------------------------------------------------------------
    def _executive(self, payload, ctx, score, verdict) -> str:
        meta = payload["metadata"]
        firmware = ctx["firmware"]
        cves = ctx["cves"]
        reachable = [c for c in cves if self._reachable(c)]
        missing = self._missing_protections(ctx["protections"])
        top_actions = self._top_actions(ctx, cves, reachable, missing)

        noun = ctx.get("target_noun", "firmware")
        expert_note = (" Elle comprend une revue experte manuelle des cas critiques."
                       if ctx.get("offer") == "approfondi" else "")
        lines = [
            "## 1. Synthèse exécutive",
            "",
            f"SALOMON a analysé le {noun} `{firmware.get('path') or payload.get('target')}` "
            f"pour le compte de **{meta.get('client') or 'son fabricant'}**, dans le cadre de "
            f"l'offre **{ctx.get('offer_label', 'Pré-audit CRA')}**.{expert_note} L'objectif est de "
            "savoir ce que contient réellement la cible, d'identifier les vulnérabilités "
            "exploitables et d'évaluer la préparation aux exigences du **Cyber Resilience Act** "
            "et des référentiels ETSI EN 303 645 / IEC 62443.",
            "",
            "| Indicateur | Valeur |",
            "| --- | --- |",
            f"| Composants recensés (SBOM) | {len(ctx['sbom'])} |",
            f"| CVE identifiées | {len(cves)} |",
            f"| CVE exploitables retenues | {len(reachable)} |",
            f"| Secrets codés en dur | {len(ctx['secrets'])} |",
            f"| Faiblesses cryptographiques | {len(ctx['crypto'])} |",
            f"| Protections absentes/partielles | {len(missing)} |",
            f"| Exigences évaluées | {score['evaluated']} / {score['total']} "
            f"({score['coverage']} %) |",
            "| Score de conformité (pré-audit) | "
            + ("Non publié — couverture insuffisante"
               if score['score'] is not None and score['coverage'] < _MIN_COVERAGE
               else (f"{score['score']} / 100" if score['score'] is not None
                     else "— (non évalué)")) + " |",
            "",
            f"**Verdict : {verdict}.**",
            "",
        ]
        if score["counts"].get(_STATUS_NON_CONFORME):
            msg = ("Des non-conformités ont été identifiées. Elles doivent être corrigées "
                   "et vérifiées par un retest avant toute déclaration de conformité.")
            if score["coverage"] < _MIN_COVERAGE:
                msg += (f" La couverture reste partielle ({score['evaluated']}/"
                        f"{score['total']} exigences évaluées) : d'autres écarts "
                        "peuvent subsister dans les volets non évalués.")
            lines.append(msg)
        elif score["coverage"] < _MIN_COVERAGE:
            lines.append(
                f"La couverture d'évaluation est insuffisante : seules "
                f"{score['evaluated']} exigence(s) sur {score['total']} ont pu être "
                "tranchées. Aucun score global n'est publié : il ne constituerait pas un "
                "verdict de conformité. Les volets non évalués doivent être complétés "
                "(inventaire logiciel, corrélation CVE, analyse cryptographique, "
                "protections) avant toute déclaration."
            )
        elif score["score"] is None:
            lines.append(
                "Les données fournies ne permettent pas encore de conclure : il manque au "
                "moins un des volets SBOM, CVE, secrets, cryptographie ou protections. "
                "Complétez l'analyse avant de présenter le firmware comme conforme."
            )
        elif score["score"] >= 85 and not score["counts"].get(_STATUS_NON_CONFORME):
            lines.append(
                f"Le {noun} ne présente pas de non-conformité bloquante dans le périmètre "
                "analysé. Les points restants relèvent du durcissement et de la vérification "
                "documentaire (divulgation, journalisation, politique de mise à jour)."
            )
        else:
            lines.append(
                "Des non-conformités ont été identifiées. Elles doivent être corrigées et "
                "vérifiées par un retest avant toute déclaration de conformité."
            )

        if top_actions:
            lines += ["", "### Actions prioritaires", "",
                      "| # | Action | Priorité |", "| --- | --- | --- |"]
            for i, (action, priority) in enumerate(top_actions, 1):
                lines.append(f"| {i} | {_esc(action)} | {priority} |")

        lines += [
            "",
            "### Ce que le client obtient",
            "",
            "- un **SBOM** exploitable par machine (CycloneDX) et sa table de lecture ;",
            "- la liste des **CVE** triées par exploitabilité, avec le correctif attendu ;",
            "- les **secrets**, la **cryptographie faible** et les **protections absentes** ;",
            "- une **grille de conformité** CRA / ETSI EN 303 645 / IEC 62443 ;",
            "- un **plan de correction priorisé** et la méthode de retest.",
        ]
        return "\n".join(lines)

    # -- 2 ------------------------------------------------------------------
    def _scope(self, payload, ctx) -> str:
        meta = payload["metadata"]
        firmware = ctx["firmware"]
        rows = [
            ("Client / fabricant", meta.get("client")),
            ("Référence mission", meta.get("mission_ref")),
            ("Firmware / périmètre", firmware.get("path") or payload.get("target")),
            ("Empreinte SHA-256", firmware.get("sha256")),
            ("Taille", firmware.get("size_human") or firmware.get("size")),
            ("Autorisation", meta.get("authorization_ref")),
            ("Période d'intervention", meta.get("engagement_dates")),
            ("Référentiels", meta.get("standards")),
            ("Mode d'analyse", "Statique, local, hors ligne — aucune exécution de la cible"),
            ("Conservation des données", meta.get("data_retention")),
            ("Exclusions", meta.get("exclusions")),
            ("Hypothèses", meta.get("assumptions")),
        ]
        lines = ["## 2. Périmètre, artefacts et autorisation", "",
                 "| Élément | Valeur |", "| --- | --- |"]
        for label, value in rows:
            lines.append(f"| {label} | {_esc(value) if value else '—'} |")
        lines += [
            "",
            f"> L'analyse ne couvre que le {ctx.get('target_noun', 'firmware')} fourni. "
            "Les dépendances externes, l'infrastructure de mise à jour, le cloud et "
            "l'organisation du fabricant font l'objet de volets séparés.",
        ]
        return "\n".join(lines)

    # -- 3 ------------------------------------------------------------------
    def _method(self, payload) -> str:
        meta = payload.get("report_meta") or {}
        offer = (payload.get("metadata") or {}).get("offer", "preaudit")
        expert = (", complétée par une **revue experte manuelle** des cas critiques"
                  if offer == "approfondi" else "")
        lines = [
            "## 3. Méthodologie et chaîne de valeur",
            "",
            f"L'analyse suit la chaîne de valeur SALOMON, sans exécuter la cible{expert} :",
            "",
            "| Étape | Contenu | Statut |",
            "| --- | --- | --- |",
            "| 1. Réception | Firmware, pilote, module noyau ou binaire fourni par le client | Réalisé |",
            "| 2. Extraction | Système de fichiers, composants, architecture | Selon disponibilité |",
            "| 3. SBOM | Bibliothèques et versions reconstruites depuis le binaire | Voir §5 |",
            "| 4. CVE | Correspondance et tri par exploitabilité/atteignabilité | Voir §6 |",
            "| 5. Rapport | Conformité CRA, ETSI, IEC 62443 | Ce document |",
            "",
            "**Règles de preuve appliquées :**",
            "",
            "1. chaque constat s'appuie sur un artefact reproductible (chaîne, bannière, CVE) ;",
            "2. les secrets ne sont jamais reproduits en clair : seule une empreinte est publiée ;",
            "3. une CVE n'est retenue comme exploitable qu'avec une version affectée cohérente ;",
            "4. les volets non testés sont marqués « Non évalué » ou « À vérifier » ;",
            "5. aucune donnée du client n'est transmise à un tiers.",
        ]
        lines += self._toolchain_lines(payload)
        lines += self._attack_plan_lines(payload)
        if meta:
            tools = meta.get("tool_versions") or {}
            lines += ["", "**Traçabilité :**", ""]
            if meta.get("r3con_version"):
                lines.append(f"- Moteur : r3con v{meta['r3con_version']} "
                             f"(schéma {meta.get('schema_version', '2.1')}).")
            if meta.get("generated_utc"):
                lines.append(f"- Horodatage : {meta['generated_utc']}.")
            if meta.get("profile"):
                lines.append(f"- Profil : `{meta['profile']}`.")
            if tools:
                lines.append("- Outils : " + ", ".join(
                    f"{k}={str(v).splitlines()[0][:40]}" for k, v in tools.items()) + ".")
        return "\n".join(lines)

    # -- 4 ------------------------------------------------------------------
    def _firmware_section(self, ctx) -> str:
        fw = ctx["firmware"]
        components = fw.get("components") or []
        services = fw.get("service_hints") or fw.get("services") or []
        obfuscation = fw.get("obfuscation_hints") or []
        entropy = fw.get("entropy") or fw.get("entropy_map") or {}
        pjl = fw.get("pjl") if isinstance(fw.get("pjl"), dict) else {}
        pjl_line = ""
        if pjl:
            bits = [str(pjl.get("container") or "PJL")]
            models = [str(m) for m in (pjl.get("models") or []) if m]
            if models:
                bits.append(" / ".join(models[:3])
                            + (f" (+{len(models) - 3})" if len(models) > 3 else ""))
            if pjl.get("version"):
                bits.append(f"version {pjl['version']}")
            if pjl.get("datecode") and pjl.get("datecode") != pjl.get("version"):
                bits.append(f"datecode {pjl['datecode']}")
            if pjl.get("upgrade_size"):
                try:
                    total = int(pjl["upgrade_size"])
                except (TypeError, ValueError):
                    total = 0
                segments = int(pjl.get("upgrade_segments") or 0)
                if total:
                    size_txt = _human_size(total)
                    bits.append(f"{segments} segment(s), {size_txt}" if segments > 1
                                else f"charge utile {size_txt}")
                else:
                    bits.append(f"charge utile {pjl['upgrade_size']} o")
            pjl_line = ", ".join(bits)
        rows = [
            ("Chemin", fw.get("path")),
            ("Taille", fw.get("size_human") or fw.get("size")),
            ("SHA-256", fw.get("sha256")),
            ("SHA-1", fw.get("sha1")),
            ("MD5 (identification)", fw.get("md5")),
            ("Conteneur / modèle", pjl_line),
            ("Architecture", ", ".join(fw.get("arch_hints") or []) or fw.get("architecture")),
            ("Format / composants magiques", self._counts_summary(fw.get("component_counts"))),
            ("Systèmes de fichiers", ", ".join(
                str(c.get("type")) for c in (fw.get("filesystem_hints") or []) if isinstance(c, dict))),
            ("Services détectés", ", ".join(str(s) for s in services)),
            ("Extraction", self._extraction_summary(fw.get("extraction"))),
            ("Obfuscation / chiffrement", ", ".join(str(o) for o in obfuscation)),
        ]
        extracted = fw.get("extracted") if isinstance(fw.get("extracted"), dict) else {}
        if extracted and extracted.get("files"):
            _extractor_label = "binwalk"
            _ext_obj = fw.get("extraction") if isinstance(fw.get("extraction"), dict) else {}
            if _ext_obj.get("extractor"):
                _extractor_label = str(_ext_obj["extractor"])
            rows += [
                (f"Fichiers extraits ({_extractor_label})", str(extracted.get("files"))),
                ("Modules noyau / pilotes (.ko/.sys)",
                 ", ".join(Path(str(m)).name for m in (extracted.get("kernel_modules") or [])[:5])
                 + (f" … (+{len(extracted.get('kernel_modules') or []) - 5} autres)"
                    if len(extracted.get("kernel_modules") or []) > 5 else "")),
                ("Échantillon de la racine extraite",
                 ", ".join(str(s) for s in (extracted.get("samples") or [])[:6])),
            ]
        fs_sum = ctx.get("firmstrike") or {}
        if fs_sum:
            rows.append((
                "Analyse FIRMSTRIKE",
                f"{fs_sum.get('secrets', 0)} secret(s), "
                f"{fs_sum.get('crypto_patterns', 0)} motif(s) crypto, "
                f"{fs_sum.get('key_material', 0)} matériel(s) de clé, "
                f"{fs_sum.get('endpoints', 0)} endpoint(s), "
                f"{fs_sum.get('components', 0)} composant(s), "
                f"{fs_sum.get('copyleft', 0)} licence(s) copyleft"))
        tools_diag = fw.get("tools_status") if isinstance(fw.get("tools_status"), dict) else {}
        ext_obj = fw.get("extraction") if isinstance(fw.get("extraction"), dict) else {}
        nested = ext_obj.get("nested_archives") if isinstance(ext_obj, dict) else None
        if isinstance(nested, list) and nested:
            rows.append((
                "Archives imbriquées",
                ", ".join(Path(str(n)).name for n in nested[:5])
                + " — extraction non récursive, à analyser séparément",
            ))
        diag_warnings = list(ext_obj.get("warnings") or [])
        if tools_diag and not diag_warnings and tools_diag.get("warnings"):
            diag_warnings = list(tools_diag.get("warnings") or [])
        if tools_diag:
            tools_line = ", ".join(
                f"{k}={'OK' if (tools_diag.get(k) or {}).get('present') else 'absent'}"
                for k in ("binwalk", "sasquatch", "unsquashfs") if k in tools_diag
            )
            if tools_line:
                rows.append(("Outils d'extraction", tools_line))
        noun = ctx.get("target_noun", "firmware")
        lines = [f"## 4. Identité du {noun} et extraction", "",
                 "| Élément | Valeur |", "| --- | --- |"]
        for label, value in rows:
            lines.append(f"| {label} | {_esc(value) if value else '—'} |")

        if diag_warnings:
            lines += ["", "> **Diagnostic environnement :** " + " ; ".join(_text(w, 160) for w in diag_warnings[:4])]
        if components:
            lines += ["", f"**{len(components)} composant(s) ou signature(s) détecté(s).** "
                      "Les composants logiciels exploitables sont repris au §5."]
        if isinstance(entropy, dict) and entropy.get("high_entropy_regions") is not None:
            lines += ["", f"- Régions à forte entropie : **{entropy.get('high_entropy_regions')}** "
                      "(chiffrement ou compression probable)."]
        return "\n".join(lines)

    @staticmethod
    def _counts_summary(counts: Any) -> str:
        if isinstance(counts, dict) and counts:
            return ", ".join(f"{k} ({v})" for k, v in list(counts.items())[:8])
        return ""

    @staticmethod
    def _extraction_summary(extraction: Any) -> str:
        if isinstance(extraction, dict):
            method = extraction.get("method") or "—"
            if extraction.get("rootfs_present") is False:
                return f"{method} — extraction partielle (aucune racine)"
            status = "réussie" if extraction.get("success") else "non réalisée"
            return f"{method} — {status}"
        return str(extraction or "")

    # -- 5 ------------------------------------------------------------------
    def _sbom_section(self, ctx) -> str:
        sbom = ctx["sbom"]
        lines = ["## 5. Inventaire logiciel — SBOM", ""]
        if not sbom:
            extraction = ctx["firmware"].get("extraction") if isinstance(ctx["firmware"].get("extraction"), dict) else {}
            mono = extraction.get("rootfs_present") is False
            msg = ("Aucun composant n'a pu être reconstruit : le firmware ne contient pas "
                   "de système de fichiers racine exploitable (image monolithique), et "
                   "aucun SBOM externe n'a été fourni."
                   if mono else
                   "Aucun composant n'a pu être reconstruit. Le SBOM doit être fourni ou "
                   "complété par une extraction de système de fichiers avant de conclure.")
            lines += [
                msg,
                "",
                "> Statut : **Non évalué**. Un SBOM absent ne signifie pas une absence de "
                "composants : il signifie que l'inventaire n'a pas été établi.",
            ]
            return "\n".join(lines)

        has_rootfs = any(
            str(c.get("source") or "") in (
                "opkg-status", "ipkg-status", "apk-installed", "dpkg-status",
                "rootfs-lib", "elf-soname", "os-release", "kernel-modules-dir", "proc-version",
            )
            for c in sbom
        )
        intro = (
            f"{len(sbom)} composant(s) recensé(s) depuis la racine extraite (gestionnaires de "
            "paquets, bibliothèques ELF) et les bannières du binaire."
            if has_rootfs else
            f"{len(sbom)} composant(s) recensé(s). Les versions issues des bannières du "
            "binaire sont marquées d'une confiance heuristique et doivent être confirmées."
        )
        lines += [
            intro,
            "",
            "| # | Composant | Version | Écosystème | Source | Confiance |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
        for i, comp in enumerate(sbom, 1):
            conf = comp.get("confidence")
            conf_text = f"{float(conf):.2f}" if isinstance(conf, (int, float)) else "—"
            lines.append(
                f"| {i} | {_esc(comp.get('name') or 'inconnu')} | "
                f"{_esc(comp.get('version') or 'inconnue')} | "
                f"{_esc(comp.get('ecosystem') or 'generic')} | "
                f"{_esc(comp.get('source') or '—')} | {conf_text} |"
            )
        lines += [
            "",
            "> Export machine : le rapport peut générer un fichier **CycloneDX 1.5** "
            "(`--sbom`) pour ingestion dans un outil de gestion de vulnérabilités.",
        ]
        return "\n".join(lines)

    # -- 6 ------------------------------------------------------------------
    def _cve_section(self, ctx) -> str:
        cves = ctx["cves"]
        reachable = [c for c in cves if self._reachable(c)]
        lines = ["## 6. Vulnérabilités connues (CVE) et exploitabilité", ""]
        if not cves:
            if ctx["flags"]["cves"]:
                lines += [
                    "Aucune CVE connue n'a été identifiée pour les composants recensés.",
                    "",
                    "> Cette absence est relative à la base et à la date d'analyse. Elle ne "
                    "garantit pas l'absence de vulnérabilité non publiée ou non indexée.",
                ]
            else:
                lines += [
                    "La correspondance CVE n'a pas été exécutée : le SBOM est absent ou "
                    "incomplet. Le volet est marqué **Non évalué**.",
                ]
            return "\n".join(lines)

        lines += [
            f"{len(cves)} CVE identifiée(s), dont **{len(reachable)} exploitable(s)** au sens "
            "de l'exploitabilité et de l'atteignabilité déclarées. Le tri place les plus "
            "dangereuses en premier.",
            "",
        ]
        if ctx.get("cves_source"):
            lines += [
                f"> Source : {ctx['cves_source']}. Corrélation par nom et version du SBOM "
                "(voir §5) ; l'atteignabilité réelle reste à confirmer par l'analyse.",
                "",
            ]
        lines += [
            "| CVE | Composant | Version | Sévérité | CVSS | Exploitabilité | Atteignabilité | Correctif |",
            "| --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
        for cve in cves:
            cvss = cve.get("_cvss")
            lines.append(
                f"| {_esc(cve.get('id') or cve.get('cve_id') or '?')} | "
                f"{_esc(cve.get('component') or cve.get('package') or '—')} | "
                f"{_esc(cve.get('version') or '—')} | {SEV_FR.get(cve['_sev'], cve['_sev'])} | "
                f"{cvss if cvss is not None else '—'} | "
                f"{_EXPLOIT_FR.get(cve['_exploit'], cve['_exploit'])} | "
                f"{_esc(cve.get('reachability') or '—')} | "
                f"{_esc(cve.get('fixed_version') or '—')} |"
            )

        if reachable:
            lines += ["", "### Détail des CVE exploitables", ""]
            for cve in reachable[:20]:
                refs = _references(cve)
                lines += [
                    f"#### {cve.get('id') or cve.get('cve_id') or 'CVE'} — "
                    f"{_short(cve.get('description') or cve.get('name') or 'Vulnérabilité connue', 100)}",
                    "",
                    f"- **Composant :** {cve.get('component') or '—'} "
                    f"{('v' + str(cve.get('version'))) if cve.get('version') else ''}",
                    f"- **Sévérité / CVSS :** {SEV_FR.get(cve['_sev'], cve['_sev'])} "
                    f"({cve.get('_cvss') if cve.get('_cvss') is not None else '—'})",
                    f"- **Exploitabilité :** {_EXPLOIT_FR.get(cve['_exploit'], cve['_exploit'])}",
                    f"- **Atteignabilité :** {cve.get('reachability') or '—'}",
                    f"- **Correctif :** {cve.get('fixed_version') or 'à définir'}",
                    "",
                    str(cve.get("description") or cve.get("name") or "—"),
                ]
                if refs["cwe"] or refs["ref"]:
                    lines += ["", "Références : " + ", ".join(refs["cwe"] + refs["ref"])]
        else:
            lines += ["", "Aucune CVE n'est retenue comme directement exploitable dans le périmètre."]
        return "\n".join(lines)

    # -- 7 ------------------------------------------------------------------
    def _secrets_section(self, ctx) -> str:
        secrets = ctx["secrets"]
        lines = [
            "## 7. Secrets codés en dur",
            "",
            "Les valeurs ne sont jamais reproduites en clair : seule une empreinte SHA-256 "
            "tronquée est publiée, afin de suivre le secret sans le divulguer.",
            "",
        ]
        if not secrets:
            if ctx["flags"]["secrets"]:
                lines.append("Aucun secret codé en dur détecté dans le périmètre analysé.")
            else:
                lines.append("Recherche de secrets **non exécutée** : volet non évalué.")
            return "\n".join(lines)

        lines += ["| Type | Sévérité | Emplacement | Empreinte | Recommandation |",
                  "| --- | --- | --- | --- | --- |"]
        for secret in secrets:
            location = secret.get("file") or secret.get("location") or secret.get("path") or "—"
            if isinstance(location, dict):
                location = location.get("file") or location.get("offset") or "—"
            if location == "—":  # constats du scan firmware : offset dans les preuves
                evidence = secret.get("evidence") if isinstance(secret.get("evidence"), dict) else {}
                location = secret.get("offset") or evidence.get("offset") or "—"
            if secret.get("line"):
                location = f"{location}:L{secret['line']}"
            evidence = secret.get("evidence") if isinstance(secret.get("evidence"), dict) else {}
            fingerprint_src = (secret.get("match") or secret.get("value") or secret.get("secret")
                                or evidence.get("string") or evidence.get("code"))
            lines.append(
                f"| {_esc(secret.get('type') or secret.get('secret_type') or 'Secret')} | "
                f"{SEV_FR.get(_norm_sev(secret.get('severity')), _norm_sev(secret.get('severity')))} | "
                f"{_esc(location)} | `{_fingerprint(fingerprint_src)}` | "
                f"{_esc(secret.get('recommendation') or 'Retirer le secret et utiliser un coffre-fort.', 110)} |"
            )
        lines += ["", "> Tout secret identifié doit être considéré comme compromis et **révoqué**, "
                  "pas seulement supprimé du firmware."]
        return "\n".join(lines)

    # -- 8 ------------------------------------------------------------------
    def _crypto_protections(self, ctx) -> str:
        crypto = ctx["crypto"]
        protections = ctx["protections"]
        lines = ["## 8. Cryptographie faible et protections absentes", "",
                 "### 8.1 Cryptographie", ""]
        if not crypto:
            if ctx["flags"]["crypto"]:
                lines.append("Aucune faiblesse cryptographique détectée.")
            else:
                lines.append("Analyse cryptographique **non exécutée** : volet non évalué.")
        else:
            lines += ["| Type | Sévérité | CWE | Emplacement | Recommandation |",
                      "| --- | --- | --- | --- | --- |"]
            for item in crypto:
                loc = item.get("file") or item.get("location") or "—"
                if isinstance(loc, dict):
                    loc = loc.get("file") or loc.get("offset") or "—"
                if item.get("line"):
                    loc = f"{loc}:L{item['line']}"
                lines.append(
                    f"| {_esc(item.get('type') or item.get('finding_type') or 'Faiblesse')} | "
                    f"{SEV_FR.get(_norm_sev(item.get('severity')), _norm_sev(item.get('severity')))} | "
                    f"{_esc(item.get('cwe') or '—')} | {_esc(loc)} | "
                    f"{_esc(item.get('recommendation') or 'Migrer vers un algorithme à l’état de l’art.', 100)} |"
                )

        lines += ["", "### 8.2 Protections binaires et système", ""]
        if not protections:
            lines += [
                "Protections **non évaluées** : le firmware n'a pas fait l'objet d'un "
                "`checksec` sur un binaire extrait. Ce volet doit être complété.",
            ]
        else:
            lines += ["| Protection | Valeur observée | Attendu | Statut |",
                      "| --- | --- | --- | --- |"]
            for name, expected in _PROTECTIONS_EXPECTED.items():
                value = protections.get(name)
                if value in (None, ""):
                    status = "—"
                else:
                    ok = str(value).strip().lower() in \
                        ("yes", "true", "full", "complet", "enabled", "activé", "active", "actif")
                    status = "OK" if ok else "À corriger"
                lines.append(f"| {name} | {_esc(value) if value else '—'} | {expected} | {status} |")
            for name, value in protections.items():
                if name not in _PROTECTIONS_EXPECTED:
                    lines.append(f"| {_esc(name)} | {_esc(value)} | — | — |")
        return "\n".join(lines)

    # -- 9 ------------------------------------------------------------------
    def _conformity_section(self, conformity, score, verdict) -> str:
        score_txt = score['score'] if score['score'] is not None else '—'
        if score['coverage'] < _MIN_COVERAGE:
            score_head = (f"**Score non publié** — couverture insuffisante "
                          f"({score['evaluated']}/{score['total']} exigences évaluées, "
                          f"{score['coverage']} %). {verdict}.")
        else:
            score_head = (f"**Score de pré-audit : {score_txt} / 100** sur "
                          f"{score['evaluated']} exigence(s) évaluable(s) — {verdict}.")
        lines = [
            "## 9. Conformité CRA / ETSI EN 303 645 / IEC 62443",
            "",
            score_head,
            "",
            "| Statut | Nombre |",
            "| --- | --- |",
        ]
        for status in (_STATUS_CONFORME, _STATUS_PARTIEL, _STATUS_NON_CONFORME,
                       _STATUS_NON_EVALUE, _STATUS_A_VERIFIER):
            lines.append(f"| {status} | {score['counts'].get(status, 0)} |")
        lines += ["", "> Correspondance indicative, non certifiante. Les exigences "
                  "organisationnelles restent à confirmer avec le fabricant.", ""]

        by_standard: Dict[str, List[Dict[str, str]]] = {}
        for req in conformity:
            by_standard.setdefault(req["standard"], []).append(req)

        for standard, items in by_standard.items():
            lines += [f"### {standard}", "",
                      "| Référence | Exigence | Statut | Preuve / observation |",
                      "| --- | --- | --- | --- |"]
            for item in items:
                lines.append(
                    f"| {_esc(item['ref'])} | {_esc(item['name'])} | {item['status']} | "
                    f"{_esc(item['evidence'], 140)} |"
                )
            lines.append("")
        return "\n".join(lines)

    # -- 10 -----------------------------------------------------------------
    def _recommendations(self, ctx, conformity, payload) -> str:
        actions: List[Dict[str, str]] = []
        for cve in ctx["cves"]:
            if self._reachable(cve) and cve["_sev"] in ("CRITICAL", "HIGH"):
                fix = cve.get("fixed_version")
                actions.append({
                    "priority": "P1 — Immédiat",
                    "source": "CVE",
                    "action": f"{cve.get('id') or 'CVE'} — mettre à jour "
                              f"{cve.get('component') or 'le composant'} "
                              f"{('vers ' + str(fix)) if fix else 'vers une version corrigée'}.",
                })
        if _matches(ctx["secrets"], "default", "par défaut", "universel", "admin:admin", "root:root"):
            actions.append({"priority": "P1 — Immédiat", "source": "Secrets",
                            "action": "Supprimer les identifiants par défaut et imposer un secret unique par appareil."})
        elif ctx["secrets"]:
            actions.append({"priority": "P2 — Court terme", "source": "Secrets",
                            "action": "Révoquer les secrets codés en dur et les déplacer vers un stockage protégé."})
        if ctx["crypto"]:
            actions.append({"priority": "P2 — Court terme", "source": "Cryptographie",
                            "action": "Remplacer les algorithmes faibles (MD5/SHA-1/DES/RC4/ECB) par AES-GCM et SHA-256+."})
        missing = self._missing_protections(ctx["protections"])
        if missing:
            actions.append({"priority": "P2 — Court terme", "source": "Protections",
                            "action": "Activer les protections manquantes : " + ", ".join(missing) + "."})
        if _matches(ctx["findings"], "telnet", "gdbserver", "jtag", "uart", "debug server"):
            actions.append({"priority": "P1 — Immédiat", "source": "Surface d'attaque",
                            "action": "Désactiver telnet, gdbserver et les interfaces de debug en production."})
        if _matches(ctx["findings"], "insecure update", "http://", "no verify", "signature"):
            actions.append({"priority": "P1 — Immédiat", "source": "Mises à jour",
                            "action": "Signer les mises à jour et refuser tout canal non authentifié."})

        # Correspondance exigence → source d'action, pour éviter les doublons.
        source_map = {
            "sbom": "SBOM",
            "known_vulns": "CVE", "iec_patch": "CVE",
            "secure_defaults": "Secrets", "etsi_default_pw": "Secrets",
            "access_control": "Secrets", "iec_auth": "Secrets",
            "etsi_sensitive_params": "Secrets",
            "secure_update": "Mises à jour",
            "data_protection": "Cryptographie", "iec_crypto": "Cryptographie",
            "etsi_secure_comms": "Cryptographie",
            "attack_surface": "Surface d'attaque", "etsi_attack_surface": "Surface d'attaque",
            "integrity": "Intégrité", "etsi_integrity": "Intégrité",
            "iec_hardening": "Protections",
            "iec_least_privilege": "Privilèges",
        }
        covered_sources = {a["source"] for a in actions}
        non_evaluated: List[str] = []
        to_verify: List[str] = []
        for item in conformity:
            if item["status"] == _STATUS_NON_CONFORME:
                mapped = source_map.get(item["key"])
                if mapped and mapped in covered_sources:
                    continue
                if mapped:
                    covered_sources.add(mapped)
                actions.append({"priority": "P2 — Court terme",
                                "source": mapped or "Conformité",
                                "action": f"Traiter la non-conformité « {item['name']} » ({item['ref']})."})
            elif item["status"] == _STATUS_A_VERIFIER:
                to_verify.append(item["name"])
            elif item["status"] == _STATUS_NON_EVALUE:
                non_evaluated.append(item["name"])

        if non_evaluated:
            actions.append({"priority": "P3 — Planifié", "source": "Complétude",
                            "action": "Compléter les volets non évalués : " + ", ".join(non_evaluated) + "."})
        if to_verify:
            actions.append({"priority": "P3 — Planifié", "source": "Documentation",
                            "action": "Fournir la preuve documentaire pour : " + ", ".join(to_verify) + "."})

        # Déduplication simple par action.
        seen, unique = set(), []
        for action in actions:
            key = action["action"].lower()
            if key not in seen:
                seen.add(key)
                unique.append(action)
        order = {"P1": 0, "P2": 1, "P3": 2}
        unique.sort(key=lambda a: order.get(a["priority"][:2], 9))

        lines = ["## 10. Recommandations priorisées et plan de correction", ""]
        if not unique:
            lines += ["Aucune action prioritaire : maintenir le durcissement et planifier un retest."]
        else:
            lines += ["| Priorité | Source | Action | Retest |",
                      "| --- | --- | --- | --- |"]
            for action in unique:
                lines.append(f"| {action['priority']} | {_esc(action['source'])} | "
                             f"{_esc(action['action'], 180)} | À planifier |")
        lines += [
            "",
            "### Plan de retest",
            "",
            f"- **Méthode :** {(payload.get('metadata') or {}).get('retest_method')}",
            f"- **Date cible :** {(payload.get('metadata') or {}).get('retest_date') or 'à planifier'}",
            "- **Critère de clôture :** chaque non-conformité repasse à « Conforme » ou "
            "« Partiel accepté » avec preuve, et aucune CVE exploitable ne subsiste.",
            "",
            "> Les priorités P1 doivent être traitées avant toute mise sur le marché ; "
            "P2 avant la revue finale ; P3 peut être planifié.",
        ]
        return "\n".join(lines)

    # -- 11 -----------------------------------------------------------------
    def _limits(self, payload) -> str:
        meta = payload.get("metadata") or {}
        return "\n".join([
            "## 11. Limites et réserves",
            "",
            "- Analyse **statique et hors ligne** : aucune exploitation dynamique n'a été menée.",
            "- Le SBOM reconstruit depuis les bannières est **heuristique** ; il doit être "
            "confirmé par l'extraction du système de fichiers lorsqu'elle est disponible.",
            "- La correspondance CVE dépend de la justesse des versions et de la date de la base.",
            "- L'absence de constat ne garantit pas l'absence de vulnérabilité (faux négatifs).",
            "- Les volets marqués « Non évalué » ou « À vérifier » ne peuvent pas être "
            "présentés comme conformes.",
            "- Ce rapport est un **pré-audit**, pas une certification ni un avis juridique.",
            f"- Réserves particulières : {meta.get('assumptions') or 'aucune'}.",
        ])

    # -- annexes (12 en CRA, 11 en offensif) --------------------------------
    def _annexes(self, ctx, payload, stats, number: int = 12) -> str:
        run_meta = payload.get("report_meta") or {}
        firmware = ctx["firmware"]
        lines = [f"## {number}. Annexes", "", f"### {number}.1 Empreintes et artefacts", ""]
        rows = [
            (ctx.get("target_label", "Firmware"), firmware.get("path") or payload.get("target")),
            ("SHA-256", firmware.get("sha256")),
            ("SHA-1", firmware.get("sha1")),
            ("MD5", firmware.get("md5")),
            ("Taille", firmware.get("size_human") or firmware.get("size")),
        ]
        lines += ["| Élément | Valeur |", "| --- | --- |"]
        for label, value in rows:
            lines.append(f"| {label} | `{_esc(value) if value else '—'}` |")

        lines += ["", f"### {number}.2 Outils et versions", ""]
        tools = sorted({str(f.get("tool")) for f in ctx["findings"] if f.get("tool")})
        versions = run_meta.get("tool_versions") or {}
        tools += [f"{k} {str(v).splitlines()[0][:30]}" for k, v in versions.items()]
        lines.append(", ".join(dict.fromkeys(tools)) if tools else "Non renseigné.")

        lines += ["", f"### {number}.3 Commandes de reproduction", "", "```bash",
                  "# Livrable client : PDF SALOMON (le JSON reste un format interne)",
                  f"r3con report salomon-audit {firmware.get('path') or '<cible.bin>'} "
                  "--offer preaudit --target-type firmware --output rapport.pdf --sbom",
                  "",
                  "# Intrusion autorisée / reverse sur pilote, noyau, protocole, binaire…",
                  "r3con report salomon-audit ./pilote.sys --offer intrusion "
                  "--target-type driver --output rapport.pdf",
                  "",
                  "# Rapport depuis un JSON d'analyse enrichi (SBOM, CVE, secrets, protections)",
                  "r3con report salomon ./analyse.json --metadata ./mission.json --output rapport.pdf",
                  "```"]

        lines += ["", f"### {number}.4 Glossaire", "",
                  "- **SBOM** : inventaire logiciel lisible par machine (CycloneDX, SPDX).",
                  "- **CVE** : vulnérabilité publique identifiée et suivie.",
                  "- **CRA** : Cyber Resilience Act, règlement européen sur la cybersécurité des produits.",
                  "- **ETSI EN 303 645** : exigences de base pour la sécurité de l'Internet des objets grand public.",
                  "- **IEC 62443** : série de normes de cybersécurité des systèmes d'automatisation industrielle.",
                  "- **Exploitabilité / atteignabilité** : probabilité qu'une CVE soit réellement déclenchable.",
                  "- **Retest** : nouvelle analyse après correction pour vérifier la remédiation."]

        lines += ["", f"### {number}.5 Note sur le SBOM", "",
                  "Les composants marqués `binary-strings` proviennent des bannières de version "
                  "présentes dans le firmware. Ils constituent une preuve de premier niveau, "
                  "à confirmer par extraction du système de fichiers pour une conformité CRA "
                  "opposable."]
        return "\n".join(lines)

    # ------------------------------------------------------------------ helpers
    @staticmethod
    def _missing_protections(protections: Dict[str, Any]) -> List[str]:
        if not protections:
            return []
        missing = []
        for name, expected in _PROTECTIONS_EXPECTED.items():
            value = str(protections.get(name, "")).strip().lower()
            if value and value not in ("yes", "true", "full", "complet", "enabled",
                                       "activé", "active", "actif"):
                missing.append(name)
        return missing

    def _top_actions(self, ctx, cves, reachable, missing) -> List[Tuple[str, str]]:
        actions: List[Tuple[str, str]] = []
        high = [c for c in reachable if c["_sev"] in ("CRITICAL", "HIGH")]
        if high:
            actions.append((f"Corriger {len(high)} CVE exploitable(s) — "
                            f"{', '.join(str(c.get('id') or '?') for c in high[:3])}", "P1"))
        if _matches(ctx["secrets"], "default", "par défaut", "universel", "admin:admin"):
            actions.append(("Supprimer les identifiants par défaut", "P1"))
        elif ctx["secrets"]:
            actions.append(("Révoquer les secrets codés en dur", "P2"))
        if _matches(ctx["findings"], "telnet", "gdbserver", "jtag", "uart"):
            actions.append(("Fermer les services de debug (telnet/gdbserver)", "P1"))
        if missing:
            actions.append(("Activer les protections manquantes : " + ", ".join(missing), "P2"))
        if not actions:
            actions.append(("Compléter les volets non évalués et planifier un retest", "P3"))
        return actions[:4]

    # ------------------------------------------------------------------ sorties
    def export_sbom(self, components: List[Dict[str, Any]], target: str,
                    output_path: str) -> Dict[str, Any]:
        """Écrit un SBOM CycloneDX 1.5 reprenant les composants du rapport."""
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            from modules.supply_chain.sbom import build_cyclonedx
            document = build_cyclonedx(components, target)
        except Exception:
            document = {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "version": 1,
                "metadata": {
                    "timestamp": datetime.now(timezone.utc).replace(microsecond=0)
                    .isoformat().replace("+00:00", "Z"),
                    "tools": [{"vendor": "SALOMON", "name": "r3con-salomon-report", "version": "1.0"}],
                    "component": {"type": "firmware", "name": target},
                },
                "components": [
                    {"type": "library", "name": str(c.get("name") or "inconnu"),
                     "version": str(c.get("version") or "inconnue"),
                     "purl": c.get("purl") or ""}
                    for c in components if isinstance(c, dict)
                ],
            }
        # SALOMON analyse un firmware : le composant racine est de type "firmware".
        try:
            document.setdefault("metadata", {}).setdefault("component", {})["type"] = "firmware"
        except (AttributeError, TypeError):
            pass
        path.write_text(json.dumps(document, ensure_ascii=False, indent=2), encoding="utf-8")
        return {"status": "ok", "path": str(path), "components": len(components)}

    def save(
        self,
        findings: Optional[List[Dict[str, Any]]] = None,
        target: str = "Cible non précisée",
        output_path: str = "rapport_salomon.md",
        fmt: str = "md",
        metadata: Optional[Dict[str, Any]] = None,
        observations: Optional[Dict[str, Any]] = None,
        run_meta: Optional[Dict[str, Any]] = None,
        data: Optional[Dict[str, Any]] = None,
        sbom_path: Optional[str] = None,
    ) -> Dict[str, Any]:
        payload = self.build_payload(data, findings, target, metadata, observations, run_meta)
        md, ctx, _score, _verdict, stats = self._render(payload)
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)

        result: Dict[str, Any] = {"status": "ok", "target": payload.get("target"),
                                  "findings": len(ctx["findings"]), "stats": stats}
        if sbom_path:
            result["sbom"] = self.export_sbom(ctx["sbom"], str(payload.get("target") or target), sbom_path)

        if fmt == "md":
            path.write_text(md, encoding="utf-8")
            result.update({"format": "markdown", "path": str(path), "size": len(md)})
            return result

        if fmt == "html":
            html = self._to_html(md, str(payload.get("target") or target))
            path.write_text(html, encoding="utf-8")
            result.update({"format": "html", "path": str(path)})
            return result

        if fmt == "pdf":
            try:
                from weasyprint import HTML  # type: ignore

                import logging as _logging
                _logging.getLogger("weasyprint").setLevel(_logging.ERROR)
                body = self._md_to_html_body(md)
                css = ("@page{margin:20mm 14mm 18mm 14mm;"
                       "@bottom-left{content:'SALOMON, groupe Citadel — Sécurité firmware & conformité CRA';"
                       "font-size:8pt;color:#64748b}"
                       "@bottom-right{content:'Page ' counter(page);font-size:8pt;color:#64748b}}"
                       "body{font-family:Arial,sans-serif;margin:0;color:#16283c;line-height:1.5}"
                       ".salomon-header{background:#0a2239;color:#fff;padding:14px 18px;"
                       "border-bottom:3px solid #b9972f;margin:-20mm -14mm 18px -14mm}"
                       ".salomon-brand{font-size:20pt;font-weight:bold;letter-spacing:3px}"
                       ".salomon-tag{color:#c9a94a;font-size:9pt;letter-spacing:1px;margin-left:12px}"
                       ".salomon-group{float:right;color:#cbd5e1;font-size:9pt;margin-top:8px}"
                       ".salomon-footer{display:none}"
                       ".salomon-cover{background:#0a2239;color:#fff;border-bottom:4px solid #b9972f;"
                       "padding:60px 24px;margin:-20mm -14mm 22px -14mm;page-break-after:always}"
                       ".cover-brand{font-size:38pt;font-weight:bold;letter-spacing:6px}"
                       ".cover-sub{color:#c9a94a;letter-spacing:2px;font-size:11pt;margin-top:8px}"
                       ".cover-target{font-size:16pt;margin-top:30px;color:#e2e8f0;word-break:break-all}"
                       ".cover-note{color:#94a3b8;font-size:9pt;margin-top:16px}"
                       ".toc{background:#f8fafc;border:1px solid #e2e8f0;padding:12px 20px;margin:16px 0}"
                       ".toc ul{margin:4px 0}"
                       "h1{color:#0a2239;border-bottom:3px solid #b9972f;padding-bottom:8px}"
                       "h2{color:#0a2239;border-bottom:2px solid #e2e8f0;padding-bottom:6px;margin-top:32px}"
                       "h3{color:#16405f}"
                       "table{border-collapse:collapse;width:100%;margin:14px 0}"
                       "th,td{border:1px solid #cbd5e1;padding:6px;text-align:left;vertical-align:top}"
                       "th{background:#0a2239;color:#fff}"
                       "pre{background:#0a2239;color:#e2e8f0;padding:10px;border-radius:4px}"
                       "blockquote{border-left:4px solid #b9972f;margin:12px 0;padding:6px 12px;background:#fdf6dd}")
                full = self._html_template(body, str(payload.get("target") or target), css=css)
                HTML(string=full).write_pdf(str(path))
                result.update({"format": "pdf", "path": str(path), "tool": "weasyprint"})
                return result
            except Exception as exc:  # weasyprint/markdown absents ou erreur
                md_path = path.with_suffix(".md")
                md_path.write_text(md, encoding="utf-8")
                result.update({"format": "markdown", "path": str(md_path),
                               "fallback": "markdown", "pdf_error": str(exc)[:300]})
                return result

        raise ValueError(f"format non supporté: {fmt}")

    @staticmethod
    def _fallback_md_to_html(md: str) -> str:
        """Rendu HTML minimal sans paquet ``markdown`` (sommaire ``.toc`` inclus)."""
        import html as _html_module
        import re as _re

        def inline(text: str) -> str:
            out = _html_module.escape(text)
            out = _re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", out)
            return _re.sub(r"`([^`]+)`", r"<code>\1</code>", out)

        def slug(text: str) -> str:
            ascii_text = _re.sub(r"[`*_]", "", text).strip().lower()
            ascii_text = _re.sub(r"[^\w\s-]", "", ascii_text)
            return _re.sub(r"\s+", "-", ascii_text) or "section"

        def cells(row: str) -> List[str]:
            return [c.strip() for c in row.strip().strip("|").split("|")]

        out: List[str] = []
        toc: List[Tuple[str, str]] = []
        lines = md.splitlines()
        i = 0
        while i < len(lines):
            stripped = lines[i].strip()
            if stripped.startswith("```"):
                code: List[str] = []
                i += 1
                while i < len(lines) and not lines[i].strip().startswith("```"):
                    code.append(lines[i])
                    i += 1
                out.append("<pre><code>" + _html_module.escape("\n".join(code))
                           + "</code></pre>")
                i += 1
                continue
            heading = _re.match(r"^(#{1,4})\s+(.*)$", stripped)
            if heading:
                level = len(heading.group(1))
                title = heading.group(2).strip()
                sid = slug(title)
                if level == 2:
                    toc.append((sid, title))
                out.append(f'<h{level} id="{_html_module.escape(sid)}">'
                           f'{inline(title)}</h{level}>')
                i += 1
                continue
            if (stripped.startswith("|") and i + 1 < len(lines)
                    and _re.match(r"^\s*\|?\s*:?-{3,}", lines[i + 1])):
                header = cells(stripped)
                i += 2
                rows = []
                while i < len(lines) and lines[i].strip().startswith("|"):
                    rows.append(cells(lines[i]))
                    i += 1
                table = ["<table><thead><tr>"]
                table += [f"<th>{inline(c)}</th>" for c in header]
                table.append("</tr></thead><tbody>")
                for row in rows:
                    table.append("<tr>" + "".join(f"<td>{inline(c)}</td>" for c in row)
                                 + "</tr>")
                table.append("</tbody></table>")
                out.append("".join(table))
                continue
            if stripped.startswith("> "):
                quote = []
                while i < len(lines) and lines[i].strip().startswith("> "):
                    quote.append(lines[i].strip()[2:])
                    i += 1
                out.append("<blockquote><p>" + inline(" ".join(quote)) + "</p></blockquote>")
                continue
            if _re.match(r"^[-*]\s+", stripped):
                items = []
                while i < len(lines) and _re.match(r"^[-*]\s+", lines[i].strip()):
                    items.append("<li>" + inline(lines[i].strip()[2:]) + "</li>")
                    i += 1
                out.append("<ul>" + "".join(items) + "</ul>")
                continue
            if not stripped:
                i += 1
                continue
            para = [stripped]
            i += 1
            while (i < len(lines) and lines[i].strip()
                   and not _re.match(r"^(#{1,4}\s|[-*]\s|>\s|```|\|)", lines[i].strip())):
                para.append(lines[i].strip())
                i += 1
            out.append("<p>" + "<br>".join(inline(p) for p in para) + "</p>")

        if toc:
            entries = "".join(
                f'<li><a href="#{_html_module.escape(sid)}">{inline(title)}</a></li>'
                for sid, title in toc)
            toc_html = f'<div class="toc"><strong>Sommaire</strong><ul>{entries}</ul></div>'
            out.insert(1 if out and out[0].startswith("<h1") else 0, toc_html)
        return "\n".join(out)

    @staticmethod
    def _md_to_html_body(md: str) -> str:
        """Markdown → HTML avec sommaire automatique ([TOC] avant la première section)."""
        marked = md
        idx = md.find("\n## ")
        if idx >= 0:
            marked = md[:idx] + "\n\n[TOC]\n" + md[idx:]
        try:
            import markdown  # type: ignore
        except ImportError:
            return SalomonReportGenerator._fallback_md_to_html(md)
        try:
            return markdown.markdown(marked, extensions=["tables", "fenced_code", "toc"])
        except Exception:
            return markdown.markdown(md, extensions=["tables", "fenced_code"])

    def save_watch_delta(self, delta: Dict[str, Any], output_path: str,
                         fmt: str = "md") -> Dict[str, Any]:
        """Rapport court de surveillance continue : nouvelles CVE depuis la baseline."""
        def _row(cve: Dict[str, Any]) -> str:
            return (f"| {_esc(cve.get('id') or '?')} | {_esc(cve.get('component') or '—')} | "
                    f"{_esc(cve.get('version') or '—')} | "
                    f"{SEV_FR.get(_norm_sev(cve.get('severity')), _norm_sev(cve.get('severity')))} | "
                    f"{cve.get('cvss') if cve.get('cvss') is not None else '—'} | "
                    f"{_esc(cve.get('fixed_version') or '—')} |")

        new_cves = [c for c in (delta.get("new_cves") or []) if isinstance(c, dict)]
        resolved = [c for c in (delta.get("resolved_cves") or []) if isinstance(c, dict)]
        lines = [
            "# Surveillance continue SALOMON — delta CVE",
            "",
            f"**Firmware surveillé :** {delta.get('name') or '—'}  ",
            f"**Cible baseline :** `{delta.get('target') or '—'}`  ",
            f"**Enregistré le :** {delta.get('baseline_recorded_utc') or '—'}  ",
            f"**Comparaison le :** {delta.get('checked_utc') or '—'}  ",
            "",
            "## Résumé",
            "",
            "| Indicateur | Valeur |",
            "| --- | --- |",
            f"| Composants surveillés | {delta.get('components', 0)} |",
            f"| CVE à l'enregistrement | {delta.get('previous_cves', 0)} |",
            f"| CVE à l'index courant | {delta.get('current_cves', 0)} |",
            f"| **Nouvelles CVE** | **{len(new_cves)}** |",
            f"| CVE résolues (correctifs publiés) | {len(resolved)} |",
            f"| CVE inchangées | {delta.get('unchanged_cves', 0)} |",
            "",
            "> Méthode : le SBOM figé à l'enregistrement est recroisé avec l'index CVE "
            "local courant (top 25 par composant). Une CVE « nouvelle » est une "
            "correspondance nouvelle de l'index, pas une preuve d'atteignabilité.",
            "",
            "## Nouvelles CVE",
            "",
        ]
        if new_cves:
            lines += ["| CVE | Composant | Version | Sévérité | CVSS | Correctif |",
                      "| --- | --- | --- | --- | --- | --- |"]
            lines += [_row(c) for c in new_cves]
        else:
            lines.append("Aucune nouvelle CVE depuis l'enregistrement, à index courant égal.")
        lines += ["", "## CVE résolues", ""]
        if resolved:
            lines += ["| CVE | Composant | Version | Sévérité | CVSS | Correctif |",
                      "| --- | --- | --- | --- | --- | --- |"]
            lines += [_row(c) for c in resolved]
        else:
            lines.append("Aucune CVE résolue détectée depuis l'enregistrement.")
        lines += ["", "---",
                  "*SALOMON, groupe Citadel — surveillance continue de firmware (pré-audit, hors ligne).*"]
        md = "\n".join(lines) + "\n"

        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        if fmt == "md":
            path.write_text(md, encoding="utf-8")
            return {"status": "ok", "format": "markdown", "path": str(path),
                    "new_cves": len(new_cves)}
        if fmt == "html":
            path.write_text(self._to_html(md, str(delta.get("name") or "surveillance")),
                            encoding="utf-8")
            return {"status": "ok", "format": "html", "path": str(path),
                    "new_cves": len(new_cves)}
        if fmt == "pdf":
            try:
                import logging as _logging

                from weasyprint import HTML  # type: ignore

                _logging.getLogger("weasyprint").setLevel(_logging.ERROR)
                body = self._md_to_html_body(md)
                full = self._html_template(
                    body, str(delta.get("name") or "surveillance"),
                    css=("body{font-family:Arial,sans-serif;color:#16283c;line-height:1.5}"
                         ".salomon-header{display:none}"
                         "h1{color:#0a2239;border-bottom:3px solid #b9972f}"
                         "table{border-collapse:collapse;width:100%}"
                         "th,td{border:1px solid #cbd5e1;padding:6px;text-align:left}"
                         "th{background:#0a2239;color:#fff}"))
                HTML(string=full).write_pdf(str(path))
                return {"status": "ok", "format": "pdf", "path": str(path),
                        "new_cves": len(new_cves)}
            except Exception as exc:
                md_path = path.with_suffix(".md")
                md_path.write_text(md, encoding="utf-8")
                return {"status": "ok", "format": "markdown", "path": str(md_path),
                        "fallback": "markdown", "pdf_error": str(exc)[:300],
                        "new_cves": len(new_cves)}
        raise ValueError(f"format non supporté: {fmt}")

    def _to_html(self, md: str, target: str) -> str:
        try:
            body = self._md_to_html_body(md)
        except Exception:
            body = "<pre>" + md.replace("&", "&amp;").replace("<", "&lt;") + "</pre>"
        css = ("body{font-family:-apple-system,Segoe UI,sans-serif;max-width:1000px;"
               "margin:0 auto;padding:0 20px 40px;background:#fff;color:#16283c;line-height:1.55}"
               ".salomon-header{background:#0a2239;color:#fff;padding:16px 20px;"
               "border-bottom:3px solid #b9972f;margin:0 -20px 28px}"
               ".salomon-brand{font-size:22px;font-weight:bold;letter-spacing:3px}"
               ".salomon-tag{color:#c9a94a;font-size:11px;letter-spacing:1px;margin-left:12px}"
               ".salomon-group{float:right;color:#cbd5e1;font-size:12px;margin-top:8px}"
               ".salomon-footer{border-top:1px solid #e2e8f0;color:#64748b;font-size:12px;"
               "padding-top:10px;margin-top:36px}"
               ".salomon-cover{background:#0a2239;color:#fff;border-bottom:4px solid #b9972f;"
               "padding:44px 28px;margin:0 -20px 30px}"
               ".cover-brand{font-size:44px;font-weight:bold;letter-spacing:6px}"
               ".cover-sub{color:#c9a94a;letter-spacing:2px;font-size:13px;margin-top:6px}"
               ".cover-target{font-size:20px;margin-top:24px;color:#e2e8f0;word-break:break-all}"
               ".cover-note{color:#94a3b8;font-size:12px;margin-top:14px}"
               ".toc{background:#f8fafc;border:1px solid #e2e8f0;padding:14px 24px;margin:18px 0}"
               ".toc ul{margin:4px 0}"
               "h1{color:#0a2239;border-bottom:3px solid #b9972f;padding-bottom:8px}"
               "h2{color:#0a2239;border-bottom:2px solid #e2e8f0;padding-bottom:6px;margin-top:34px}"
               "h3{color:#16405f}"
               "table{border-collapse:collapse;width:100%;margin:16px 0}"
               "th,td{border:1px solid #e2e8f0;padding:8px;text-align:left;vertical-align:top}"
               "th{background:#0a2239;color:#fff}"
               "pre{background:#0a2239;color:#e2e8f0;padding:14px;border-radius:6px;overflow-x:auto}"
               "code{background:#f1f5f9;padding:2px 5px;border-radius:3px}"
               "blockquote{border-left:4px solid #b9972f;margin:14px 0;padding:8px 14px;background:#fdf6dd}")
        return self._html_template(body, target, css=css)

    @staticmethod
    def _html_template(body: str, target: str, css: str = "") -> str:
        import html as _html_module

        title = _html_module.escape(str(target))
        return (
            "<!DOCTYPE html><html lang='fr'><head><meta charset='utf-8'>"
            "<meta name='author' content='SALOMON — Groupe Citadel'>"
            "<meta name='description' content='Rapport SALOMON de conformité firmware "
            "(pré-audit CRA, analyse locale hors ligne)'>"
            "<meta name='keywords' content='SALOMON,Citadel,CRA,firmware,SBOM,CVE'>"
            f"<title>Rapport SALOMON — {title}</title><style>{css}</style></head>"
            "<body>"
            "<header class='salomon-header'>"
            "<span class='salomon-brand'>SALOMON</span>"
            "<span class='salomon-tag'>SÉCURITÉ FIRMWARE &amp; CONFORMITÉ CRA</span>"
            "<span class='salomon-group'>Groupe Citadel</span>"
            "</header>"
            "<section class='salomon-cover'>"
            "<div class='cover-brand'>SALOMON</div>"
            "<div class='cover-sub'>SÉCURITÉ FIRMWARE &amp; CONFORMITÉ CRA</div>"
            f"<div class='cover-target'>{title}</div>"
            "<div class='cover-note'>Groupe Citadel — Rapport de conformité "
            "(pré-audit technique, analyse locale hors ligne)</div>"
            "</section>"
            f"{body}"
            "<footer class='salomon-footer'>SALOMON, groupe Citadel — "
            "Rapport de conformité firmware (pré-audit, hors ligne).</footer>"
            "</body></html>"
        )
