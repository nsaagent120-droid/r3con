"""Passerelle r3con ↔ FIRMSTRIKE (analyse, plan d'attaque, remédiation).

FIRMSTRIKE (amont Apache-2.0, https://github.com/nsaagent120-droid/FIRMWARELAB)
est vendu dans ``modules/firmstrike``. Cette passerelle est le **seul** point
d'entrée utilisé par la CLI et par le rapport SALOMON : elle convertit les
constats r3con au format ``FindingDraft`` de FIRMSTRIKE, borne chaque appel et
n'invente jamais de résultat — un outil absent dégrade, il ne simule pas.

Aucune action offensive n'est exécutée ici : ``m12_attack_planning`` ne fait
que **planifier** des étapes (jamais d'envoi réseau, jamais de payload actif).
"""

from __future__ import annotations

import dataclasses
import datetime as dt
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from modules.firmstrike.core import audit as fs_audit
from modules.firmstrike.core.errors import FirmstrikeError
from modules.firmstrike.core.findings import FindingDraft
from modules.firmstrike import m12_attack_planning as m12
from modules.firmstrike.m9_reporting import (
    etsi_mapper,
    iec62443_mapper,
    licenses_report,
    sarif as fs_sarif,
    stix_export,
)

_SUPPORTED = True

# ───────────────────────────── mapping des constats ─────────────────────────────

#: Mots-clés → type de maillon de chaîne d'exploitation (deterministe, ordonné).
_KIND_RULES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("rce", ("command injection", "injection de commande", "rce", "remote code",
             "os.execute", "system(", "eval(", "shellshock", "code execution")),
    ("auth_bypass", ("auth bypass", "contournement", "authentication bypass",
                     "no authentication", "sans authentification", "bypass")),
    ("secret", ("secret", "credential", "identifiant", "password", "mot de passe",
                "private key", "clé privée", "api key", "token", "psk")),
    ("exposed_service", ("telnet", "ftp", "ssh", "http", "https", "upnp", "snmp",
                         "service", "port ", "backdoor", "debug interface",
                         "interface d'administration")),
    ("weak_config", ("config", "permission", "chmod", "debug", "hardening",
                     "durcissement", "tls", "ssl", "cipher", "chiffrement")),
)

_SEV_MAP = {
    "critical": "critical", "critique": "critical", "crit": "critical",
    "high": "high", "élevé": "high", "eleve": "high", "important": "high",
    "medium": "medium", "moyen": "medium", "modéré": "medium", "modere": "medium",
    "low": "low", "faible": "low", "minor": "low",
    "info": "info", "informational": "info", "information": "info", "note": "info",
}


def normalize_severity(value: Any) -> str:
    """Ramène une sévérité hétérogène (``CRITICAL``, ``Élevé``…) au vocabulaire FIRMSTRIKE."""
    text = str(value or "").strip().lower()
    if text in _SEV_MAP:
        return _SEV_MAP[text]
    for key, severity in _SEV_MAP.items():
        if key and key in text:
            return severity
    return "info"


def normalize_kind(*parts: Any) -> str:
    """Déduit le type de maillon (secret/weak_config/…) à partir du texte du constat."""
    blob = " ".join(str(p or "") for p in parts).lower()
    for kind, needles in _KIND_RULES:
        if any(needle in blob for needle in needles):
            return kind
    return "vuln"


def _cwe_of(value: Any) -> Optional[str]:
    match = re.search(r"CWE[-_ ]?(\d+)", str(value or ""), re.IGNORECASE)
    return f"CWE-{match.group(1)}" if match else None


def findings_from_payload(
    payload: Dict[str, Any], *, module: str = "r3con"
) -> List[FindingDraft]:
    """Convertit les constats d'un payload r3con/SALOMON en ``FindingDraft``.

    Les doublons (même type + même description) sont fusionnés : la chaîne
    d'exploitation ne doit pas compter deux fois le même maillon.
    """
    raw = payload.get("findings") or []
    if not isinstance(raw, list):
        return []
    drafts: List[FindingDraft] = []
    seen: set[tuple[str, str]] = set()
    for item in raw:
        if not isinstance(item, dict):
            continue
        title = str(item.get("title") or item.get("type") or "Constat").strip()
        description = str(item.get("description") or "").strip()
        location = item.get("location") if isinstance(item.get("location"), dict) else {}
        evidence = item.get("evidence") if isinstance(item.get("evidence"), dict) else {}
        evidence_path = (
            item.get("file")
            or location.get("file")
            or evidence.get("file")
        )
        kind = str(item.get("kind") or "").strip() or normalize_kind(
            title, description, item.get("tool"))
        key = (kind, title)
        if key in seen:
            continue
        seen.add(key)
        details = {
            "source": module,
            "tool": item.get("tool"),
            "recommendation": item.get("recommendation"),
            "offset": item.get("offset"),
        }
        details = {k: v for k, v in details.items() if v not in (None, "")}
        try:
            draft = FindingDraft(
                title=title,
                kind=kind,
                severity=normalize_severity(item.get("severity")),
                module=module,
                description=description,
                details=details,
                cwe=_cwe_of(item.get("cwe") or title),
                evidence_path=str(evidence_path) if evidence_path else None,
            )
        except ValueError:
            continue
        drafts.append(draft)
    return drafts


_SECRET_ASSIGN_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|apikey|credential|credentials|"
    r"private[_-]?key|access[_-]?key|psk)\b\s*[:=]\s*(['\"]?)([^\s'\",;]{3,})\2"
)
_AWS_KEY_RE = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{5,}\b")
_URL_CRED_RE = re.compile(r"\b(https?://[A-Za-z0-9_.\-]+:)([^@\s/]{3,})@")
_PEM_RE = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
    re.DOTALL,
)


def redact_text(value: Any) -> str:
    """Masque un secret dans une chaîne destinée au rapport.

    Aucune valeur sensible ne doit sortir de ``scan_image``/``scan_root`` par
    un autre chemin que l'empreinte : les chaînes brutes (triage, notes,
    endpoints) passent toutes par cette fonction.
    """
    text = str(value)
    text = _PEM_RE.sub("-----BEGIN PRIVATE KEY-----<REDACTED>", text)
    text = _URL_CRED_RE.sub(r"\1<REDACTED>@", text)
    text = _AWS_KEY_RE.sub("<REDACTED:aws_access_key>", text)
    text = _JWT_RE.sub("<REDACTED:jwt>", text)
    text = _SECRET_ASSIGN_RE.sub(
        lambda m: f"{m.group(1)}=<REDACTED>", text
    )
    return text


def _redact_all(values: Iterable[Any]) -> List[str]:
    return [redact_text(value) for value in values]


# ───────────────────────────── chaîne & plan ─────────────────────────────

def chain_from_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Chaîne d'exploitation ordonnée (maillons + blocages honnêtes)."""
    drafts = findings_from_payload(payload)
    chain = m12.build_chain([(f"{f.module}:{f.title}", f.kind) for f in drafts])
    data = chain.as_dict()
    # rattache le constat lisible à chaque maillon
    by_id = {f"{f.module}:{f.title}": f for f in drafts}
    for step in data.get("steps", []):
        draft = by_id.get(str(step.get("finding_id")))
        if draft is not None:
            step["title"] = draft.title
            step["severity"] = draft.severity
    # Les blocages sont des identifiants internes : le rapport affiche le
    # libellé du constat, jamais « r3con:<titre> ».
    data["blockers"] = [
        (by_id[blocker].title if blocker in by_id else str(blocker))
        for blocker in (data.get("blockers") or [])
    ]
    return data


def plan_from_payload(
    payload: Dict[str, Any],
    *,
    target: str = "",
    firmware: str = "",
) -> Dict[str, Any]:
    """Plan d'attaque **par étapes** (jamais exécuté), policy-mappé."""
    drafts = findings_from_payload(payload)
    if not firmware:
        firmware = str(
            payload.get("target")
            or (payload.get("metadata") or {}).get("target")
            or ""
        )
    plan = m12.plan_attack(
        target or "cible",
        firmware,
        findings=[f.title for f in drafts],
        kinds=[f.kind for f in drafts],
    )
    return plan.as_dict()


# ───────────────────────────── exports & conformité ─────────────────────────────

def stix_bundle(payload: Dict[str, Any], *, scan_id: str = "") -> Dict[str, Any]:
    """Bundle STIX 2.1 des constats (partage CTI / CERT)."""
    drafts = findings_from_payload(payload)
    return stix_export.build_bundle(
        drafts, scan_id=scan_id or dt.datetime.now(dt.UTC).strftime("%Y%m%dT%H%M%SZ")
    )


def sarif_log(payload: Dict[str, Any], *, firmware: str = "") -> Dict[str, Any]:
    """Log SARIF 2.1.0 (intégration CI/CD)."""
    drafts = findings_from_payload(payload)
    return fs_sarif.build_sarif(drafts, firmware=firmware or "inconnu")


def compliance_matrices(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Matrices ETSI EN 303 645 et IEC 62443 dérivées des mêmes constats."""
    drafts = findings_from_payload(payload)
    etsi = etsi_mapper.build_matrix(drafts)
    iec = iec62443_mapper.build_iec_matrix(drafts)
    return {
        "etsi_en_303_645": {
            "profile": etsi.profile,
            "results": [
                {"provision": r.provision, "title": r.title, "status": r.status,
                 "findings": list(r.findings)}
                for r in etsi.results
            ],
        },
        "iec_62443": [dataclasses.asdict(r) for r in iec],
    }


# ───────────────────────────── remédiation ─────────────────────────────

def remediation_plan(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Stratégie de remédiation par constat + checklist OTA (sans exécution)."""
    from modules.firmstrike.m11_remediation import (
        ota_checklist,
        strategy_selector,
    )

    drafts = findings_from_payload(payload)
    items: List[Dict[str, Any]] = []
    for index, draft in enumerate(drafts[:60], start=1):
        strategy = strategy_selector.select_strategy(
            kind=draft.kind, title=draft.title,
            severity=draft.severity, description=draft.description,
        )
        items.append({
            "finding": f"R3C-{index:03d}",
            "title": draft.title,
            "severity": draft.severity,
            "strategy": strategy.strategy,
            "generators": list(strategy.generators),
            "rationale": strategy.rationale,
            "risk": strategy.risk,
        })
    checklist = ota_checklist.build_checklist("MISSION", components=[
        str(c.get("name")) for c in (payload.get("sbom") or {}).get("components", [])[:8]
        if isinstance(c, dict) and c.get("name")
    ])
    return {"strategies": items, "ota_checklist": checklist.document}


def write_poc_pack(payload: Dict[str, Any], out_dir: Path, *, limit: int = 10) -> Dict[str, Any]:
    """Écrit des PoC **inertes et filigranés** (preuve d'exécution bénigne)."""
    from modules.firmstrike.m10_validation import poc_templates

    out_dir.mkdir(parents=True, exist_ok=True)
    written: List[str] = []
    for index, _draft in enumerate(findings_from_payload(payload)[:limit], start=1):
        finding_id = f"R3C-{index:03d}"
        for path in poc_templates.build_all(finding_id, out_dir):
            written.append(str(path))
    return {"written": written, "count": len(written), "watermarked": True}


def raw_findings(scan: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Convertit un résultat ``scan_root``/``scan_image`` en constats r3con.

    Les valeurs secrètes ne sont jamais recopiées : seules les empreintes et
    les emplacements le sont. Les volumes sont bornés pour rester lisibles.
    """
    findings: List[Dict[str, Any]] = []
    root = scan.get("source_root") or scan.get("root") or scan.get("target")
    for hit in scan.get("secrets", [])[:30]:
        findings.append({
            "severity": str(hit.get("severity") or "HIGH").upper(),
            "type": f"Secret détecté ({hit.get('pattern')})",
            "description": "Matériel sensible en clair dans l'image (valeur masquée).",
            "location": {"file": _display_path(hit.get("source"), root)},
            "evidence": {"fingerprint": hit.get("fingerprint"), "cwe": hit.get("cwe")},
            "recommendation": "Révoquer, puis déplacer vers un stockage protégé.",
            "tool": "firmstrike-secrets",
        })
    _weak = {"low", "medium", "high", "critical"}
    for hit in scan.get("crypto_patterns", {}).get("hits", [])[:20]:
        severity = str(hit.get("severity") or "low").lower()
        if severity not in _weak:
            # Constantes AES/SHA-256, conteneurs PGP/age… : observations, pas
            # des faiblesses. Les afficher comme « crypto faible » serait faux.
            continue
        findings.append({
            "severity": severity.upper(),
            "type": f"Motif cryptographique faible ({hit.get('pattern')})",
            "description": str(hit.get("description")
                               or "Motif cryptographique obsolète à confirmer."),
            "location": {"file": _display_path(hit.get("source"), root)},
            "evidence": {"pattern": hit.get("pattern"), "offset": hit.get("offset")},
            "recommendation": "Migrer vers des primitives modernes (AES-GCM, SHA-256+).",
            "tool": "firmstrike-crypto",
        })
    for item in scan.get("key_material", [])[:20]:
        findings.append({
            "severity": "HIGH",
            "type": f"Matériel de clé exposé ({item.get('kind')})",
            "description": "Clé ou magasin de clés présent dans l'image (empreinte seule).",
            "location": {"file": _display_path(item.get("path"), root)},
            "evidence": {"fingerprint": item.get("fingerprint")},
            "recommendation": "Retirer la clé de l'image et la régénérer.",
            "tool": "firmstrike-kms",
        })
    licenses = scan.get("licenses") or {}
    for hit in (licenses.get("hits") or [])[:10]:
        if not any(tag in str(hit.get("spdx", "")) for tag in ("GPL", "LGPL", "AGPL", "MPL", "EPL")):
            continue
        findings.append({
            "severity": "INFO",
            "type": f"Composant sous licence {hit.get('spdx')}",
            "description": "Obligation de redistribution du source à vérifier (conformité CRA).",
            "location": {"file": _display_path(hit.get("path"), root)},
            "evidence": {"spdx": hit.get("spdx")},
            "recommendation": "Publier l'offre de source correspondante.",
            "tool": "firmstrike-licenses",
        })
    return findings


def scan_summary(scan: Dict[str, Any]) -> Dict[str, Any]:
    """Résumé compact et sérialisable d'un scan FIRMSTRIKE (pour le rapport)."""
    licenses = scan.get("licenses") or {}
    return {
        "secrets": len(scan.get("secrets") or []),
        "crypto_patterns": len((scan.get("crypto_patterns") or {}).get("hits") or []),
        "endpoints": len(scan.get("endpoints") or []),
        "key_material": len(scan.get("key_material") or []),
        "containers": len(scan.get("containers") or []),
        "components": len(scan.get("components") or []),
        "licenses": len(licenses.get("hits") or []),
        "copyleft": licenses.get("copyleft", 0),
    }


def _display_path(value: Any, root: Any) -> str:
    """Chemin affichable dans un livrable : relatif à la racine analysée.

    Les chemins absolus d'un répertoire temporaire ne doivent jamais apparaître
    dans un rapport client.
    """
    if not value:
        return "—"
    text = str(value)
    if not Path(text).is_absolute():
        return text
    if root:
        try:
            return str(Path(text).relative_to(Path(str(root))))
        except ValueError:
            pass
    return Path(text).name


def _dedupe_by_fingerprint(items: List[Dict[str, Any]], *, keys: tuple[str, ...]) -> List[Dict[str, Any]]:
    """Déduplique des constats par empreinte (un secret vu N fois = 1 constat)."""
    seen: set[tuple[str, ...]] = set()
    unique: List[Dict[str, Any]] = []
    for item in items:
        signature = tuple(str(item.get(key) or "") for key in keys)
        if signature in seen:
            continue
        seen.add(signature)
        unique.append(item)
    return unique


# ───────────────────────────── analyse directe ─────────────────────────────

def scan_image(
    path: Path | str,
    *,
    out_dir: Path | str | None = None,
    max_secret_bytes: int = 4_000_000,
) -> Dict[str, Any]:
    """Triage + secrets + crypto + endpoints + composants CVE + licences.

    Analyse **locale et hors ligne**. ``out_dir`` (optionnel) reçoit
    l'extraction ; sinon rien n'est écrit sur le disque.
    """
    from modules.firmstrike.m2_static import cve_scan, secrets, triage
    from modules.firmstrike.m3_reverse import (
        crypto_patterns,
        endpoint_extract,
    )
    from modules.firmstrike.m6_crypto import container_classify, kms_extract

    target = Path(path).expanduser()
    if not target.is_file():
        raise FirmstrikeError(f"cible introuvable : {target}")

    report = triage.triage(target)
    result: Dict[str, Any] = {
        "target": str(target),
        "source_root": str(target.parent),
        "sha256": report.sha256,
        "size": report.size,
        "kind": report.kind,
        "entropy": round(report.entropy, 3),
        "high_entropy_blocks": sum(1 for b in report.entropy_blocks if b >= 7.0),
        "strings": _redact_all(report.strings[:80]),
        "notes": _redact_all(report.notes),
    }

    secret_hits = secrets.scan(target, enrich=False)
    result["secrets"] = _dedupe_by_fingerprint(
        [
            {
                "pattern": hit.pattern,
                "severity": hit.severity,
                "cwe": hit.cwe,
                "source": _display_path(hit.source, target.parent),
                "line": hit.line,
                "fingerprint": hit.value_fingerprint,
            }
            for hit in secret_hits[:60]
        ],
        keys=("fingerprint",),
    )

    crypto_rep = crypto_patterns.scan_file(target, max_bytes=max_secret_bytes)
    result["crypto_patterns"] = {
        "source": crypto_rep.source,
        "patterns": list(crypto_rep.patterns)[:20],
        "hits": [hit.as_dict() for hit in crypto_rep.hits[:40]],
    }

    endpoints = endpoint_extract.scan_bytes(target.read_bytes()[:max_secret_bytes], str(target))
    result["endpoints"] = _dedupe_by_fingerprint(
        [
            {"value": redact_text(e.value), "kind": e.kind, "port": e.port,
             "source": _display_path(e.source, target.parent)}
            for e in (endpoints.endpoints or [])[:40]
        ],
        keys=("kind", "value"),
    )

    classification = container_classify.classify_file(target)
    result["container"] = {
        "primary": classification.primary,
        "entropy": round(classification.entropy, 3),
        "containers": [c.as_dict() for c in classification.containers[:10]],
    }

    kms = kms_extract.scan_file(target)
    result["key_material"] = _dedupe_by_fingerprint(
        [
            {"kind": item.kind, "fingerprint": item.fingerprint, "path": item.path,
             "note": item.note}
            for item in (kms or [])[:20]
        ],
        keys=("kind", "fingerprint"),
    )

    if out_dir is not None:
        from modules.firmstrike.m2_static import extract as fs_extract

        extraction = fs_extract.extract(target, Path(out_dir))
        result["extraction"] = {
            "method": extraction.method,
            "files": len(extraction.files),
            "warnings": list(extraction.warnings)[:10],
        }
        if extraction.files:
            scan_root = Path(out_dir)
            inventory = cve_scan.scan(scan_root)
            result["components"] = [
                {"name": c.name, "version": c.version, "source": c.source}
                for c in inventory.components[:200]
            ]
            result["components_status"] = inventory.status
            licences = licenses_report.scan_licenses(scan_root, components=inventory.components)
            result["licenses"] = {
                "hits": [dataclasses.asdict(h) for h in licences.hits[:40]],
                "copyleft": len(licences.copyleft_hits),
                "unknown_files": len(licences.unknown_license_files),
            }

    return result


def scan_root(
    root: Path | str,
    *,
    max_files: int = 2000,
    find_cves: bool = False,
) -> Dict[str, Any]:
    """Analyse FIRMSTRIKE d'une racine **déjà extraite** (unblob/binwalk).

    C'est le mode d'intégration principal : r3con extrait (unblob), puis
    FIRMSTRIKE analyse la racine (secrets, crypto, endpoints, conteneurs,
    matériel de clé, licences, composants). Aucun accès réseau.
    """
    from modules.firmstrike.m2_static import cve_scan, secrets
    from modules.firmstrike.m3_reverse import crypto_patterns, endpoint_extract
    from modules.firmstrike.m6_crypto import container_classify, kms_extract
    from modules.firmstrike.m9_reporting import licenses_report

    base = Path(root).expanduser()
    if not base.is_dir():
        raise FirmstrikeError(f"racine introuvable : {base}")

    secret_hits = secrets.scan_tree(base, max_files=max_files)
    crypto_reports = crypto_patterns.scan_tree(base, max_files=min(max_files, 500))
    endpoints = endpoint_extract.scan_tree(base, max_files=min(max_files, 300))
    containers = container_classify.classify_tree(base, max_files=min(max_files, 300))
    kms = kms_extract.scan_tree(base, include_hardcoded=True)
    inventory = cve_scan.scan(base)
    licences = licenses_report.scan_licenses(base, components=inventory.components)

    crypto_hits = [
        {**hit.as_dict(), "source": report.source}
        for report in crypto_reports
        for hit in report.hits[:10]
    ]

    result: Dict[str, Any] = {
        "root": str(base),
        "source_root": str(base),
        "secrets": _dedupe_by_fingerprint(
            [
                {
                    "pattern": hit.pattern,
                    "severity": hit.severity,
                    "cwe": hit.cwe,
                    "source": hit.source,
                    "line": hit.line,
                    "fingerprint": hit.value_fingerprint,
                }
                for hit in secret_hits[:80]
            ],
            keys=("fingerprint",),
        ),
        "crypto_patterns": {
            "hits": crypto_hits[:60],
            "files_scanned": len(crypto_reports),
        },
        "endpoints": _dedupe_by_fingerprint(
            [
                {"value": redact_text(e.value), "kind": e.kind, "port": e.port,
                 "source": _display_path(e.source, base)}
                for e in (endpoints.endpoints or [])[:60]
            ],
            keys=("kind", "value"),
        ),
        "containers": [
            {"source": c.source, "primary": c.primary} for c in containers[:40]
        ],
        "key_material": _dedupe_by_fingerprint(
            [
                {"kind": item.kind, "fingerprint": item.fingerprint,
                 "path": _display_path(item.path, base)}
                for item in kms.keys[:40]
            ],
            keys=("kind", "fingerprint"),
        ),
        "components": [
            {"name": c.name, "version": c.version, "source": c.source}
            for c in inventory.components[:300]
        ],
        "components_status": inventory.status,
        "licenses": {
            "hits": [dataclasses.asdict(h) for h in licences.hits[:60]],
            "copyleft": len(licences.copyleft_hits),
            "unknown_files": len(licences.unknown_license_files),
        },
    }
    if find_cves:
        result["cves"] = [dataclasses.asdict(c) for c in inventory.cves[:200]]
        result["cves_method"] = inventory.method
    return result


# ───────────────────────────── politique & audit ─────────────────────────────

def policy_engine(
    *,
    policy_path: Path | str | None = None,
    scope_path: Path | str | None = None,
):
    """Charge le PolicyEngine (scope signé GPG) ou lève une erreur explicite."""
    import os

    from modules.firmstrike.core.policy import PolicyEngine
    from modules.firmstrike.core.signing import GpgSignatureProvider

    policy = Path(
        policy_path
        or os.environ.get("R3CON_FIRMSTRIKE_POLICY", "")
        or Path(__file__).resolve().parents[1] / "firmstrike" / "data"
        / "firmstrike.policy.yaml.example"
    )
    scope = Path(
        scope_path
        or os.environ.get("R3CON_FIRMSTRIKE_SCOPE", "authorized.yaml")
    )
    return PolicyEngine.load(policy, scope, verifier=GpgSignatureProvider())


def policy_check(action: str, target: str, **kwargs) -> Dict[str, Any]:
    """Évalue une action ; renvoie la décision et sa justification."""
    engine = policy_engine(**kwargs)
    result = engine.check(action, target)
    return {
        "action": result.action,
        "target": result.target,
        "decision": str(result.decision),
        "reason": result.reason,
        "allowed": result.allowed,
        "needs_confirmation": result.needs_confirmation,
    }


def audit_append(action: str, target: str, decision: str, reason: str = "") -> Dict[str, Any]:
    """Ajoute une entrée au journal d'audit chaîné de r3con."""
    logger = fs_audit.AuditLogger()
    entry = logger.log(action, target, decision, reason)
    return {
        "id": entry.id, "hash": entry.hash,
        "signed": bool(entry.signature),
        "path": str(logger.path),
    }


def audit_verify() -> Dict[str, Any]:
    """Vérifie la chaîne d'audit (hash + signatures) et renvoie le verdict."""
    logger = fs_audit.AuditLogger()
    report = logger.verify()
    return {
        "ok": report.ok,
        "checked": report.checked,
        "errors": list(report.errors),
        "path": str(logger.path),
    }


def upstream_info() -> Dict[str, Any]:
    """Provenance et périmètre de l'intégration (traçabilité contractuelle)."""
    from modules.firmstrike import __version__

    return {
        "project": "FIRMSTRIKE",
        "upstream": "https://github.com/nsaagent120-droid/FIRMWARELAB",
        "license": "Apache-2.0",
        "version": __version__,
        "vendored": str(Path(__file__).resolve().parents[1] / "firmstrike"),
        "embedded": [
            "m1_acquisition", "m2_static", "m3_reverse", "m4_emulation",
            "m5_dynamic", "m6_crypto", "m7_network", "m8_exploit",
            "m9_reporting", "m10_validation", "m11_remediation",
            "m12_attack_planning", "m13_release",
            "core.tokens", "core.two_person", "core.lifecycle",
            "core.attestation", "core.plugins",
        ],
        "excluded": ["core.db (SQLAlchemy)", "aial (routeur LLM)"],
        "offline_only": True,
    }
