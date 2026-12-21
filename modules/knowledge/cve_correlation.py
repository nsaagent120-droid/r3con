"""Corrélation CVE hors ligne depuis un SBOM (index OSV local).

Principe SALOMON, en deux temps :

1. **Une fois** : ``download_index`` récupère les advisories OSV d'un
   écosystème (Debian par défaut, ~91 Mo), en extrait uniquement les paquets
   qui intéressent l'analyse bas niveau (OpenSSL, BusyBox, noyau Linux,
   dnsmasq, dropbear, curl, zlib…) et écrit un index compact local
   (``~/.r3con/cve/osv-index.json``).
2. **Ensuite** : tout est hors ligne. La corrélation par nom + version de
   composant reconstruit depuis le binaire produit les CVE, triées par
   exploitabilité dans le rapport.

Limites assumées (le rapport les affiche) : les plages affectées des
advisories distribution sont comparées à la version amont détectée dans le
binaire ; l'atteignabilité réelle reste « à confirmer » tant qu'elle n'est
pas prouvée par l'analyse. Aucune CVE n'est inventée : sans index local ou
sans correspondance de version, le volet reste « Non évalué ».
"""
from __future__ import annotations

import json
import os
import re
import urllib.request
import zipfile
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

# Noms de composants SALOMON (component_extractor) -> noms de paquets OSV.
PACKAGE_ALIASES: Dict[str, List[str]] = {
    "openssl": ["openssl"],
    "openssl-util": ["openssl"],
    "libssl": ["openssl"],
    "libcrypto": ["openssl"],
    "libopenssl": ["openssl"],
    "libopenssl1.1": ["openssl"],
    "libopenssl3": ["openssl"],
    "busybox": ["busybox"],
    "busybox-static": ["busybox"],
    "dropbear": ["dropbear"],
    "openssh": ["openssh"],
    "openssh-server": ["openssh"],
    "openssh-client": ["openssh"],
    "dnsmasq": ["dnsmasq"],
    "dnsmasq-full": ["dnsmasq"],
    "hostapd": ["hostapd"],
    "wpa_supplicant": ["wpasupplicant", "wpa_supplicant"],
    "wpa-supplicant": ["wpasupplicant"],
    "wpasupplicant": ["wpasupplicant"],
    "lighttpd": ["lighttpd"],
    "nginx": ["nginx"],
    "curl": ["curl"],
    "libcurl": ["curl"],
    "libcurl4": ["curl"],
    "mbedtls": ["mbedtls", "libmbedtls-dev"],
    "libmbedtls": ["mbedtls", "libmbedtls-dev"],
    "libmbedtls12": ["mbedtls", "libmbedtls-dev"],
    "wolfssl": ["wolfssl", "libwolfssl-dev"],
    "libwolfssl": ["wolfssl", "libwolfssl-dev"],
    "miniupnpd": ["miniupnpd"],
    "libupnp": ["libupnp"],
    "zlib": ["zlib"],
    "zlib1g": ["zlib"],
    "libz": ["zlib"],
    "sqlite": ["sqlite3", "sqlite"],
    "sqlite3": ["sqlite3"],
    "libsqlite3-0": ["sqlite3"],
    "glibc": ["glibc"],
    "uclibc": ["uclibc"],
    "libuclibc": ["uclibc"],
    "ld-uclibc": ["uclibc"],
    "musl": ["musl"],
    "linux-kernel": ["linux"],
    "kernel": ["linux"],
    "linux": ["linux"],
}
_INTERESTING = sorted({name for names in PACKAGE_ALIASES.values() for name in names})

OSV_BULK_URL = "https://osv-vulnerabilities.storage.googleapis.com/{ecosystem}/all.zip"


def default_index_path() -> Path:
    override = os.environ.get("R3CON_CVE_INDEX", "").strip()
    if override:
        return Path(override).expanduser()
    return Path.home() / ".r3con" / "cve" / "osv-index.json"


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


@lru_cache(maxsize=8)
def _load_index_cached(path_str: str) -> Dict[str, Any]:
    path = Path(path_str)
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}
    return data if isinstance(data, dict) else {}


def load_index(path: Optional[Path] = None) -> Dict[str, Any]:
    """Charge l'index local (dict vide si absent/illisible — jamais d'exception)."""
    return _load_index_cached(str(path or default_index_path()))


def index_status(path: Optional[Path] = None) -> Dict[str, Any]:
    target = path or default_index_path()
    if not target.is_file():
        return {"present": False, "path": str(target)}
    data = load_index(target)
    packages = data.get("packages") or {}
    return {
        "present": True,
        "path": str(target),
        "generated": data.get("generated"),
        "sources": data.get("sources") or [],
        "packages": len(packages),
        "vulnerabilities": sum(len(v) for v in packages.values() if isinstance(v, list)),
        "size": target.stat().st_size,
    }


# --------------------------------------------------------------------------- versions
def _version_tokens(version: Any) -> List[Any]:
    text = str(version or "").strip()
    if ":" in text:  # époque Debian "1:2.3"
        text = text.split(":", 1)[1]
    text = text.split("-")[0].split("+")[0].strip().lstrip("vV")
    tokens: List[Any] = []
    for tok in re.findall(r"\d+|[a-zA-Z]+", text):
        tokens.append(int(tok) if tok.isdigit() else tok.lower())
    return tokens


def compare_versions(a: Any, b: Any) -> int:
    """Retourne -1/0/1. Les suffixes lettre comptent : 1.0.2 < 1.0.2k < 1.0.2l."""
    ta, tb = _version_tokens(a), _version_tokens(b)
    for x, y in zip(ta, tb):
        if x == y:
            continue
        if isinstance(x, int) and isinstance(y, int):
            return -1 if x < y else 1
        if isinstance(x, str) and isinstance(y, str):
            return -1 if x < y else 1
        return -1 if isinstance(x, int) else 1  # nombre < lettre à token égal
    if len(ta) == len(tb):
        return 0
    return -1 if len(ta) < len(tb) else 1


def is_affected(version: Any, introduced: Any, fixed: Any, last_affected: Any = None) -> bool:
    if not str(version or "").strip() or str(version).strip().lower() in ("inconnue", "unknown"):
        return False
    if introduced and str(introduced) != "0" and compare_versions(version, introduced) < 0:
        return False
    if fixed and compare_versions(version, fixed) >= 0:
        return False
    if last_affected and compare_versions(version, last_affected) > 0:
        return False
    return True


# --------------------------------------------------------------------------- CVSS
_CVSS3_WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "S": {"U": 1.0, "C": 1.0},
}
_CVSS3_PR = {
    "U": {"N": 0.85, "L": 0.62, "H": 0.27},
    "C": {"N": 0.85, "L": 0.68, "H": 0.50},
}


def cvss_v3_base_score(vector: str) -> Optional[float]:
    """Score de base CVSS v3.x depuis le vecteur (None si illisible)."""
    parts = {}
    for chunk in str(vector or "").split("/"):
        if ":" in chunk:
            key, val = chunk.split(":", 1)
            parts[key.strip().upper()] = val.strip().upper()
    if not all(k in parts for k in ("AV", "AC", "PR", "UI", "S", "C", "I", "A")):
        return None
    try:
        scope = parts["S"]
        av = _CVSS3_WEIGHTS["AV"][parts["AV"]]
        ac = _CVSS3_WEIGHTS["AC"][parts["AC"]]
        ui = _CVSS3_WEIGHTS["UI"][parts["UI"]]
        pr = (_CVSS3_PR.get(scope, _CVSS3_PR["U"])).get(parts["PR"])
        if pr is None:
            return None
        c = {"N": 0.0, "L": 0.22, "H": 0.56}[parts["C"]]
        i = {"N": 0.0, "L": 0.22, "H": 0.56}[parts["I"]]
        a = {"N": 0.0, "L": 0.22, "H": 0.56}[parts["A"]]
    except KeyError:
        return None
    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    exploitability = 8.22 * av * ac * pr * ui
    if impact <= 0:
        return 0.0
    if scope == "U":
        base = min(impact + exploitability, 10.0)
    else:
        base = min(1.08 * (impact + exploitability), 10.0)
    # Arrondi « round up » officiel CVSS (1 décimale).
    scaled = int(round(base * 100000))
    return min(10.0, (scaled // 10000 + (1 if scaled % 10000 else 0)) / 10.0)


def _severity_from_cvss(score: Optional[float]) -> str:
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


# --------------------------------------------------------------------------- corrélation
_EXPLOIT_ORDER = {"confirmed": 0, "likely": 1, "possible": 2, "theoretical": 3, "unknown": 5}


def correlate_components(components: Iterable[Dict[str, Any]],
                         index: Optional[Dict[str, Any]] = None,
                         limit_per_component: int = 25) -> List[Dict[str, Any]]:
    """Corrèle des composants SBOM (name/version) aux CVE de l'index local.

    Le noyau Linux matche des dizaines de milliers d'historiques Debian :
    on ne retient que le top ``limit_per_component`` par composant (triées
    par exploitabilité puis CVSS décroissant) et chaque entrée porte
    ``_matches_total`` = nombre total de correspondances pour ce composant,
    afin que le rapport puisse afficher le total réel sans noyer le lecteur.
    ``limit_per_component=0`` désactive le plafonnement.
    """
    index = index if index is not None else load_index()
    packages = (index or {}).get("packages") or {}
    if not packages:
        return []

    by_component: Dict[str, List[Dict[str, Any]]] = {}
    seen: set[tuple] = set()
    for comp in components or []:
        if not isinstance(comp, dict):
            continue
        name = str(comp.get("name") or "").strip().lower()
        version = str(comp.get("version") or "").strip()
        if not name or not version or version.lower() in ("inconnue", "unknown", "x"):
            continue
        candidates = PACKAGE_ALIASES.get(name) or [name]
        for pkg_name in candidates:
            for vuln in packages.get(pkg_name, []) or []:
                if not is_affected(version, vuln.get("introduced"),
                                   vuln.get("fixed"), vuln.get("last_affected")):
                    continue
                vuln_id = str(vuln.get("id") or "?")
                # Index construits avant normalisation : "DEBIAN-CVE-…" -> "CVE-…"
                for _prefix in ("DEBIAN-", "UBUNTU-"):
                    if vuln_id.startswith(_prefix) and vuln_id[len(_prefix):].startswith("CVE-"):
                        vuln_id = vuln_id[len(_prefix):]
                        break
                key = (vuln_id, pkg_name, version.lower())
                if key in seen:
                    continue
                seen.add(key)
                cvss = vuln.get("cvss")
                cvss = float(cvss) if isinstance(cvss, (int, float)) else None
                vector = str(vuln.get("cvss_vector") or "")
                attack_vector = ""
                for chunk in vector.split("/"):
                    if chunk.startswith("AV:"):
                        attack_vector = chunk[3:]
                if cvss is not None and cvss >= 9.0 and attack_vector in ("N", "A", ""):
                    exploitability = "likely"
                elif cvss is not None and cvss >= 7.0:
                    exploitability = "possible"
                elif cvss is not None and cvss > 0:
                    exploitability = "theoretical"
                else:
                    exploitability = "unknown"
                reachability = ("Réseau (vecteur CVSS AV:" + attack_vector + ")"
                                if attack_vector in ("N", "A") else "À confirmer")
                fixed_raw = str(vuln.get("fixed_version") or vuln.get("fixed") or "")
                # Version de correctif affichée au client : base amont sans
                # le suffixe d'emballage Debian ("1.1.1l-1" -> "1.1.1l").
                fixed_display = fixed_raw.split("-")[0] if fixed_raw else None
                by_component.setdefault(name, []).append({
                    "id": vuln_id,
                    "component": name,
                    "version": version,
                    "severity": _severity_from_cvss(cvss),
                    "cvss": cvss,
                    "exploitability": exploitability,
                    "reachability": reachability,
                    "fixed_version": fixed_display,
                    "description": str(vuln.get("summary") or "")[:300],
                    "cwe": vuln.get("cwe"),
                })

    results: List[Dict[str, Any]] = []
    for name, matches in by_component.items():
        matches.sort(key=lambda r: (_EXPLOIT_ORDER.get(r["exploitability"], 5),
                                    -(r["cvss"] or 0.0)))
        total = len(matches)
        kept = matches if limit_per_component == 0 else matches[:limit_per_component]
        for entry in kept:
            entry["_matches_total"] = total
        results.extend(kept)
    results.sort(key=lambda r: (_EXPLOIT_ORDER.get(r["exploitability"], 5),
                                -(r["cvss"] or 0.0)))
    return results


def correlate_payload(payload: Dict[str, Any],
                      index: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    """Corrèle le SBOM d'un payload r3con (dict ou liste de composants)."""
    sbom = payload.get("sbom") if isinstance(payload, dict) else None
    if isinstance(sbom, dict):
        components = sbom.get("components") or sbom.get("packages") or []
    elif isinstance(sbom, list):
        components = sbom
    else:
        components = []
    return correlate_components(components, index=index)


# --------------------------------------------------------------------------- téléchargement
def _preferred_cve_id(entry: Dict[str, Any]) -> str:
    aliases = entry.get("aliases") or []
    for alias in aliases:
        if str(alias).startswith("CVE-"):
            return str(alias)
    entry_id = str(entry.get("id") or "?")
    # Les entrées Debian/Ubuntu sont préfixées ("DEBIAN-CVE-2021-3711") :
    # l'identifiant client est le CVE nu, identique dans NVD.
    for prefix in ("DEBIAN-", "UBUNTU-"):
        if entry_id.startswith(prefix) and entry_id[len(prefix):].startswith("CVE-"):
            return entry_id[len(prefix):]
    return entry_id


def _parse_osv_entry(entry: Dict[str, Any]) -> List[Tuple[str, Dict[str, Any]]]:
    """Extrait (paquet OSV, vulnérabilité compacte) pour les paquets suivis."""
    out: List[Tuple[str, Dict[str, Any]]] = []
    vuln_id = _preferred_cve_id(entry)
    summary = str(entry.get("summary") or entry.get("details") or "")[:300]
    cvss_score: Optional[float] = None
    cvss_vector = ""
    for sev in entry.get("severity") or []:
        if not isinstance(sev, dict):
            continue
        score_text = str(sev.get("score") or "")
        if str(sev.get("type") or "").upper().startswith("CVSS"):
            parsed = cvss_v3_base_score(score_text)
            if parsed is not None:
                cvss_score, cvss_vector = parsed, score_text
                break
    cwe = None
    for weak in entry.get("weaknesses") or []:
        if isinstance(weak, dict):
            for desc in weak.get("description") or []:
                text = str(desc.get("value") or "")
                match = re.search(r"CWE-\d+", text)
                if match:
                    cwe = match.group(0)
                    break
        if cwe:
            break

    for affected in entry.get("affected") or []:
        if not isinstance(affected, dict):
            continue
        package = affected.get("package") or {}
        pkg_name = str(package.get("name") or "").lower()
        if pkg_name not in _INTERESTING:
            continue
        introduced = fixed = last_affected = ""
        for rng in affected.get("ranges") or []:
            if str(rng.get("type") or "").upper() not in ("ECOSYSTEM", "SEMVER", ""):
                continue
            for event in rng.get("events") or []:
                if not isinstance(event, dict):
                    continue
                if event.get("introduced") and not introduced:
                    introduced = str(event["introduced"])
                if event.get("fixed") and not fixed:
                    fixed = str(event["fixed"])
                if event.get("last_affected") and not last_affected:
                    last_affected = str(event["last_affected"])
        out.append((pkg_name, {
            "id": vuln_id,
            "summary": summary,
            "cvss": cvss_score,
            "cvss_vector": cvss_vector,
            "cwe": cwe,
            "introduced": introduced or None,
            "fixed": fixed or None,
            "fixed_version": fixed or None,
            "last_affected": last_affected or None,
        }))
    return out


def download_index(ecosystems: Iterable[str] = ("Debian",),
                   dest: Optional[Path] = None,
                   timeout: float = 600.0,
                   opener=None) -> Dict[str, Any]:
    """Télécharge les advisories OSV et construit l'index local compact.

    C'est le seul moment « connecté » : la corrélation ensuite est 100 % locale.
    """
    import tempfile

    dest = dest or default_index_path()
    dest.parent.mkdir(parents=True, exist_ok=True)
    fetch = opener or urllib.request.urlopen
    packages: Dict[str, List[Dict[str, Any]]] = {}
    seen: Dict[str, set] = {}
    sources: List[str] = []

    for ecosystem in ecosystems:
        eco = str(ecosystem).strip()
        if not eco:
            continue
        url = OSV_BULK_URL.format(ecosystem=eco)
        sources.append(f"OSV:{eco}")
        tmp = tempfile.NamedTemporaryFile(suffix=".zip", delete=False)
        tmp_path = Path(tmp.name)
        try:
            with fetch(url, timeout=timeout) as response, tmp_path.open("wb") as fh:
                while True:
                    chunk = response.read(1024 * 1024)
                    if not chunk:
                        break
                    fh.write(chunk)
            with zipfile.ZipFile(tmp_path) as archive:
                for member in archive.namelist():
                    if not member.lower().endswith(".json"):
                        continue
                    try:
                        raw = archive.read(member)
                    except Exception:
                        continue
                    # Pré-filtre octet rapide avant parsing JSON complet.
                    if not any(name.encode() in raw for name in _INTERESTING):
                        continue
                    try:
                        entry = json.loads(raw.decode("utf-8", errors="ignore"))
                    except Exception:
                        continue
                    if not isinstance(entry, dict):
                        continue
                    for pkg_name, vuln in _parse_osv_entry(entry):
                        bucket = packages.setdefault(pkg_name, [])
                        ids = seen.setdefault(pkg_name, set())
                        if vuln["id"] in ids:
                            continue
                        ids.add(vuln["id"])
                        bucket.append(vuln)
        finally:
            try:
                tmp_path.unlink(missing_ok=True)
            except Exception:
                pass

    for bucket in packages.values():
        bucket.sort(key=lambda v: (-(v.get("cvss") or 0.0), str(v.get("id") or "")))
    document = {
        "generated": _now(),
        "sources": sources,
        "format": "r3con-osv-index/1",
        "packages": packages,
    }
    dest.write_text(json.dumps(document, ensure_ascii=False, indent=1), encoding="utf-8")
    _load_index_cached.cache_clear()
    return index_status(dest)


# --------------------------------------------------------------------------- surveillance continue (Phase 4)
def default_watch_dir() -> Path:
    override = os.environ.get("R3CON_WATCH_DIR", "").strip()
    if override:
        return Path(override).expanduser()
    return Path.home() / ".r3con" / "watch"


def _watch_slug(name: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9._-]+", "-", str(name or "").strip()).strip("-")
    return slug or "firmware"


def save_watch_baseline(
    name: str,
    components: Iterable[Dict[str, Any]],
    cves: Optional[Iterable[Dict[str, Any]]] = None,
    target: str = "",
    sha256: str = "",
    index: Optional[Dict[str, Any]] = None,
    watch_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """Enregistre un SBOM horodaté (et ses CVE) pour la surveillance continue."""
    directory = watch_dir or default_watch_dir()
    directory.mkdir(parents=True, exist_ok=True)
    comp_list = [dict(c) for c in (components or []) if isinstance(c, dict)]
    if cves is None:
        idx = index if index is not None else load_index()
        cve_list = correlate_components(comp_list, index=idx) if idx.get("packages") else []
        idx_gen = (idx or {}).get("generated")
    else:
        cve_list = [dict(c) for c in cves if isinstance(c, dict)]
        idx_gen = (index or load_index()).get("generated")

    slug = _watch_slug(name)
    record = {
        "name": name,
        "slug": slug,
        "target": target,
        "sha256": sha256,
        "recorded_utc": _now(),
        "cve_index_generated": idx_gen,
        "components": comp_list,
        "cves": [
            {
                "id": c.get("id") or c.get("cve_id") or "?",
                "component": c.get("component") or "",
                "version": c.get("version") or "",
                "severity": c.get("severity") or "INFO",
                "cvss": c.get("cvss"),
                "exploitability": c.get("exploitability") or "unknown",
                "fixed_version": c.get("fixed_version"),
                "description": c.get("description") or "",
            }
            for c in cve_list
        ],
    }
    dest = directory / f"{slug}.json"
    dest.write_text(json.dumps(record, ensure_ascii=False, indent=2), encoding="utf-8")
    return {"status": "ok", "path": str(dest), "slug": slug,
            "components": len(comp_list), "cves": len(record["cves"]),
            "recorded_utc": record["recorded_utc"]}


def list_watch_baselines(watch_dir: Optional[Path] = None) -> List[Dict[str, Any]]:
    directory = watch_dir or default_watch_dir()
    if not directory.is_dir():
        return []
    out: List[Dict[str, Any]] = []
    for path in sorted(directory.glob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(data, dict):
            continue
        out.append({
            "name": data.get("name") or path.stem,
            "slug": data.get("slug") or path.stem,
            "target": data.get("target") or "",
            "sha256": data.get("sha256") or "",
            "recorded_utc": data.get("recorded_utc") or "",
            "components": len(data.get("components") or []),
            "cves": len(data.get("cves") or []),
            "path": str(path),
        })
    return out


def diff_watch_baseline(
    name: str,
    index: Optional[Dict[str, Any]] = None,
    watch_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """Compare un SBOM enregistré à l'index CVE courant (delta nouvelles CVE)."""
    directory = watch_dir or default_watch_dir()
    slug = _watch_slug(name)
    src = Path(name) if Path(name).is_file() else (directory / f"{slug}.json")
    if not src.is_file():
        return {"status": "error", "error": f"Firmware surveillé introuvable: {src}"}
    try:
        baseline = json.loads(src.read_text(encoding="utf-8"))
    except Exception as exc:
        return {"status": "error", "error": f"Baseline illisible: {exc}"}

    idx = index if index is not None else load_index()
    if not (idx or {}).get("packages"):
        return {"status": "error", "error": "Index CVE local absent ou vide"}

    components = baseline.get("components") or []
    old_cves = baseline.get("cves") or []
    current_cves = correlate_components(components, index=idx)

    def _key(c: Dict[str, Any]) -> Tuple[str, str, str]:
        return (
            str(c.get("id") or c.get("cve_id") or "?").upper(),
            str(c.get("component") or "").lower(),
            str(c.get("version") or "").lower(),
        )

    old_keys = {_key(c) for c in old_cves if isinstance(c, dict)}
    cur_keys = {_key(c) for c in current_cves if isinstance(c, dict)}
    new_cves = [c for c in current_cves if _key(c) not in old_keys]
    resolved_cves = [c for c in old_cves if isinstance(c, dict) and _key(c) not in cur_keys]

    return {
        "status": "ok",
        "name": baseline.get("name") or slug,
        "target": baseline.get("target") or "",
        "sha256": baseline.get("sha256") or "",
        "baseline_recorded_utc": baseline.get("recorded_utc") or "",
        "baseline_index_generated": baseline.get("cve_index_generated") or "",
        "checked_utc": _now(),
        "current_index_generated": idx.get("generated") or "",
        "components": len(components),
        "previous_cves": len(old_cves),
        "current_cves": len(current_cves),
        "new_cves": new_cves,
        "resolved_cves": resolved_cves,
        "unchanged_cves": len(cur_keys & old_keys),
    }
