"""Chaîne d'outils firmware externes pour SALOMON.

Objectif : rendre l'analyse firmware réellement puissante sans jamais mentir
sur ce qui a été exécuté.

Principes :

* ``unblob`` (MIT) est l'extracteur privilégié — récursif, 78+ formats, rapport
  JSON ; ``binwalk`` reste le repli historique.
* ``Syft`` (Apache-2.0) reconstruit un SBOM CycloneDX depuis la racine extraite.
* ``Grype`` / ``Trivy`` / ``cve-bin-tool`` apportent les CVE ; l'index OSV local
  reste utilisé en parallèle par le rapport.
* ``capa`` / ``FLOSS`` (Apache-2.0) enrichissent le reverse et le décodage de
  chaînes.
* Aucun outil n'est installé ni téléchargé ici. Chaque appel est un
  sous-processus sans shell, avec timeout, groupe de processus tué et sortie
  bornée. Un outil absent ou en échec produit ``missing``/``error`` — jamais un
  résultat inventé.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence

MAX_OUTPUT = 1024 * 1024          # 1 Mio conservé par flux (stdout/stderr)
MAX_REPORT_BYTES = 64 * 1024 * 1024
MAX_SBOM_COMPONENTS = 4000
MAX_CVES = 2000
DEFAULT_TIMEOUTS = {
    "unblob": 900.0,
    "syft": 600.0,
    "grype": 300.0,
    "trivy": 420.0,
    "cve-bin-tool": 600.0,
    "capa": 180.0,
    "floss": 180.0,
}

_ENV_OVERRIDES = {
    "LC_ALL": "C.UTF-8",
    "LANG": "C.UTF-8",
    # Évite les tentatives de mise à jour réseau pendant un audit hors ligne.
    "SYFT_CHECK_FOR_APP_UPDATE": "false",
    "GRYPE_CHECK_FOR_APP_UPDATE": "false",
    # Moteurs CVE : jamais de téléchargement de base pendant un audit. Les
    # bases se mettent à jour explicitement (``grype db update``,
    # ``trivy image --download-db-only``).
    "GRYPE_DB_AUTO_UPDATE": "false",
    "GRYPE_DB_VALIDATE_AGE": "false",
    "TRIVY_SKIP_DB_UPDATE": "true",
    "TRIVY_NO_PROGRESS": "true",
}

# Outils présentés par ``r3con firmware toolchain`` (ordre = chaîne logique).
TOOLCHAIN_KEYS = (
    "unblob", "binwalk", "sasquatch", "unsquashfs",
    "syft", "grype", "trivy", "osv-scanner", "cve-bin-tool",
    "capa", "floss", "lief",
    "emba", "firmae", "firmadyne", "qiling",
)


# ─────────────────────────────────────────────────────────────────────────────
# Résolution et exécution sûres
# ─────────────────────────────────────────────────────────────────────────────

def _candidate_bindirs() -> List[Path]:
    dirs: List[Path] = []
    try:
        dirs.append(Path(sys.executable).resolve().parent)
    except OSError:
        pass
    dirs.append(Path(__file__).resolve().parents[2] / ".venv" / "bin")
    return dirs


def tool_path(key: str, executables: Sequence[str]) -> Optional[str]:
    """Localise un exécutable : override explicite, PATH, puis venv du projet."""
    env_key = f"R3CON_TOOL_{key.upper().replace('-', '_')}"
    override = os.environ.get(env_key, "").strip()
    if override:
        raw = Path(override).expanduser()
        if raw.is_file() and os.access(raw, os.X_OK):
            return str(raw)
        found = shutil.which(override)
        if found:
            return found
    for exe in executables:
        found = shutil.which(exe)
        if found:
            return found
    for bindir in _candidate_bindirs():
        for exe in executables:
            candidate = bindir / exe
            if candidate.is_file() and os.access(candidate, os.X_OK):
                return str(candidate)
    return None


def _terminate_group(proc: subprocess.Popen) -> None:
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except OSError:
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        pass


def _read_capped(handle, limit: int = MAX_OUTPUT) -> str:
    handle.seek(0)
    return handle.read(limit).decode("utf-8", errors="replace")


def run_command(argv: Sequence[str], timeout: float = 300.0,
                cwd: Optional[Path] = None,
                stdout_path: Optional[Path] = None) -> Dict[str, Any]:
    """Exécute une commande sans shell, avec timeout et sorties bornées.

    Si ``stdout_path`` est fourni, la sortie standard est écrite directement
    dans ce fichier (utile pour de gros JSON comme capa/FLOSS).
    """
    started = time.monotonic()
    argv = list(argv)
    if (not argv or not all(isinstance(a, str) and "\x00" not in a for a in argv)):
        return {"status": "error", "argv": argv, "returncode": None,
                "stdout": "", "stderr": "commande invalide", "elapsed_s": 0.0,
                "timed_out": False}
    env = dict(os.environ)
    env.update(_ENV_OVERRIDES)
    try:
        # Les outils tués au timeout peuvent laisser des temporaires
        # (ex. _MEI* PyInstaller) : les reléguer sur disque, pas sur /tmp.
        _tmpdir = Path.home() / ".r3con" / "tmp"
        _tmpdir.mkdir(parents=True, exist_ok=True)
        env["TMPDIR"] = str(_tmpdir)
    except OSError:
        pass
    with contextlib.ExitStack() as stack:
        if stdout_path is not None:
            out_f = stack.enter_context(open(stdout_path, "wb"))
        else:
            out_f = stack.enter_context(tempfile.TemporaryFile())
        err_f = stack.enter_context(tempfile.TemporaryFile())
        try:
            proc = subprocess.Popen(
                argv,
                stdin=subprocess.DEVNULL,
                stdout=out_f,
                stderr=err_f,
                cwd=str(cwd) if cwd else None,
                env=env,
                start_new_session=True,
            )
        except FileNotFoundError:
            return {"status": "missing", "argv": argv, "returncode": None,
                    "stdout": "", "stderr": "exécutable introuvable",
                    "elapsed_s": round(time.monotonic() - started, 3),
                    "timed_out": False}
        except OSError as exc:
            return {"status": "error", "argv": argv, "returncode": None,
                    "stdout": "", "stderr": f"{type(exc).__name__}: {exc}",
                    "elapsed_s": round(time.monotonic() - started, 3),
                    "timed_out": False}

        timed_out = False
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            _terminate_group(proc)
        returncode = proc.returncode
        stdout = "" if stdout_path is not None else _read_capped(out_f)
        raw_err = err_f.read(MAX_OUTPUT)
        stderr = raw_err[-MAX_OUTPUT:].decode("utf-8", errors="replace")

    if timed_out:
        status = "timeout"
    elif returncode == 0:
        status = "ok"
    else:
        status = "error"
    return {
        "status": status,
        "argv": argv,
        "returncode": returncode,
        "stdout": stdout,
        "stderr": stderr,
        "elapsed_s": round(time.monotonic() - started, 3),
        "timed_out": timed_out,
    }


def _read_json(path: Path) -> Any:
    try:
        if not path.is_file() or path.stat().st_size > MAX_REPORT_BYTES:
            return None
        return json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return None


def _tail(text: str, limit: int = 1200) -> str:
    text = (text or "").strip()
    return text[-limit:]


def _command_label(argv: Sequence[str]) -> str:
    """Commande affichable (binaire + option principale, sans chemins complets)."""
    if not argv:
        return ""
    parts = [Path(str(argv[0])).name]
    for arg in argv[1:]:
        if str(arg).startswith("-"):
            parts.append(str(arg))
        if len(parts) >= 4:
            break
    return " ".join(parts)


def summarize_run(result: Dict[str, Any]) -> Dict[str, Any]:
    """Vue compacte d'une exécution, destinée au payload et au rapport."""
    return {
        "tool": result.get("tool") or Path(str((result.get("argv") or ["?"])[0])).name,
        "status": result.get("status"),
        "returncode": result.get("returncode"),
        "elapsed_s": result.get("elapsed_s"),
        "command": _command_label(result.get("argv") or []),
        "version": result.get("version"),
        "error": _tail(result.get("stderr") or "", 400) if result.get("status") in ("error", "timeout") else "",
        "note": result.get("note") or "",
    }


# ─────────────────────────────────────────────────────────────────────────────
# unblob — extraction récursive
# ─────────────────────────────────────────────────────────────────────────────

_ERROR_TYPENAMES = {
    "UnknownError", "CalculateChunkExceptionReport",
    "CalculateMultiFileExceptionReport", "ExtractCommandFailedReport",
    "OutputDirectoryExistsReport", "ExtractorDependencyNotFoundReport",
    "ExtractorTimedOut", "MultiFileCollisionReport",
}


def _report_message(report: Dict[str, Any]) -> str:
    for key in ("reason", "problem", "message"):
        if report.get(key):
            return str(report[key])[:300]
    if report.get("dependencies"):
        return "dépendances manquantes : " + ", ".join(
            str(d) for d in report["dependencies"])[:300]
    if report.get("command"):
        return (f"{report['command']} (code {report.get('exit_code')})")[:300]
    if report.get("exception"):
        line = str(report["exception"]).strip().splitlines()
        return (line[-1] if line else "exception")[:300]
    if report.get("path"):
        return str(report["path"])[:300]
    return str(report.get("__typename__") or "rapport")[:300]


def parse_unblob_report(data: Any) -> Dict[str, Any]:
    """Analyse le rapport JSON d'unblob (structure récursive de rapports)."""
    handlers: Counter = Counter()
    errors: List[Dict[str, Any]] = []
    dependencies: set[str] = set()
    unknown_chunks = 0
    skipped = 0
    chunks = 0

    def walk(reports: Iterable[Any]) -> None:
        nonlocal unknown_chunks, skipped, chunks
        for report in reports or []:
            if not isinstance(report, dict):
                continue
            typename = str(report.get("__typename__") or "")
            if typename in ("ChunkReport", "MultiFileReport"):
                chunks += 1
                handler = report.get("handler_name") or report.get("name") or "?"
                handlers[str(handler)] += 1
                walk(report.get("extraction_reports") or [])
            elif typename == "UnknownChunkReport":
                unknown_chunks += 1
            elif typename == "ExtractionSkippedReport":
                skipped += 1
            elif typename == "ExtractorDependencyNotFoundReport":
                for dep in report.get("dependencies") or []:
                    dependencies.add(str(dep))
            if report.get("severity") in ("WARNING", "ERROR") or typename in _ERROR_TYPENAMES:
                severity = report.get("severity") or (
                    "ERROR" if typename in _ERROR_TYPENAMES else "WARNING")
                if len(errors) < 25:
                    errors.append({
                        "type": typename or "Rapport",
                        "severity": severity,
                        "message": _report_message(report),
                    })

    if isinstance(data, list):
        for task in data:
            if isinstance(task, dict):
                walk(task.get("reports") or [])
    elif isinstance(data, dict):
        walk(data.get("reports") or [])

    return {
        "handlers": dict(handlers.most_common(20)),
        "chunks": chunks,
        "unknown_chunks": unknown_chunks,
        "skipped": skipped,
        "dependencies_missing": sorted(dependencies)[:20],
        "errors": errors,
    }


def extract_carved_squashfs(output_dir: str, timeout: float = 180.0,
                            limit: int = 8) -> Dict[str, Any]:
    """Post-traitement SquashFS après carving unblob.

    unblob invoque ``sasquatch -le -no-exit-code …`` ; le build sasquatch
    installé localement interprète ``-e`` comme « liste de fichiers à
    extraire » et échoue. On ré-extrait donc les blobs SquashFS carvés avec
    la syntaxe du build présent (``-d dest blob``, comme le fait déjà
    ``FirmwareAnalyzer``), sans rien inventer : chaque échec est consigné.
    """
    root = Path(output_dir).expanduser()
    summary: Dict[str, Any] = {"attempted": [], "extracted": [], "failed": []}
    if not root.is_dir():
        return summary
    sasquatch = tool_path("sasquatch", ("sasquatch",)) or str(
        Path.home() / ".local" / "bin" / "sasquatch")
    if not Path(sasquatch).is_file():
        sasquatch = ""
    unsquashfs = tool_path("unsquashfs", ("unsquashfs",)) or ""
    extractor = sasquatch or unsquashfs
    if not extractor:
        return summary
    for blob in sorted(root.rglob("*")):
        if len(summary["attempted"]) >= limit:
            break
        if not blob.is_file() or blob.is_symlink():
            continue
        try:
            with blob.open("rb") as handle:
                magic = handle.read(4)
        except OSError:
            continue
        if magic not in (b"hsqs", b"sqsh"):
            continue
        dest = blob.parent / f"{blob.name}_extract"
        # unblob a déjà produit du contenu : ne pas ré-extraire.
        if dest.is_dir() and any(p.is_file() for p in dest.rglob("*")):
            continue
        rel = str(blob.relative_to(root))
        summary["attempted"].append(rel)
        res = run_command([extractor, "-d", str(dest), str(blob)],
                          timeout=timeout)
        if res["status"] == "ok" and dest.is_dir() and any(
                p.is_file() for p in dest.rglob("*")):
            summary["extracted"].append(rel)
        else:
            summary["failed"].append({
                "file": rel,
                "tool": Path(extractor).name,
                "status": res["status"],
                "error": _tail(res.get("stderr") or "", 300),
            })
    return summary


def run_unblob(image_path: str, output_dir: str, timeout: Optional[float] = None,
               max_depth: int = 10, process_num: int = 2) -> Dict[str, Any]:
    """Extrait une image avec unblob ; renvoie un état honnête et les métadonnées."""
    exe = tool_path("unblob", ("unblob",))
    if not exe:
        return {
            "tool": "unblob", "status": "missing", "argv": [], "returncode": None,
            "stdout": "", "stderr": "", "elapsed_s": 0.0, "timed_out": False,
            "note": "unblob absent (python -m pip install unblob)",
        }
    image = Path(image_path).expanduser()
    if not image.is_file() or "\x00" in str(image):
        return {"tool": "unblob", "status": "error", "argv": [], "returncode": None,
                "stdout": "", "stderr": "image invalide", "elapsed_s": 0.0,
                "timed_out": False}

    out = Path(output_dir).expanduser()
    try:
        out.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        return {"tool": "unblob", "status": "error", "argv": [], "returncode": None,
                "stdout": "", "stderr": f"création sortie impossible: {exc}",
                "elapsed_s": 0.0, "timed_out": False}

    report = out.parent / f"{out.name}.report.json"
    log = out.parent / f"{out.name}.unblob.log"
    argv = [
        exe,
        "--extract-dir", str(out),
        "--report", str(report),
        "--log", str(log),
        "--process-num", str(max(1, min(int(process_num), 4))),
        "--depth", str(max(1, min(int(max_depth), 10))),
        "--force",
        str(image),
    ]
    result = run_command(argv, timeout=timeout or DEFAULT_TIMEOUTS["unblob"])
    # Certains noyaux refusent Landlock : nouvel essai explicite, une seule fois.
    if (result["status"] in ("error", "timeout") and not out.exists()
            and "sandbox" in (result.get("stderr") or "").lower()):
        argv.insert(1, "--no-sandbox")
        result = run_command(argv, timeout=timeout or DEFAULT_TIMEOUTS["unblob"])
    result["tool"] = "unblob"

    report_data = _read_json(report)
    parsed = parse_unblob_report(report_data) if report_data is not None else {
        "handlers": {}, "chunks": 0, "unknown_chunks": 0, "skipped": 0,
        "dependencies_missing": [], "errors": [],
    }
    squashfs_post = extract_carved_squashfs(
        str(out), timeout=min(timeout or DEFAULT_TIMEOUTS["unblob"], 300.0))
    files = 0
    if out.is_dir():
        try:
            files = sum(1 for p in out.rglob("*") if p.is_file())
        except OSError:
            files = 0
    if files:
        status = "ok" if result["status"] == "ok" else "partial"
    else:
        status = "missing" if result["status"] == "missing" else "failed"
    result.update({
        "status": status,
        "output_dir": str(out),
        "files": files,
        "handlers": parsed["handlers"],
        "chunks": parsed["chunks"],
        "unknown_chunks": parsed["unknown_chunks"],
        "skipped": parsed["skipped"],
        "dependencies_missing": parsed["dependencies_missing"],
        "report_errors": parsed["errors"],
        "report_written": report_data is not None,
        "squashfs_post": squashfs_post,
    })
    if status == "failed":
        result["note"] = "aucun fichier extrait"
    elif status == "partial":
        result["note"] = "extraction partielle (rapport d'erreurs unblob)"
    elif parsed["dependencies_missing"]:
        result["note"] = "dépendances manquantes : " + ", ".join(
            parsed["dependencies_missing"])
    return result


# ─────────────────────────────────────────────────────────────────────────────
# Syft — SBOM CycloneDX
# ─────────────────────────────────────────────────────────────────────────────

_DB_SOURCE = {
    "dpkg-db-cataloger": ("dpkg-status", 0.95),
    "apk-db-cataloger": ("apk-installed", 0.95),
    "opkg-db-cataloger": ("opkg-status", 0.95),
    "rpm-db-cataloger": ("syft-sbom", 0.92),
    "binary-classifier-cataloger": ("syft-sbom", 0.85),
    "elf-binary-package-cataloger": ("syft-sbom", 0.80),
}


def _ecosystem_from_purl(purl: str) -> str:
    if not purl.startswith("pkg:"):
        return "generic"
    first = purl[4:].split("/", 1)[0].split("@", 1)[0].lower()
    return {
        "deb": "deb", "apk": "apk", "opkg": "opkg",
        "npm": "npm", "pypi": "pypi", "gem": "gem",
        "cargo": "cargo", "golang": "golang", "maven": "maven",
        "nuget": "nuget", "composer": "composer", "generic": "generic",
    }.get(first, first or "generic")


def parse_cyclonedx_components(document: Any,
                               limit: int = MAX_SBOM_COMPONENTS) -> List[Dict[str, Any]]:
    """Convertit un document CycloneDX en composants internes SALOMON."""
    out: List[Dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()

    def add(component: Any) -> None:
        if not isinstance(component, dict) or len(out) >= limit:
            return
        name = str(component.get("name") or "").strip()
        if not name:
            return
        version = str(component.get("version") or "").strip()
        purl = str(component.get("purl") or "").strip()
        ctype = str(component.get("type") or "").lower()
        # Les entrées « file » sans version ni purl sont du bruit d'inventaire.
        if not version and not purl:
            return
        if name.startswith("/") or (ctype == "file" and not purl):
            return
        found_by = ""
        location = ""
        for prop in component.get("properties") or []:
            if not isinstance(prop, dict):
                continue
            pname = str(prop.get("name") or "")
            if pname == "syft:package:foundBy":
                found_by = str(prop.get("value") or "")
            elif pname.startswith("syft:location:") and not location:
                location = str(prop.get("value") or "")
        source, confidence = _DB_SOURCE.get(
            found_by, ("syft-sbom", 0.75 if purl else 0.65))
        ecosystem = _ecosystem_from_purl(purl)
        key = (name.lower(), version.lower(), purl)
        if key in seen:
            return
        seen.add(key)
        out.append({
            "name": name[:120],
            "version": (version or "inconnue")[:60],
            "ecosystem": ecosystem,
            "purl": purl or (f"pkg:generic/{name}@{version}" if version else ""),
            "source": source,
            "confidence": confidence,
            "evidence": (location or purl or str(component.get("cpe") or "") or name)[:120],
        })
        for child in component.get("components") or []:
            add(child)

    if isinstance(document, dict):
        for component in document.get("components") or []:
            add(component)
        metadata = document.get("metadata")
        if isinstance(metadata, dict):
            root = metadata.get("component")
            if isinstance(root, dict):
                for child in root.get("components") or []:
                    add(child)
    return out


def run_syft(root_dir: str, output_path: str,
             timeout: Optional[float] = None) -> Dict[str, Any]:
    """Génère un SBOM CycloneDX 1.6 avec Syft et le convertit au format interne."""
    exe = tool_path("syft", ("syft",))
    if not exe:
        return {"tool": "syft", "status": "missing", "argv": [], "returncode": None,
                "stdout": "", "stderr": "", "elapsed_s": 0.0, "timed_out": False,
                "components": [], "count": 0,
                "note": "Syft absent"}
    root = Path(root_dir).expanduser()
    if not root.is_dir():
        return {"tool": "syft", "status": "error", "argv": [], "returncode": None,
                "stdout": "", "stderr": "racine invalide", "elapsed_s": 0.0,
                "timed_out": False, "components": [], "count": 0}
    out = Path(output_path).expanduser()
    try:
        out.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        return {"tool": "syft", "status": "error", "argv": [], "returncode": None,
                "stdout": "", "stderr": f"sortie impossible: {exc}",
                "elapsed_s": 0.0, "timed_out": False, "components": [], "count": 0}

    argv = [exe, f"dir:{root}", "-o", f"cyclonedx-json={out}", "--quiet"]
    result = run_command(argv, timeout=timeout or DEFAULT_TIMEOUTS["syft"])
    result["tool"] = "syft"
    document = _read_json(out)
    components = parse_cyclonedx_components(document) if document is not None else []
    result["components"] = components
    result["count"] = len(components)
    result["sbom_path"] = str(out) if document is not None else ""
    if components:
        result["status"] = "ok" if result["status"] == "ok" else "partial"
    elif result["status"] == "ok":
        result["status"] = "partial"
        result["note"] = "SBOM vide"
    else:
        result["note"] = "Syft en échec"
    return result


# ─────────────────────────────────────────────────────────────────────────────
# Scanners CVE
# ─────────────────────────────────────────────────────────────────────────────

def _best_cvss(entries: Any) -> Optional[float]:
    best: Optional[float] = None
    for item in entries or []:
        if not isinstance(item, dict):
            continue
        score = item.get("base_score") or item.get("baseScore") or item.get("score")
        if score is None and isinstance(item.get("metrics"), dict):
            score = item["metrics"].get("baseScore")
        try:
            value = float(score)
        except (TypeError, ValueError):
            continue
        best = value if best is None else max(best, value)
    return best


def _parse_grype(data: Any, limit: int = MAX_CVES) -> List[Dict[str, Any]]:
    cves: List[Dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    matches = data.get("matches") if isinstance(data, dict) else None
    for match in matches or []:
        if not isinstance(match, dict):
            continue
        vuln = match.get("vulnerability") or {}
        artifact = match.get("artifact") or {}
        cid = str(vuln.get("id") or "").strip()
        if not cid:
            continue
        comp = str(artifact.get("name") or "—")
        version = str(artifact.get("version") or "")
        key = (cid.upper(), comp.lower(), version.lower())
        if key in seen:
            continue
        seen.add(key)
        kev = vuln.get("kev") if isinstance(vuln.get("kev"), dict) else {}
        epss = 0.0
        for item in vuln.get("epss") or []:
            try:
                epss = max(epss, float(item.get("epss") or 0))
            except (TypeError, ValueError, AttributeError):
                pass
        fixed = ((vuln.get("fix") or {}).get("versions") or [])
        cves.append({
            "id": cid,
            "component": comp,
            "version": version,
            "severity": str(vuln.get("severity") or "").upper() or None,
            "cvss": _best_cvss(vuln.get("cvss")),
            "exploitability": "possible" if kev.get("cisaKev") else "unknown",
            "fixed_version": str(fixed[0]) if fixed else None,
            "description": str(vuln.get("description") or "")[:600],
            "source": "grype",
            "epss": round(epss, 4) if epss else None,
        })
        if len(cves) >= limit:
            break
    return cves


def _parse_trivy(data: Any, limit: int = MAX_CVES) -> List[Dict[str, Any]]:
    cves: List[Dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    results = data.get("Results") if isinstance(data, dict) else None
    for result in results or []:
        if not isinstance(result, dict):
            continue
        target = str(result.get("Target") or "")
        for vuln in result.get("Vulnerabilities") or []:
            if not isinstance(vuln, dict):
                continue
            cid = str(vuln.get("VulnerabilityID") or "").strip()
            if not cid:
                continue
            comp = str(vuln.get("PkgName") or "—")
            version = str(vuln.get("InstalledVersion") or "")
            key = (cid.upper(), comp.lower(), version.lower())
            if key in seen:
                continue
            seen.add(key)
            cvss_data = vuln.get("CVSS") or {}
            scores = []
            if isinstance(cvss_data, dict):
                scores = list(cvss_data.values())
            cves.append({
                "id": cid,
                "component": comp,
                "version": version,
                "severity": str(vuln.get("Severity") or "").upper() or None,
                "cvss": _best_cvss(scores),
                "exploitability": "unknown",
                "fixed_version": str(vuln.get("FixedVersion") or "") or None,
                "description": str(vuln.get("Description") or "")[:600],
                "source": "trivy",
                "location": target[:160] or None,
            })
            if len(cves) >= limit:
                return cves
    return cves


def _parse_cve_bin_tool(data: Any, limit: int = MAX_CVES) -> List[Dict[str, Any]]:
    rows: List[Any] = []
    if isinstance(data, list):
        rows = data
    elif isinstance(data, dict):
        for key in ("cves", "vulnerabilities", "results", "data"):
            if isinstance(data.get(key), list):
                rows = data[key]
                break
    cves: List[Dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    for row in rows:
        if not isinstance(row, dict):
            continue
        cid = str(row.get("cve_number") or row.get("id") or row.get("cve") or "").strip()
        if not cid:
            continue
        comp = str(row.get("product") or row.get("component") or row.get("package") or "—")
        version = str(row.get("version") or "")
        key = (cid.upper(), comp.lower(), version.lower())
        if key in seen:
            continue
        seen.add(key)
        try:
            score = float(row.get("score")) if row.get("score") is not None else None
        except (TypeError, ValueError):
            score = None
        cves.append({
            "id": cid,
            "component": comp,
            "version": version,
            "severity": str(row.get("severity") or "").upper() or None,
            "cvss": score,
            "exploitability": "unknown",
            "fixed_version": str(row.get("fixed_version") or "") or None,
            "description": str(row.get("description") or row.get("remarks") or "")[:600],
            "source": "cve-bin-tool",
            "location": str(row.get("path") or "")[:160] or None,
        })
        if len(cves) >= limit:
            break
    return cves


def run_grype(sbom_path: str, timeout: Optional[float] = None) -> Dict[str, Any]:
    exe = tool_path("grype", ("grype",))
    if not exe:
        return {"tool": "grype", "status": "missing", "argv": [], "cves": [],
                "stderr": "", "elapsed_s": 0.0, "note": "Grype absent"}
    sbom = Path(sbom_path)
    if not sbom.is_file():
        return {"tool": "grype", "status": "error", "argv": [], "cves": [],
                "stderr": "SBOM introuvable", "elapsed_s": 0.0}
    with tempfile.NamedTemporaryFile(
            prefix="grype-", suffix=".json", delete=False) as handle:
        out_path = Path(handle.name)
    try:
        argv = [exe, f"sbom:{sbom}", "-o", "json", "--file", str(out_path), "-q"]
        result = run_command(argv, timeout=timeout or DEFAULT_TIMEOUTS["grype"])
        data = _read_json(out_path)
        # Grype peut écrire sur stdout selon les versions : second repli.
        if data is None and result.get("stdout"):
            try:
                data = json.loads(result["stdout"])
            except Exception:
                data = None
        cves = _parse_grype(data) if data is not None else []
        result.update({"tool": "grype", "cves": cves, "count": len(cves),
                       "source": "grype"})
        if cves:
            result["status"] = "ok" if result["status"] == "ok" else "partial"
        elif result["status"] == "ok":
            result["status"] = "partial"
            result["note"] = "aucune correspondance CVE"
        return result
    finally:
        out_path.unlink(missing_ok=True)


def run_trivy(target_dir: str, timeout: Optional[float] = None) -> Dict[str, Any]:
    exe = tool_path("trivy", ("trivy",))
    if not exe:
        return {"tool": "trivy", "status": "missing", "argv": [], "cves": [],
                "stderr": "", "elapsed_s": 0.0, "note": "Trivy absent"}
    root = Path(target_dir)
    if not root.is_dir():
        return {"tool": "trivy", "status": "error", "argv": [], "cves": [],
                "stderr": "racine invalide", "elapsed_s": 0.0}
    with tempfile.NamedTemporaryFile(
            prefix="trivy-", suffix=".json", delete=False) as handle:
        out_path = Path(handle.name)
    try:
        argv = [exe, "fs", "--format", "json", "--output", str(out_path),
                "--quiet", "--scanners", "vuln", "--skip-db-update", str(root)]
        result = run_command(argv, timeout=timeout or DEFAULT_TIMEOUTS["trivy"])
        data = _read_json(out_path)
        cves = _parse_trivy(data) if data is not None else []
        result.update({"tool": "trivy", "cves": cves, "count": len(cves),
                       "source": "trivy"})
        if cves:
            result["status"] = "ok" if result["status"] == "ok" else "partial"
        elif result["status"] == "ok":
            result["status"] = "partial"
            result["note"] = "aucune correspondance CVE"
        return result
    finally:
        out_path.unlink(missing_ok=True)


def run_cve_bin_tool(target_dir: str, timeout: Optional[float] = None) -> Dict[str, Any]:
    exe = tool_path("cve-bin-tool", ("cve-bin-tool",))
    if not exe:
        return {"tool": "cve-bin-tool", "status": "missing", "argv": [], "cves": [],
                "stderr": "", "elapsed_s": 0.0, "note": "cve-bin-tool absent"}
    root = Path(target_dir)
    if not root.is_dir():
        return {"tool": "cve-bin-tool", "status": "error", "argv": [], "cves": [],
                "stderr": "racine invalide", "elapsed_s": 0.0}
    with tempfile.NamedTemporaryFile(
            prefix="cvebin-", suffix=".json", delete=False) as handle:
        out_path = Path(handle.name)
    try:
        argv = [exe, "--format", "json", "--output-file", str(out_path),
                "--quiet", str(root)]
        result = run_command(argv, timeout=timeout or DEFAULT_TIMEOUTS["cve-bin-tool"])
        data = _read_json(out_path)
        cves = _parse_cve_bin_tool(data) if data is not None else []
        result.update({"tool": "cve-bin-tool", "cves": cves, "count": len(cves),
                       "source": "cve-bin-tool"})
        if cves:
            result["status"] = "ok" if result["status"] == "ok" else "partial"
        elif result["status"] == "ok":
            result["status"] = "partial"
            result["note"] = "aucune correspondance CVE"
        return result
    finally:
        out_path.unlink(missing_ok=True)


def scan_cves(root_dir: str, sbom_path: Optional[str] = None,
              timeout: Optional[float] = None) -> Dict[str, Any]:
    """Choisit le meilleur scanner disponible et renvoie ses CVE normalisées."""
    candidates: List[tuple[str, Any]] = []
    if sbom_path and tool_path("grype", ("grype",)):
        candidates.append(("grype", lambda: run_grype(sbom_path, timeout=timeout)))
    if tool_path("trivy", ("trivy",)):
        candidates.append(("trivy", lambda: run_trivy(root_dir, timeout=timeout)))
    if tool_path("cve-bin-tool", ("cve-bin-tool",)):
        candidates.append((
            "cve-bin-tool",
            lambda: run_cve_bin_tool(root_dir, timeout=timeout)))
    if not candidates:
        return {"source": "", "cves": [], "runs": [], "count": 0,
                "note": "aucun scanner CVE externe (Grype/Trivy/cve-bin-tool)"}
    runs: List[Dict[str, Any]] = []
    failures: List[str] = []
    for source, runner in candidates:
        result = runner()
        runs.append(summarize_run(result))
        if result.get("status") in ("ok", "partial"):
            return {"source": source, "cves": result.get("cves") or [],
                    "runs": runs, "count": result.get("count", 0)}
        # Moteur en erreur/timeout (ex. base absente ou expirée) : on le
        # consigne et on tente le moteur suivant au lieu de tout abandonner.
        detail = _tail(result.get("stderr") or result.get("note") or "", 160)
        failures.append(f"{source}: {result.get('status')}"
                        + (f" ({detail})" if detail else ""))
    return {"source": "", "cves": [], "runs": runs, "count": 0,
            "note": "aucun moteur CVE exploitable — " + " ; ".join(failures)}


# ─────────────────────────────────────────────────────────────────────────────
# capa / FLOSS — reverse et chaînes obfusquées
# ─────────────────────────────────────────────────────────────────────────────

_CAPABILITY_HIGH_INTEREST = re.compile(
    r"(?i)(credential|password|encrypt|decrypt|c2|command|shell|inject|"
    r"persist|anti-analysis|evasion|keylog|ransom|exploit|privilege)")


def parse_capa(document: Any, source_path: str = "",
               limit: int = 60) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    rules = document.get("rules") if isinstance(document, dict) else None
    for name, rule in (rules or {}).items():
        if not isinstance(rule, dict) or len(findings) >= limit:
            continue
        meta = rule.get("meta") or {}
        rule_name = str(meta.get("name") or name)
        namespace = str(meta.get("namespace") or "")
        attacks = meta.get("att&ck") or []
        if isinstance(attacks, dict):
            attacks = list(attacks)
        severity = "MEDIUM" if _CAPABILITY_HIGH_INTEREST.search(
            f"{rule_name} {namespace}") else "INFO"
        findings.append({
            "type": f"Capacité (capa) : {rule_name}"[:160],
            "severity": severity,
            "description": f"{rule_name} [{namespace}]"[:400],
            "location": {"file": source_path} if source_path else {},
            "evidence": {"rule": name, "attck": [str(a) for a in attacks][:6]},
            "recommendation": "Vérifier la légitimité de cette capacité dans le contexte du produit.",
            "tool": "capa",
        })
    return findings


def run_capa(binary_path: str, timeout: Optional[float] = None) -> Dict[str, Any]:
    exe = tool_path("capa", ("capa",))
    if not exe:
        return {"tool": "capa", "status": "missing", "argv": [], "findings": [],
                "stderr": "", "elapsed_s": 0.0, "note": "capa absent"}
    binary = Path(binary_path)
    if not binary.is_file():
        return {"tool": "capa", "status": "error", "argv": [], "findings": [],
                "stderr": "binaire introuvable", "elapsed_s": 0.0}
    with tempfile.NamedTemporaryFile(
            prefix="capa-", suffix=".json", delete=False) as handle:
        out_path = Path(handle.name)
    try:
        argv = [exe, "-j", str(binary)]
        result = run_command(argv, timeout=timeout or DEFAULT_TIMEOUTS["capa"],
                             stdout_path=out_path)
        data = _read_json(out_path)
        if data is None and result.get("stdout"):
            try:
                data = json.loads(result["stdout"])
            except Exception:
                data = None
        findings = parse_capa(data, source_path=binary.name) if data is not None else []
        result.update({"tool": "capa", "findings": findings,
                       "count": len(findings)})
        if findings:
            result["status"] = "ok" if result["status"] == "ok" else "partial"
        elif result["status"] == "ok":
            result["status"] = "partial"
            result["note"] = "aucune capacité détectée"
        return result
    finally:
        out_path.unlink(missing_ok=True)


def parse_floss(document: Any, limit: int = 1500) -> List[str]:
    values: List[str] = []
    seen: set[str] = set()
    if not isinstance(document, dict):
        return values
    blocks = document.get("strings")
    if isinstance(blocks, list):          # anciennes versions
        blocks = {"static": blocks}
    if not isinstance(blocks, dict):
        return values
    for key in ("decoded", "stack", "tight", "static"):
        for item in blocks.get(key) or []:
            if isinstance(item, dict):
                value = item.get("string") or item.get("value")
            else:
                value = item
            if not value:
                continue
            text = str(value)
            if text in seen:
                continue
            seen.add(text)
            values.append(text)
            if len(values) >= limit:
                return values
    return values


def run_floss(binary_path: str, timeout: Optional[float] = None) -> Dict[str, Any]:
    exe = tool_path("floss", ("floss",))
    if not exe:
        return {"tool": "floss", "status": "missing", "argv": [], "strings": [],
                "stderr": "", "elapsed_s": 0.0, "note": "FLOSS absent"}
    binary = Path(binary_path)
    if not binary.is_file():
        return {"tool": "floss", "status": "error", "argv": [], "strings": [],
                "stderr": "binaire introuvable", "elapsed_s": 0.0}
    with tempfile.NamedTemporaryFile(
            prefix="floss-", suffix=".json", delete=False) as handle:
        out_path = Path(handle.name)
    try:
        argv = [exe, "-j", str(binary)]
        result = run_command(argv, timeout=timeout or DEFAULT_TIMEOUTS["floss"],
                             stdout_path=out_path)
        data = _read_json(out_path)
        if data is None and result.get("stdout"):
            try:
                data = json.loads(result["stdout"])
            except Exception:
                data = None
        values = parse_floss(data) if data is not None else []
        result.update({"tool": "floss", "strings": values, "count": len(values)})
        if values:
            result["status"] = "ok" if result["status"] == "ok" else "partial"
        elif result["status"] == "ok":
            result["status"] = "partial"
            result["note"] = "aucune chaîne décodée"
        return result
    finally:
        out_path.unlink(missing_ok=True)


def pick_analysis_binaries(root: Path, inventory: Sequence[tuple[Path, int]],
                           limit: int = 3, max_size: int = 8 * 1024 * 1024
                           ) -> List[Path]:
    """Sélectionne quelques ELF/PE de la racine extraite pour capa/FLOSS."""
    picked: List[Path] = []
    checks = 0
    for path, size in inventory:
        if len(picked) >= limit or checks >= 500:
            break
        if size <= 0 or size > max_size or path.is_symlink():
            continue
        checks += 1
        try:
            with path.open("rb") as handle:
                magic = handle.read(4)
        except OSError:
            continue
        if magic == b"\x7fELF" or magic[:2] == b"MZ":
            picked.append(path)
    return picked


# ─────────────────────────────────────────────────────────────────────────────
# État de la chaîne
# ─────────────────────────────────────────────────────────────────────────────

def toolchain_status(refresh: bool = False) -> List[Dict[str, Any]]:
    """État, licence et rôle des outils de la chaîne firmware."""
    from modules.integration.tool_manager import ToolManager

    manager = ToolManager()
    rows = {row["key"]: row for row in manager.inspect(refresh=refresh)}
    out: List[Dict[str, Any]] = []
    for key in TOOLCHAIN_KEYS:
        row = rows.get(key) or {}
        out.append({
            "key": key,
            "present": bool(row.get("present")),
            "path": row.get("path"),
            "version": row.get("version"),
            "license": row.get("license") or "unknown",
            "homepage": row.get("homepage") or "",
            "role": row.get("purpose") or "",
            "category": row.get("category") or "firmware",
            "capabilities": row.get("capabilities") or [],
            "install_hint": row.get("install_hint") or "",
        })
    return out


def deep_chain_available() -> Dict[str, bool]:
    return {
        "unblob": bool(tool_path("unblob", ("unblob",))),
        "syft": bool(tool_path("syft", ("syft",))),
        "grype": bool(tool_path("grype", ("grype",))),
        "trivy": bool(tool_path("trivy", ("trivy",))),
        "cve-bin-tool": bool(tool_path("cve-bin-tool", ("cve-bin-tool",))),
        "capa": bool(tool_path("capa", ("capa",))),
        "floss": bool(tool_path("floss", ("floss",))),
    }
