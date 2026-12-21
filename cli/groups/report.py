"""Reporting group - v7.1 PRO."""
from __future__ import annotations
from pathlib import Path
import json
import os
import re
from typing import Any, Optional

import click
from rich.panel import Panel
from rich.table import Table
from rich import box
from .helpers import console, section, info, ok, warn, spinner
import sys
sys.path.insert(0, str(Path(__file__).parent.parent.parent))

@click.group()
def report():
    """📄 Reporting - JIRA, DefectDojo, GitHub Issues, MITRE ATT&CK, PDF, HTML, SARIF."""

@report.command("jira")
@click.argument("findings_file", type=click.Path(exists=True, dir_okay=False))
@click.option("--project", default="SEC", show_default=True, help="JIRA project key")
@click.option("--output", type=click.Path(dir_okay=False), help="Output JSON file")
@click.option("--json-output", is_flag=True)
def report_jira(findings_file, project, output, json_output):
    """Export findings to JIRA format."""
    from modules.reporting.jira_exporter import JIRAExporter

    try:
        data = json.loads(Path(findings_file).read_text())
        findings = data.get("findings", []) if isinstance(data, dict) else data if isinstance(data, list) else []
    except Exception as e:
        raise click.ClickException(f"Failed to load findings: {e}")

    exporter = JIRAExporter(project_key=project)
    result = exporter.export_json(findings, output_path=output)

    if json_output:
        click.echo(json.dumps(result, ensure_ascii=False, indent=2, default=str))
        return

    section("JIRA EXPORT")
    t = Table(box=box.SIMPLE, show_header=False, padding=(0, 3))
    t.add_column(style="dim cyan", width=18)
    t.add_column(style="bold white")
    t.add_row("Project", project)
    t.add_row("Issues", str(result.get("total_issues", 0)))
    t.add_row("Output", result.get("output_path", "preview only"))
    console.print(Panel(t, title="[bold]JIRA Export[/]", border_style="blue"))

@report.command("defectdojo")
@click.argument("findings_file", type=click.Path(exists=True, dir_okay=False))
@click.option("--json-output", is_flag=True)
def report_defectdojo(findings_file, json_output):
    """Export to DefectDojo format."""
    from modules.reporting.jira_exporter import DefectDojoExporter

    try:
        data = json.loads(Path(findings_file).read_text())
        findings = data.get("findings", []) if isinstance(data, dict) else data if isinstance(data, list) else []
    except Exception as e:
        raise click.ClickException(f"Failed to load: {e}")

    exporter = DefectDojoExporter()
    result = exporter.export_json(findings)

    if json_output:
        click.echo(json.dumps(result, ensure_ascii=False, indent=2, default=str))
        return

    section("DEFECTDOJO EXPORT")
    console.print(Panel(f"Total: {result.get('total_findings',0)} findings", title="[bold]DefectDojo[/]", border_style="blue"))

@report.command("mitre")
@click.argument("findings_file", type=click.Path(exists=True, dir_okay=False))
@click.option("--output", type=click.Path(dir_okay=False), help="Output layer JSON file")
@click.option("--json-output", is_flag=True)
def report_mitre(findings_file, output, json_output):
    """Generate MITRE ATT&CK Navigator layer."""
    from modules.reporting.jira_exporter import MITRENavigatorExporter

    try:
        data = json.loads(Path(findings_file).read_text())
        findings = data.get("findings", []) if isinstance(data, dict) else data if isinstance(data, list) else []
    except Exception as e:
        raise click.ClickException(f"Failed to load: {e}")

    exporter = MITRENavigatorExporter()
    result = exporter.generate_layer(findings)

    if output:
        try:
            Path(output).parent.mkdir(parents=True, exist_ok=True)
            Path(output).write_text(json.dumps(result.get("layer", {}), indent=2))
            info(f"Layer written to {output} - import in https://mitre-attack.github.io/attack-navigator/")
        except Exception as e:
            warn(f"Failed to write: {e}")

    if json_output:
        click.echo(json.dumps(result, ensure_ascii=False, indent=2, default=str))
        return

    section("MITRE ATT&CK NAVIGATOR")
    t = Table(box=box.SIMPLE, show_header=False, padding=(0, 3))
    t.add_column(style="dim cyan", width=18)
    t.add_column(style="bold white")
    t.add_row("Techniques", str(result.get("technique_count", 0)))
    t.add_row("Output", output or "No file")
    console.print(Panel(t, title="[bold]MITRE ATT&CK[/]", border_style="red"))

    layer = result.get("layer", {})
    techniques = layer.get("techniques", [])[:10]
    if techniques:
        tt = Table(box=box.SIMPLE, title="Techniques")
        tt.add_column("ID", style="cyan")
        tt.add_column("Score", style="white")
        tt.add_column("Comment", style="dim")
        for tech in techniques:
            tt.add_row(tech.get("techniqueID",""), str(tech.get("score","")), tech.get("comment","")[:60])
        console.print(tt)

@report.command("pdf")
@click.argument("findings_file", type=click.Path(exists=True, dir_okay=False))
@click.option("--target", default="unknown", help="Target name")
@click.option("--output", type=click.Path(dir_okay=False), default="report.pdf", show_default=True)
@click.option("--format", "fmt", type=click.Choice(["pdf", "html", "md"]), default="pdf", show_default=True)
def report_pdf(findings_file, target, output, fmt):
    """Generate PDF/HTML/Markdown report."""
    from modules.reporting.pdf_reporter import PDFReporter

    try:
        data = json.loads(Path(findings_file).read_text())
        findings = data.get("findings", []) if isinstance(data, dict) else data if isinstance(data, list) else []
    except Exception as e:
        raise click.ClickException(f"Failed to load: {e}")

    reporter = PDFReporter()

    with spinner(f"Generating {fmt.upper()} report..."):
        if fmt == "pdf":
            result = reporter.generate_pdf(findings, target, output)
        elif fmt == "html":
            result = reporter.generate_html(findings, target, output)
        else:
            result = reporter.save_markdown(findings, target, output)

    section(f"{fmt.upper()} REPORT")
    t = Table(box=box.SIMPLE, show_header=False, padding=(0, 3))
    t.add_column(style="dim cyan", width=18)
    t.add_column(style="bold white")
    t.add_row("Format", result.get("format", fmt))
    t.add_row("Path", result.get("path", output))
    t.add_row("Status", result.get("status", ""))
    console.print(Panel(t, title=f"[bold]{fmt.upper()} Report[/]", border_style="green"))

    if result.get("status") == "ok":
        info(f"Report saved: {result.get('path')}")


_ANON_META = {
    "client": "Client témoin (anonymisé)",
    "mission_ref": "SAL-EXEMPLE-000",
    "author": "Équipe SALOMON",
    "classification": "Exemple public — anonymisé",
}


def _anonymize(data, metadata):
    """Anonymise un rapport type : identité client et chemins, pas les preuves."""
    from modules.reporting.salomon_report import _file_hashes

    metadata = {**metadata, **_ANON_META}
    firmware = data.get("firmware")
    if isinstance(firmware, dict):
        path = firmware.get("path")
        if path and not firmware.get("sha256"):
            firmware.update(_file_hashes(str(path)))
        if path:
            firmware["path"] = Path(str(path)).name
    if data.get("target"):
        data["target"] = Path(str(data["target"])).name
    return data, metadata


def _salomon_summary(result, target):
    """Affiche le récapitulatif d'un rapport SALOMON (offre et type de cible)."""
    stats = result.get("stats") or {}
    counts = stats.get("conformity_counts") or {}
    offer_label = stats.get("offer_label") or "Pré-audit CRA"
    offensive = stats.get("offer") in ("intrusion", "reverse")
    section(f"RAPPORT SALOMON — {offer_label.upper()}")
    t = Table(box=box.SIMPLE, show_header=False, padding=(0, 3))
    t.add_column(style="dim cyan", width=22)
    t.add_column(style="bold white")
    t.add_row("Offre", offer_label)
    t.add_row("Type de cible", str(stats.get("target_label") or "—"))
    t.add_row("Cible", str(target))
    t.add_row("Composants (SBOM)", str(stats.get("components", 0)))
    t.add_row("CVE / exploitables", f"{stats.get('cves', 0)} / {stats.get('reachable_cves', 0)}")
    t.add_row("Secrets / crypto", f"{stats.get('secrets', 0)} / {stats.get('crypto', 0)}")
    if offensive:
        t.add_row("Constats", str(stats.get("findings", 0)))
    else:
        from modules.reporting.salomon_report import _MIN_COVERAGE

        coverage = stats.get("coverage")
        score = stats.get("conformity_score")
        coverage_txt = ""
        if coverage is not None:
            coverage_txt = (f"  (couverture {coverage} % — "
                            f"{stats.get('evaluated', 0)}/{stats.get('requirements', 0)})")
        if coverage is not None and coverage < _MIN_COVERAGE:
            score_txt = f"non publié{coverage_txt}"
        else:
            score_txt = (f"{score if score is not None else '—'} / 100"
                         + coverage_txt)
        t.add_row("Score de conformité", score_txt)
        t.add_row("Conforme / partiel / non conforme",
                  f"{counts.get('Conforme', 0)} / {counts.get('Partiel', 0)} / {counts.get('Non conforme', 0)}")
        t.add_row("Non évalué / à vérifier",
                  f"{counts.get('Non évalué', 0)} / {counts.get('À vérifier', 0)}")
    t.add_row("Verdict", str(stats.get("verdict", "—")))
    t.add_row("Format", str(result.get("format", "pdf")))
    t.add_row("Fichier", str(result.get("path", "")))
    if result.get("sbom"):
        t.add_row("SBOM CycloneDX", str(result["sbom"].get("path")))
    if result.get("fallback"):
        t.add_row("Note", "PDF indisponible — Markdown généré")
    panel_title = ("Intrusion autorisée · Reverse · Bas niveau embarqué" if offensive
                   else "Pré-audit CRA · ETSI EN 303 645 · IEC 62443")
    console.print(Panel(t, title=f"[bold]{panel_title}[/]", border_style="green"))
    info(f"Rapport enregistré: {result.get('path')}")


_SALOMON_OFFERS = ["preaudit", "approfondi", "intrusion", "reverse"]
_SALOMON_TARGET_TYPES = [
    "firmware", "driver", "kernel", "protocole", "binaire", "embarque", "industriel",
]


def _salomon_load_meta(metadata_path, offer=None, target_type=None):
    """Charge les métadonnées de mission ; les options CLI sont prioritaires."""
    meta = {}
    if metadata_path:
        try:
            meta = json.loads(Path(metadata_path).read_text(encoding="utf-8"))
        except Exception as exc:
            raise click.ClickException(f"Métadonnées illisibles: {exc}")
    if offer:
        meta["offer"] = offer
    if target_type:
        meta["target_type"] = target_type
    return meta


def _find_kernel_version_info(data: bytes) -> tuple[str, str]:
    """Version du noyau et sa source (bannière, uImage, FIT, Android, vermagic, compressé)."""
    import lzma
    import struct
    import zlib

    if not data:
        return "", ""

    direct = re.search(rb"Linux version (\d+\.\d+(?:\.\d+)?)", data)
    if direct:
        return direct.group(1).decode(), "kernel-banner"

    vermagic = re.search(rb"vermagic=(\d+\.\d+(?:\.\d+)?)", data)
    if vermagic:
        return vermagic.group(1).decode(), "vermagic"

    # En-tête uImage legacy (magic 27051956) : le champ nom (offset 32, 32 octets)
    # contient ex. "MIPS OpenWrt Linux-5.15.167".
    start = 0
    for _ in range(5):
        idx = data.find(b"\x27\x05\x19\x56", start)
        if idx < 0 or idx + 64 > len(data):
            break
        name_field = data[idx + 32:idx + 64].split(b"\x00")[0]
        match = re.search(rb"Linux-(\d+\.\d+(?:\.\d+)?)", name_field)
        if match:
            return match.group(1).decode(), "uimage-header"
        start = idx + 4

    # Image FIT / FDT / DTB (magic 0xd00dfeed) : propriétés texte (description, kernel-version).
    start = 0
    for _ in range(5):
        idx = data.find(b"\xd0\x0d\xfe\xed", start)
        if idx < 0 or idx + 40 > len(data):
            break
        totalsize = struct.unpack_from(">I", data, idx + 4)[0]
        win_len = min(len(data) - idx, max(4096, min(totalsize, 4 * 1024 * 1024)))
        fdt_win = data[idx:idx + win_len]
        for pat in (
            rb"Linux[- ](\d+\.\d+(?:\.\d+)?)",
            rb"Linux version (\d+\.\d+(?:\.\d+)?)",
            rb"kernel[-_ ]?version[\x00:=\s]+(\d+\.\d+(?:\.\d+)?)",
        ):
            m = re.search(pat, fdt_win)
            if m:
                return m.group(1).decode(), "fit-dtb"
        start = idx + 4

    # Android boot image (magic "ANDROID!") : header v0..v4 (name/cmdline + noyau embarqué).
    idx = data.find(b"ANDROID!")
    if idx >= 0 and idx + 64 <= len(data):
        kernel_size = struct.unpack_from("<I", data, idx + 8)[0]
        page_size = struct.unpack_from("<I", data, idx + 36)[0]
        # v3/v4 placent header_version en +40 et page_size implicite = 4096.
        hdr_ver = struct.unpack_from("<I", data, idx + 40)[0] if idx + 44 <= len(data) else 0
        hdr_slice = data[idx:min(len(data), idx + 1632)]
        for pat in (
            rb"Linux[- ](?:version\s+)?(\d+\.\d+(?:\.\d+)?)",
            rb"kernel[-_ ]?version[=:\s]+(\d+\.\d+(?:\.\d+)?)",
        ):
            m = re.search(pat, hdr_slice)
            if m:
                return m.group(1).decode(), "android-boot"
        if hdr_ver in (3, 4) or page_size not in (512, 1024, 2048, 4096, 8192, 16384):
            page_size = 4096
        k_start = idx + page_size
        if kernel_size > 0 and k_start < len(data):
            k_end = min(len(data), k_start + min(kernel_size, 32 * 1024 * 1024))
            kv, _ksrc = _find_kernel_version_info(data[k_start:k_end])
            if kv:
                return kv, "android-boot"

    cap = 48 * 1024 * 1024

    def _offsets(needle: bytes, limit: int) -> list[int]:
        out = []
        pos = 0
        while len(out) < limit:
            hit = data.find(needle, pos)
            if hit < 0:
                break
            out.append(hit)
            pos = hit + 1
        return out

    candidates: list[tuple[str, int]] = []
    candidates += [("gzip", o) for o in _offsets(b"\x1f\x8b\x08", 12)]
    candidates += [("xz", o) for o in _offsets(b"\xfd7zXZ\x00", 12)]
    lzma_starts = {0, 64} | set(_offsets(b"\x5d\x00", 8))
    candidates += [("lzma", o) for o in sorted(lzma_starts) if o < len(data)]

    view_all = memoryview(data)
    for kind, offset in candidates[:40]:
        try:
            if kind == "gzip":
                decomp = zlib.decompressobj(31)
            elif kind == "xz":
                decomp = lzma.LZMADecompressor(format=lzma.FORMAT_XZ)
            else:
                decomp = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
        except Exception:
            continue
        produced = 0
        pos = offset
        found = ""
        try:
            while pos < len(data) and produced < cap:
                chunk = view_all[pos:pos + 262144]
                pos += len(chunk)
                out = decomp.decompress(chunk, cap - produced)
                if out:
                    produced += len(out)
                    match = re.search(rb"Linux version (\d+\.\d+(?:\.\d+)?)", out)
                    if match:
                        found = match.group(1).decode()
                        break
                if getattr(decomp, "eof", False):
                    break
        except Exception:
            continue
        if found:
            return found, "kernel-payload"
    return "", ""


def _find_kernel_version(data: bytes) -> str:
    """Version du noyau depuis un payload compressé, uImage, FIT, Android ou vermagic."""
    return _find_kernel_version_info(data)[0]


# Motifs web/logique sur fichiers extraits (scripts, pages, configs).
# Complètent FIRMWARE_VULN_PATTERNS qui, lui, vise les chaînes binaires.
_WEB_PATTERNS = [
    (r"os\.execute\s*\(", "HIGH", "Web: exécution de commande Lua (os.execute)"),
    (r"io\.popen\s*\(", "HIGH", "Web: exécution de commande Lua (io.popen)"),
    (r"\bsystem\s*\([^)]*\$", "CRITICAL", "Web: appel système avec entrée concaténée"),
    (r"echo\s+\$_(?:GET|POST|REQUEST|SERVER)", "HIGH", "Web: écho PHP non échappé (_GET/_POST)"),
    (r"innerHTML\s*=", "MEDIUM", "Web: innerHTML (XSS potentielle)"),
    (r"document\.write\s*\(", "MEDIUM", "Web: document.write (XSS potentielle)"),
    (r"(?i)Access-Control-Allow-Origin\s*:\s*\*", "MEDIUM", "Web: CORS wildcard (*)"),
    (r"(?i)<allow-access-from\s+domain\s*=\s*\"\*\"", "MEDIUM", "Web: crossdomain permissif"),
]


def _squashfs_not_extracted(inventory, root) -> bool:
    """True si un blob SquashFS est présent mais qu'aucune racine n'en est sortie.

    Cas typique : SquashFS LZMA sur une machine sans `sasquatch` — le rapport
    doit le dire au lieu d'afficher une extraction « réussie » trompeuse.
    """
    has_blob = False
    has_root = False
    for path, _size in inventory:
        rel = str(path.relative_to(root)) if root in path.parents or path.is_relative_to(root) else str(path)
        _parts = Path(rel).parts
        if ("squashfs-root" in rel or rel.startswith("rootfs-")
                or any(p.endswith("_extract") and "squashfs" in p for p in _parts[:-1])):
            # binwalk → squashfs-root/ ; unblob + post-traitement → *.squashfs*_extract/
            # (le dossier de carving unblob, « <image>_extract/ », ne compte pas)
            has_root = True
        if not has_blob:
            try:
                with open(path, "rb") as fh:
                    if fh.read(4) in (b"hsqs", b"sqsh"):
                        has_blob = True
            except OSError:
                continue
    return has_blob and not has_root


_ARCHIVE_MAGICS = (
    b"PK\x03\x04",           # ZIP (y compris .fpg, .efu, .evf constructeurs)
    b"\x1f\x8b",             # gzip
    b"BZh",                  # bzip2
    b"\xfd7zXZ\x00",         # xz
    b"7z\xbc\xaf\x27\x1c",   # 7-Zip
    b"Rar!\x1a\x07",         # RAR
)


def _nested_archives(inventory, root, limit: int = 5,
                     exclude_size: int | None = None) -> list[str]:
    """Archives encore compressées après extraction (ZIP dans ZIP, `.fpg`…).

    binwalk n'est pas récursif : une archive constructeur peut contenir une
    seconde archive, elle-même porteuse du firmware. Le rapport doit le dire,
    sinon un SBOM vide laisse croire que le firmware ne contient rien.
    `exclude_size` écarte la copie de l'archive source produite par binwalk.
    """
    found: list[str] = []
    scanned = 0
    for path, size in inventory:
        if len(found) >= limit or scanned >= 4000:
            break
        if size < 512 or size > 1024 * 1024 * 1024 or size == exclude_size:
            continue
        scanned += 1
        try:
            with open(path, "rb") as fh:
                head = fh.read(8)
        except OSError:
            continue
        if any(head.startswith(magic) for magic in _ARCHIVE_MAGICS):
            try:
                rel = str(path.relative_to(root))
            except ValueError:
                rel = str(path)
            found.append(rel)
    return found


_ROOTFS_DIRS = {"etc", "bin", "sbin", "lib", "lib64", "usr", "var", "opt", "root", "home"}
_ROOTFS_FILES = {
    "os-release", "openwrt_release", "openwrt_version", "passwd", "shadow", "group",
    "inittab", "fstab", "rcs", "installed", "status", "busybox",
}


def _rootfs_present(inventory, root) -> bool:
    """True si l'extraction contient une arborescence de système racine Unix.

    Un firmware monolithique (PJL/RFU d'imprimante, blob propriétaire) peut
    produire des dizaines de payloads sans jamais livrer de racine : le rapport
    doit le dire pour ne pas laisser croire à un inventaire logiciel établi.
    """
    for path, _size in inventory:
        try:
            parts = path.relative_to(root).parts
        except ValueError:
            parts = path.parts
        if any(part.lower() in _ROOTFS_DIRS for part in parts[:-1]):
            return True
        if path.name.lower() in _ROOTFS_FILES:
            return True
    return False



def _check_tmpdir_space(needed_bytes: int, warnings: list[str]) -> Optional[str]:
    """Vérifie l'espace libre de TMPDIR (avertit sur petit tmpfs, repli si possible)."""
    import shutil
    import tempfile

    tmp_dir = tempfile.gettempdir()
    try:
        free = shutil.disk_usage(tmp_dir).free
    except OSError:
        return None
    if free >= needed_bytes:
        return None
    warnings.append(
        f"TMPDIR ({tmp_dir}) espace libre faible "
        f"({free // (1024 * 1024)} Mio < {needed_bytes // (1024 * 1024)} Mio conseillés)."
    )
    if not os.environ.get("TMPDIR"):
        fallback = Path.home() / ".r3con" / "tmp"
        try:
            fallback.mkdir(parents=True, exist_ok=True)
            if shutil.disk_usage(fallback).free > free:
                warnings.append(f"Repli temporaire sur {fallback}.")
                return str(fallback)
        except OSError:
            pass
    return None


def _build_salomon_target_payload(target_path, max_strings, target_type="firmware",
                                  offer="preaudit", deep=False, tool_timeout=None):
    """Analyse bas niveau d'une cible (firmware, pilote, noyau, binaire, protocole…).

    Chaîne : identification → extraction (unblob/binwalk) → SBOM (racine,
    Syft, bannières) → CVE (OSV local + scanners externes) → secrets → crypto.
    Aucune exécution de la cible, analyse locale uniquement. ``deep`` active
    la chaîne d'outils externes disponibles sans jamais en installer.
    """
    import re
    import shutil
    import tempfile
    import time

    from core.__version__ import __version__ as r3con_version
    from modules.firmware.component_extractor import (
        extract_components,
        extract_rootfs_components,
        merge_components,
    )
    from modules.firmware.firmware_analyzer import (
        FIRMWARE_VULN_PATTERNS,
        FirmwareAnalyzer,
        scan_web_script,
    )
    from modules.reporting.salomon_report import _file_hashes
    from modules.integration import firmware_toolchain as ft
    from modules.integration import firmstrike_bridge as fsb

    tools_diag = FirmwareAnalyzer.tools_status()
    runtime_warnings: list[str] = list(tools_diag.get("warnings") or [])
    tool_runs: list[dict] = []
    deep = bool(deep)
    if deep:
        missing = [key for key, ok in ft.deep_chain_available().items() if not ok]
        if missing:
            runtime_warnings.append(
                "Chaîne profonde incomplète : " + ", ".join(missing) + " absent(s) ; "
                "les étapes concernées seront signalées « non exécutées ».")
    used_syft_sbom = False
    external_cves: list[dict] = []
    external_cve_source = ""
    firmstrike_data: dict = {}

    try:
        raw_size = Path(target_path).stat().st_size
    except OSError:
        raw_size = 0
    work_tmp_dir = _check_tmpdir_space(max(64 * 1024 * 1024, raw_size * 4), runtime_warnings)

    # Firmware livré en .gz (images OpenWrt x86, Tasmota .bin.gz…) : analyser les
    # octets compressés ne voit rien. On décompresse en flux vers un temporaire
    # (nettoyé en fin d'audit) et on analyse l'image réelle ; le chemin affiché
    # et l'empreinte restent ceux du contenu décompressé analysé.
    analysis_path = target_path
    decompressed_tmp = None
    try:
        with open(target_path, "rb") as fh:
            magic = fh.read(2)
    except OSError:
        magic = b""
    if magic == b"\x1f\x8b":
        import zlib as _zlib

        decompressed_tmp = tempfile.NamedTemporaryFile(
            prefix="salomon-decompressed-", suffix=".img",
            dir=work_tmp_dir, delete=False)
        _written = 0
        try:
            # zlib tolérant : les images officielles ont du padding après le
            # membre gzip, que le module gzip strict rejette (BadGzipFile).
            decomp = _zlib.decompressobj(31)
            with open(target_path, "rb") as src, decompressed_tmp as dst:
                while True:
                    chunk = src.read(1024 * 1024)
                    if not chunk:
                        break
                    out = decomp.decompress(chunk)
                    if out:
                        dst.write(out)
                        _written += len(out)
                        if _written > 1024 * 1024 * 1024:
                            # Image décompressée absurde : repli (rien de gardé).
                            _written = 0
                            raise ValueError("image décompressée > 1 Go refusée")
                    if decomp.eof:
                        break
                tail = decomp.flush()
                if tail:
                    dst.write(tail)
                    _written += len(tail)
            if _written == 0:
                raise ValueError("décompression gzip vide")
            analysis_path = decompressed_tmp.name
        except Exception as exc:
            if _written > 0 and decompressed_tmp.name and Path(decompressed_tmp.name).is_file():
                # Sortie partielle mais exploitable (padding final ignoré).
                analysis_path = decompressed_tmp.name
            else:
                runtime_warnings.append(f"Décompression gzip ignorée ({exc}).")
                # Ne supprimer QUE le temporaire, jamais la cible d'origine
                # (analysis_path vaut encore target_path à ce stade).
                try:
                    decompressed_tmp.close()
                except Exception:
                    pass
                try:
                    Path(decompressed_tmp.name).unlink(missing_ok=True)
                except Exception:
                    pass
                decompressed_tmp = None
                analysis_path = target_path

    fw = FirmwareAnalyzer(analysis_path)
    with spinner("Chargement de la cible"):
        if not fw.load():
            raise click.ClickException(f"Cible illisible: {target_path}")
        identify = fw.identify()
        runtime_warnings.extend(identify.get("warnings") or [])
        if analysis_path != target_path:
            # Empreintes du contenu réellement analysé (image décompressée).
            identify.update(_file_hashes(analysis_path))
        # Sur une grosse image disque (centaines de Mo), les chaînes de 6
        # caractères sont du bruit statistique : on monte le seuil à 8.
        fw.extract_strings(min_len=8 if fw.size > 64 * 1024 * 1024 else 6, max_strings=max_strings)
        strings = (fw.strings or [])[:max_strings]
        # --max-strings doit aussi borner scan_vulns/find_interesting_paths :
        # sans cela, une grosse image paie le coût complet sur toutes les chaînes.
        fw.strings = strings
        # Bannière noyau depuis les payloads compressés, uImage, FIT, Android, vermagic :
        # en streaming (gros firmware), on lit une fenêtre bornée de 32 Mio.
        kernel_probe = fw.data if not fw.streaming else fw._read_slice(0, 32 * 1024 * 1024)
        kernel_version, kernel_source = _find_kernel_version_info(kernel_probe or b"")
        if kernel_version:
            strings = [*strings, {"value": f"Linux version {kernel_version}",
                                  "category": "", "hex": "0x0", "offset": 0}]
            fw.strings = strings

    with spinner("Reconstruction du SBOM et analyse"):
        components = extract_components(strings)
        if kernel_version and kernel_source:
            kconf = 0.90 if kernel_source in ("uimage-header", "fit-dtb", "android-boot", "vermagic", "proc-version") else 0.70
            components = merge_components([{
                "name": "linux-kernel",
                "version": kernel_version,
                "ecosystem": "generic",
                "purl": f"pkg:generic/linux-kernel@{kernel_version}",
                "source": kernel_source,
                "confidence": kconf,
                "evidence": f"Linux {kernel_version} ({kernel_source})",
            }], components)
        findings = fw.scan_vulns()
        paths = fw.find_interesting_paths()
        entropy = fw.entropy_map()
        high_entropy = [r for r in entropy if r.get("entropy", 0) >= 7.0]
        summary = dict(identify)

        secrets = []
        assign_re = re.compile(
            r"(?i)(?:password|passwd|secret|token|api[_-]?key|credentials?)\s*[:=]\s*(\S+)")
        seen_secret_values: set[str] = set()
        for entry in strings:
            category = str(entry.get("category") or "")
            if category not in ("credential", "private_key"):
                continue
            value = str(entry.get("value") or "")
            # Anti faux positifs : un chemin /etc/passwd, le mot "key" isolé ou un
            # format "password=%s" (template d'interface, ex. Tasmota) ne sont pas
            # des secrets. Seule une vraie affectation ou une clé privée compte.
            if category != "private_key" and not value.startswith("-----BEGIN"):
                assign_match = assign_re.search(value)
                rhs = assign_match.group(1) if assign_match else ""
                rhs_clean = rhs.strip("\"'")
                if (not assign_match
                        or rhs.startswith(("%", "<", "{", "$", "[", "*"))
                        or rhs_clean.lower() in ("", "null", "none", "false", "true")):
                    continue
            if value in seen_secret_values:
                continue
            seen_secret_values.add(value)
            secrets.append({
                "type": "Secret: " + ("clé privée" if category == "private_key" else "identifiant"),
                "severity": "CRITICAL" if category == "private_key" else "HIGH",
                "description": "Chaîne assimilable à un secret dans la cible.",
                "match": entry.get("value"),
                "location": entry.get("hex"),
                "recommendation": "Révoquer et déplacer vers un stockage protégé.",
            })

        crypto = []
        try:
            from modules.advanced.crypto_checker import CryptoChecker
            blob = "\n".join(str(s.get("value") or "") for s in strings[:20000])
            crypto = CryptoChecker().analyze(blob)[:80]
        except Exception:
            crypto = []

    # Un firmware vendor est compressé (noyau LZMA, racine SquashFS…) : les
    # chaînes brutes ne voient presque rien. On extrait avec binwalk quand il
    # est disponible, puis on analyse les fichiers extraits (noyau décompressé,
    # modules .ko/.sys, scripts, binaires, paquets opkg/apk/dpkg, libs) avec
    # un budget taille/temps borné.
    extraction_info: dict[str, Any] = {
        "method": "analyse directe (sans extraction)",
        "success": False,
        "warnings": list(runtime_warnings),
    }
    extracted = {"files": 0, "total_size": 0, "kernel_modules": [], "samples": []}
    used_rootfs_sbom = False
    if fw.size >= 256 * 1024:
        extract_dir = None
        try:
            extract_dir = tempfile.mkdtemp(prefix="salomon-extract-", dir=work_tmp_dir)
            extractor_name = "binwalk"
            root = Path(extract_dir)
            result_extract: dict = {}
            if deep:
                unblob_out = Path(extract_dir) / "unblob"
                ures = ft.run_unblob(
                    analysis_path, str(unblob_out),
                    timeout=tool_timeout or ft.DEFAULT_TIMEOUTS["unblob"])
                tool_runs.append(ft.summarize_run(ures))
                if (ures.get("status") in ("ok", "partial")
                        and int(ures.get("files") or 0) > 0):
                    extractor_name = "unblob"
                    root = unblob_out
                    result_extract = {"success": True, "method": "unblob"}
                    _sq_post = ures.get("squashfs_post") or {}
                    _sq_fixed = bool(_sq_post.get("attempted")) and not _sq_post.get("failed")
                    for err in (ures.get("report_errors") or [])[:6]:
                        # Échec sasquatch d'unblob déjà rattrapé par le
                        # post-traitement SquashFS : ne pas le présenter
                        # comme un échec d'extraction.
                        if (_sq_fixed and err.get("type") == "ExtractCommandFailedReport"
                                and "sasquatch" in str(err.get("message") or "")):
                            continue
                        msg = f"unblob : {err.get('message')}"
                        if msg not in runtime_warnings:
                            runtime_warnings.append(msg)
                    if _sq_post.get("failed"):
                        runtime_warnings.append(
                            "SquashFS carvés non extraits : "
                            + ", ".join(str(f.get("file")) for f in _sq_post["failed"]))
                    elif _sq_post.get("extracted"):
                        runtime_warnings.append(
                            f"SquashFS extrait(s) par post-traitement sasquatch : "
                            f"{len(_sq_post['extracted'])}")
                    if ures.get("dependencies_missing"):
                        runtime_warnings.append(
                            "unblob — dépendances manquantes : "
                            + ", ".join(ures["dependencies_missing"]))
                else:
                    reason = ures.get("note") or ures.get("status") or "sans résultat"
                    if ures.get("status") == "missing":
                        runtime_warnings.append(
                            f"unblob absent ({reason}) : repli binwalk.")
                    elif str(reason).strip() == "aucun fichier extrait":
                        runtime_warnings.append(
                            "unblob exécuté mais aucun fichier extrait : repli binwalk.")
                    else:
                        runtime_warnings.append(
                            f"unblob exécuté mais aucun fichier extrait ({reason}) : "
                            "repli binwalk.")
            if extractor_name == "binwalk":
                binwalk_out = (Path(extract_dir) / "binwalk" if deep
                               else Path(extract_dir))
                result_extract = fw.extract_filesystem(str(binwalk_out))
                root = binwalk_out
            inventory: list[tuple[Path, int]] = []
            priority_paths: list[tuple[Path, int]] = []
            for path in sorted(root.rglob("*")):
                if not path.is_file():
                    continue
                try:
                    fsize = path.stat().st_size
                except OSError:
                    continue
                low_name = path.name.lower()
                if low_name in ("status", "installed", "os-release", "openwrt_release", "version"):
                    priority_paths.append((path, fsize))
                elif len(inventory) < 15000:
                    inventory.append((path, fsize))
            if priority_paths:
                seen_p = {p for p, _ in priority_paths}
                inventory = priority_paths + [item for item in inventory if item[0] not in seen_p]
            if inventory:
                rootfs_present = _rootfs_present(inventory, root)
                _extract_method = str(result_extract.get("method") or "extraction")
                extraction_info = {
                    "method": (extractor_name if _extract_method == extractor_name
                               else f"{extractor_name} ({_extract_method})"),
                    "success": True,
                    "extractor": extractor_name,
                    "output": extract_dir,
                    "warnings": list(runtime_warnings),
                    "rootfs_present": rootfs_present,
                }
                if not rootfs_present:
                    msg = ("payloads extraits, aucun système de fichiers racine "
                           "(firmware monolithique)")
                    extraction_info["method"] += f" — {msg}"
                    if msg not in extraction_info["warnings"]:
                        extraction_info["warnings"].append(msg)
                    nested = _nested_archives(inventory, root, exclude_size=fw.size)
                    if nested:
                        names = ", ".join(Path(n).name for n in nested)
                        n_msg = (f"{len(nested)} archive(s) imbriquée(s) non récursée(s) "
                                 f"({names}) : relancer l'analyse directement sur le "
                                 "fichier interne")
                        extraction_info["nested_archives"] = nested
                        extraction_info["method"] += f" — {n_msg}"
                        extraction_info["warnings"].append(n_msg)
                if _squashfs_not_extracted(inventory, root):
                    msg = "racine SquashFS non extraite (installer sasquatch pour LZMA)"
                    extraction_info["method"] += f" — {msg}"
                    if msg not in extraction_info["warnings"]:
                        extraction_info["warnings"].append(msg)
                extracted["files"] = len(inventory)
                extracted["total_size"] = sum(size for _p, size in inventory)
                extracted["kernel_modules"] = [
                    str(p.relative_to(root)) for p, _s in inventory
                    if p.suffix.lower() in (".ko", ".sys")][:20]
                extracted["samples"] = [
                    str(p.relative_to(root)) for p, _s in inventory][:20]

                # Phase A : inventaire réel depuis la racine extraite (opkg/apk/dpkg,
                # os-release, lib*.so*, DT_NEEDED, /lib/modules/<ver>/, /proc/version).
                rootfs_components = extract_rootfs_components(inventory, root)
                if rootfs_components:
                    used_rootfs_sbom = True
                    components = merge_components(rootfs_components, components)

                # SBOM outillé : Syft inventorie les paquets réellement présents
                # (dpkg/apk/opkg, binaires classés) au-delà de nos parseurs.
                syft_sbom_path = None
                if deep and ft.tool_path("syft", ("syft",)):
                    syft_out = Path(extract_dir) / "sbom-syft.cdx.json"
                    sres = ft.run_syft(
                        str(root), str(syft_out),
                        timeout=tool_timeout or ft.DEFAULT_TIMEOUTS["syft"])
                    tool_runs.append(ft.summarize_run(sres))
                    if sres.get("components"):
                        used_syft_sbom = True
                        components = merge_components(sres["components"], components)
                        syft_sbom_path = sres.get("sbom_path") or str(syft_out)
                    else:
                        runtime_warnings.append(
                            f"Syft sans composant exploitable ({sres.get('status')}).")

                # CVE multi-sources : Grype sur le SBOM Syft, sinon Trivy ou
                # cve-bin-tool sur la racine. L'index OSV local reste corrélé
                # ensuite par le générateur de rapport.
                if deep and inventory:
                    cve_res = ft.scan_cves(
                        str(root), sbom_path=syft_sbom_path,
                        timeout=tool_timeout)
                    tool_runs.extend(cve_res.get("runs") or [])
                    if cve_res.get("cves"):
                        external_cves = cve_res["cves"]
                        external_cve_source = cve_res.get("source") or ""
                    elif cve_res.get("note"):
                        runtime_warnings.append(str(cve_res["note"]))

                # FIRMSTRIKE : secrets/crypto/clés/licences sur la racine extraite.
                # Borné (2000 fichiers) et hors ligne ; un échec est consigné,
                # jamais masqué.
                try:
                    firmstrike_data = fsb.scan_root(root, max_files=2000)
                except Exception as exc:  # jamais bloquant pour l'audit
                    runtime_warnings.append(f"FIRMSTRIKE indisponible : {exc}")
                    firmstrike_data = {"error": str(exc)}

                string_re = re.compile(rb"[ -~]{6,}")
                ext_values: list[str] = []
                ext_findings: list[dict] = []
                seen_findings: set[tuple] = set()
                if firmstrike_data and not firmstrike_data.get("error"):
                    for _fs_finding in fsb.raw_findings(firmstrike_data):
                        if len(ext_findings) >= 80:
                            break
                        _fs_key = (str(_fs_finding.get("type")),
                                   str(_fs_finding.get("description"))[:80])
                        if _fs_key in seen_findings:
                            continue
                        seen_findings.add(_fs_key)
                        ext_findings.append(_fs_finding)
                budget = 96 * 1024 * 1024
                spent = 0
                t_start = time.monotonic()
                time_budget_s = 45.0
                for path, size in inventory:
                    if time.monotonic() - t_start > time_budget_s:
                        extraction_info["warnings"].append(
                            f"Budget temps d'analyse des fichiers extraits atteint ({int(time_budget_s)}s)."
                        )
                        break
                    if spent > budget or size > 16 * 1024 * 1024:
                        continue
                    spent += size
                    try:
                        data = path.read_bytes()
                    except OSError:
                        continue
                    rel = str(path.relative_to(root))
                    if not kernel_version:
                        mod_match = re.search(r"lib/modules/(\d+\.\d+(?:\.\d+)?)(?:[^/]*)/", rel.replace("\\", "/"))
                        if mod_match:
                            kernel_version = mod_match.group(1)
                            kernel_source = "kernel-modules-dir"
                            ext_values.append(f"Linux version {kernel_version}")
                    if not kernel_version:
                        kv, ksrc = _find_kernel_version_info(data)
                        if kv:
                            kernel_version = kv
                            kernel_source = ksrc
                            ext_values.append(f"Linux version {kv}")
                            components = merge_components([{
                                "name": "linux-kernel",
                                "version": kv,
                                "ecosystem": "generic",
                                "purl": f"pkg:generic/linux-kernel@{kv}",
                                "source": ksrc or "extracted",
                                "confidence": 0.90,
                                "evidence": f"Linux {kv} ({rel})",
                            }], components)

                    # Phase C : mini-analyse statique source→sink sur scripts web/CGI extraits.
                    if size <= 512 * 1024 and not path.is_symlink():
                        text_script = data.decode("utf-8", errors="ignore")
                        for wf in scan_web_script(rel, text_script):
                            wkey = (wf["type"], str(wf.get("description") or "")[:60])
                            if wkey not in seen_findings and len(ext_findings) < 80:
                                seen_findings.add(wkey)
                                ext_findings.append(wf)

                    for match in string_re.finditer(data):
                        value = match.group().decode("ascii", errors="ignore")
                        if len(ext_values) < 60000:
                            ext_values.append(value)
                        _matched_fw = False
                        for pat, sev, vtype, desc in FIRMWARE_VULN_PATTERNS:
                            if re.search(pat, value):
                                key = (vtype, value[:60])
                                if key not in seen_findings and len(ext_findings) < 80:
                                    seen_findings.add(key)
                                    ext_findings.append({
                                        "severity": sev,
                                        "type": vtype,
                                        "offset": hex(match.start()),
                                        "location": {"file": rel},
                                        "description": f"{desc}: '{value[:80]}'",
                                        "recommendation": "Investiguer ce fichier extrait "
                                                        "dans le périmètre autorisé.",
                                        "evidence": {"string": value[:100], "file": rel},
                                        "tool": "firmware-extraction",
                                    })
                                _matched_fw = True
                                break
                        if not _matched_fw:
                            for pat, sev, vtype in _WEB_PATTERNS:
                                if re.search(pat, value):
                                    key = (vtype, value[:60])
                                    if key not in seen_findings and len(ext_findings) < 80:
                                        seen_findings.add(key)
                                        ext_findings.append({
                                            "severity": sev,
                                            "type": vtype,
                                            "offset": hex(match.start()),
                                            "location": {"file": rel},
                                            "description": f"{vtype}: '{value[:80]}'",
                                            "recommendation": "Corriger le point d'exécution "
                                                            "dans le code de l'interface web.",
                                            "evidence": {"string": value[:100], "file": rel},
                                            "tool": "firmware-extraction",
                                        })
                                    break
                # Reverse outillé : capa (capacités ATT&CK/MBC) et FLOSS
                # (chaînes décodées) sur quelques binaires de la racine.
                if deep:
                    for binary in ft.pick_analysis_binaries(root, inventory):
                        rel_bin = str(binary.relative_to(root))
                        capa_res = ft.run_capa(
                            str(binary),
                            timeout=tool_timeout or ft.DEFAULT_TIMEOUTS["capa"])
                        tool_runs.append(ft.summarize_run(capa_res))
                        for finding in capa_res.get("findings") or []:
                            if len(ext_findings) >= 80:
                                break
                            finding = dict(finding)
                            finding["location"] = {"file": rel_bin}
                            ext_findings.append(finding)
                        floss_res = ft.run_floss(
                            str(binary),
                            timeout=tool_timeout or ft.DEFAULT_TIMEOUTS["floss"])
                        tool_runs.append(ft.summarize_run(floss_res))
                        for value in (floss_res.get("strings") or [])[:1000]:
                            if len(ext_values) < 60000:
                                ext_values.append(value)
                            if len(ext_findings) >= 80:
                                continue
                            for pat, sev, vtype, desc in FIRMWARE_VULN_PATTERNS:
                                if re.search(pat, value):
                                    ext_findings.append({
                                        "severity": sev,
                                        "type": vtype,
                                        "location": {"file": rel_bin},
                                        "description": f"{desc}: '{value[:80]}'",
                                        "recommendation": "Chaîne décodée par FLOSS : "
                                                          "vérifier l'usage réel dans le binaire.",
                                        "evidence": {"string": value[:100],
                                                     "file": rel_bin},
                                        "tool": "floss",
                                    })
                                    break

                if ext_values:
                    components = merge_components(
                        components, extract_components(ext_values))
                if ext_findings:
                    merged_findings = []
                    seen_merged = set()
                    per_type: dict[str, int] = {}
                    for item in findings + ext_findings:
                        ftype = str(item.get("type") or item.get("finding_type") or "")
                        mkey = (ftype, str(item.get("description") or "")[:80])
                        if mkey in seen_merged or per_type.get(ftype, 0) >= 3:
                            continue
                        seen_merged.add(mkey)
                        per_type[ftype] = per_type.get(ftype, 0) + 1
                        merged_findings.append(item)
                    findings = merged_findings[:300]
                extraction_info.pop("output", None)
                shutil.rmtree(extract_dir, ignore_errors=True)
        except Exception as exc:
            runtime_warnings.append(f"Extraction ignorée ({exc}).")
            extraction_info = {
                "method": "analyse directe (extraction indisponible)",
                "success": False,
                "warnings": list(runtime_warnings),
            }
            if extract_dir:
                shutil.rmtree(extract_dir, ignore_errors=True)

    # Déduplication systématique des constats (bruts + extraits) : sur une image
    # réelle, le même message noyau revient à des dizaines d'offsets. On garde
    # au plus 3 exemples par type pour que le rapport reste lisible en enterprise.
    _deduped = []
    _seen = set()
    _per_type: dict[str, int] = {}
    for _item in findings:
        _ftype = str(_item.get("type") or _item.get("finding_type") or "")
        _key = (_ftype, str(_item.get("description") or "")[:80])
        if _key in _seen or _per_type.get(_ftype, 0) >= 3:
            continue
        _seen.add(_key)
        _per_type[_ftype] = _per_type.get(_ftype, 0) + 1
        _deduped.append(_item)
    findings = _deduped[:300]
    secrets = secrets[:50]

    tests_done = ["Reconnaissance et inventaire", "Secrets", "Cryptographie",
                  "Surface d'attaque"]
    if offer == "intrusion":
        tests_done.append("Validation contrôlée")
    if offer == "reverse":
        tests_done.append("Reverse engineering")
    if extraction_info.get("extractor") == "unblob":
        tests_done.append("Extraction récursive (unblob)")
    if used_syft_sbom:
        tests_done.append("SBOM outillé (Syft)")
    if external_cves:
        tests_done.append(f"CVE multi-sources ({external_cve_source})")
    _reverse_ran = any(
        r.get("tool") in ("capa", "floss") and r.get("status") in ("ok", "partial")
        for r in tool_runs)
    if _reverse_ran:
        tests_done.append("Reverse outillé (capa/FLOSS)")

    _tool_summary = {
        "executed": sorted({r.get("tool") for r in tool_runs
                            if r.get("status") in ("ok", "partial") and r.get("tool")}),
        "missing": sorted({r.get("tool") for r in tool_runs
                           if r.get("status") == "missing" and r.get("tool")}),
        "failed": sorted({r.get("tool") for r in tool_runs
                          if r.get("status") in ("error", "timeout", "failed") and r.get("tool")}),
    }
    _tool_versions = {
        "r3con": r3con_version,
        "firmware_analyzer": ("rootfs+syft+binary-strings" if used_syft_sbom
                              else "rootfs+binary-strings" if used_rootfs_sbom
                              else "binary-strings"),
    }
    for _run in tool_runs:
        if _run.get("status") in ("ok", "partial") and _run.get("tool"):
            _tool_versions.setdefault(str(_run["tool"]), str(_run.get("version") or "présent"))

    # Planification d'attaque (offres offensives) : maillons + étapes, jamais
    # exécutés. Le calcul est déterministe et purement local.
    attack_chain: dict = {}
    attack_plan: dict = {}
    if offer in ("intrusion", "reverse") and findings:
        try:
            _fs_payload = {"findings": findings, "target": target_path,
                           "sbom": {"components": components}}
            attack_chain = fsb.chain_from_payload(_fs_payload)
            attack_plan = fsb.plan_from_payload(
                _fs_payload, target=Path(target_path).name)
            tests_done.append("Chaîne d'exploitation planifiée (FIRMSTRIKE)")
        except Exception as exc:  # la planification ne doit jamais casser l'audit
            runtime_warnings.append(f"Plan d'attaque indisponible : {exc}")

    payload = {
        "target": target_path,
        "offer": offer,
        "target_type": target_type,
        "firmware": {
            **identify,
            "path": target_path,
            "extraction": extraction_info,
            "extracted": extracted,
            "tools_status": tools_diag,
            "entropy": {"high_entropy_regions": len(high_entropy), "samples": high_entropy[:5]},
            "interesting_paths": paths[:50],
        },
        "sbom": {"format": "CycloneDX 1.5", "components": components},
        "cves": [],
        "cves_external": external_cves,
        "cves_evaluated": False,
        "secrets": secrets,
        "secrets_evaluated": True,
        "crypto": crypto,
        "crypto_evaluated": True,
        "protections": {},
        "findings": findings,
        "observations": summary,
        "toolchain": {
            "requested": deep,
            "runs": tool_runs,
            "summary": _tool_summary,
        },
        "firmstrike": (fsb.scan_summary(firmstrike_data)
                        if firmstrike_data and not firmstrike_data.get("error") else {}),
        "attack_chain": attack_chain,
        "attack_plan": attack_plan,
        "report_meta": {
            "r3con_version": r3con_version,
            "schema_version": "2.1",
            "profile": f"salomon-{offer}",
            "tool_versions": _tool_versions,
        },
        "tests_done": tests_done,
    }
    if decompressed_tmp is not None:
        try:
            Path(decompressed_tmp.name).unlink(missing_ok=True)
        except Exception:
            pass
    return payload, components


def _run_salomon_target(target_path, output, fmt, metadata, max_strings, sbom,
                        anonymize, offer, target_type, json_output, watch_name=None,
                        deep=False, tool_timeout=None):
    """Construit l'analyse d'une cible puis produit le PDF SALOMON livrable client."""
    from modules.reporting.salomon_report import SalomonReportGenerator

    meta = _salomon_load_meta(metadata, offer, target_type)
    payload, components = _build_salomon_target_payload(
        target_path, max_strings, target_type=target_type, offer=offer,
        deep=deep, tool_timeout=tool_timeout)

    display_target = target_path
    if anonymize:
        payload, meta = _anonymize(payload, meta)
        display_target = payload.get("target") or Path(target_path).name

    sbom_output = str(Path(output).with_suffix(".sbom.json")) if sbom else None
    generator = SalomonReportGenerator()
    with spinner(f"Génération du rapport SALOMON ({fmt.upper()})..."):
        built = generator.build_payload(data=payload, target=display_target, metadata=meta)
        result = generator.save(target=display_target, output_path=output, fmt=fmt,
                                metadata=meta, data=built, sbom_path=sbom_output)

    if watch_name:
        from modules.knowledge.cve_correlation import save_watch_baseline

        fw_info = built.get("firmware") or {}
        result["watch"] = save_watch_baseline(
            watch_name,
            components=components,
            cves=built.get("cves"),
            target=display_target,
            sha256=str(fw_info.get("sha256") or ""),
        )

    if json_output:
        click.echo(json.dumps(result, ensure_ascii=False, indent=2, default=str))
        return
    if result.get("status") != "ok":
        raise click.ClickException(result.get("error", "génération échouée"))
    _salomon_summary(result, display_target)
    if watch_name and isinstance(result.get("watch"), dict):
        info(f"Surveillance enregistrée : {result['watch'].get('path')}")
    for w in ((payload.get("firmware") or {}).get("extraction") or {}).get("warnings") or []:
        warn(w)
    if not components:
        warn("Aucun composant SBOM détecté : fournissez un JSON enrichi avec le SBOM extrait.")


@report.command("salomon")
@click.argument("analyse_file", type=click.Path(exists=True, dir_okay=False))
@click.option("--target", default=None, help="Cible / périmètre (sinon déduit du JSON)")
@click.option("--output", type=click.Path(dir_okay=False), default="rapport_salomon.pdf",
              show_default=True, help="Fichier de sortie (livrable client : PDF SALOMON)")
@click.option("--format", "fmt", type=click.Choice(["pdf", "html", "md"]),
              default="pdf", show_default=True, help="Format de sortie")
@click.option("--metadata", type=click.Path(exists=True, dir_okay=False),
              default=None, help="JSON de métadonnées de mission (client, périmètre…)")
@click.option("--offer", type=click.Choice(_SALOMON_OFFERS), default=None,
              help="Offre SALOMON : preaudit (CRA), approfondi, intrusion autorisée, reverse")
@click.option("--target-type", type=click.Choice(_SALOMON_TARGET_TYPES), default=None,
              help="Type de cible : firmware, driver, kernel, protocole, binaire, embarque, industriel")
@click.option("--sbom", is_flag=True, help="Exporter aussi le SBOM CycloneDX 1.5")
@click.option("--anonymize", is_flag=True, help="Anonymiser le rapport (exemple public)")
@click.option("--json-output", is_flag=True, help="Sortie JSON machine")
def report_salomon(analyse_file, target, output, fmt, metadata, offer, target_type,
                   sbom, anonymize, json_output):
    """Rapport SALOMON (PDF livrable client) depuis un JSON d'analyse interne.

    Le JSON d'entrée est un format interne r3con (firmware/driver/kernel,
    sbom, cves, secrets, crypto, protections, findings) ; le livrable remis
    au client est le PDF marqué SALOMON. Offres : pré-audit CRA, audit
    approfondi, recherche de vulnérabilités/intrusion autorisée, reverse.
    """
    from modules.reporting.salomon_report import SalomonReportGenerator

    try:
        data = json.loads(Path(analyse_file).read_text(encoding="utf-8"))
    except Exception as exc:
        raise click.ClickException(f"Lecture du JSON impossible: {exc}")

    if isinstance(data, list):
        data = {"findings": data}
    elif not isinstance(data, dict):
        raise click.ClickException("JSON invalide : liste ou objet attendu")

    meta = _salomon_load_meta(metadata, offer, target_type)

    if not target:
        fw_meta = data.get("firmware")
        fw_path = fw_meta.get("path") if isinstance(fw_meta, dict) else None
        target = (data.get("target") or fw_path
                  or data.get("source") or data.get("binary")
                  or "Cible non précisée")
    if anonymize:
        data, meta = _anonymize(data, meta)
        target = data.get("target") or "firmware.bin"

    sbom_output = str(Path(output).with_suffix(".sbom.json")) if sbom else None
    generator = SalomonReportGenerator()
    with spinner(f"Génération du rapport SALOMON ({fmt.upper()})..."):
        result = generator.save(
            target=target, output_path=output, fmt=fmt,
            metadata=meta, data=data, sbom_path=sbom_output,
        )

    if json_output:
        click.echo(json.dumps(result, ensure_ascii=False, indent=2, default=str))
        return
    if result.get("status") != "ok":
        raise click.ClickException(result.get("error", "génération échouée"))
    _salomon_summary(result, target)


@report.command("salomon-firmware")
@click.argument("firmware_path", type=click.Path(exists=True, dir_okay=False))
@click.option("--output", type=click.Path(dir_okay=False), default="rapport_salomon.pdf",
              show_default=True, help="Fichier de sortie (livrable client : PDF SALOMON)")
@click.option("--format", "fmt", type=click.Choice(["pdf", "html", "md"]),
              default="pdf", show_default=True, help="Format de sortie")
@click.option("--metadata", type=click.Path(exists=True, dir_okay=False),
              default=None, help="JSON de métadonnées de mission")
@click.option("--offer", type=click.Choice(_SALOMON_OFFERS), default="preaudit",
              show_default=True, help="Offre SALOMON")
@click.option("--target-type", type=click.Choice(_SALOMON_TARGET_TYPES), default="firmware",
              show_default=True, help="Type de cible")
@click.option("--max-strings", default=50000, show_default=True,
              help="Nombre maximum de chaînes analysées")
@click.option("--sbom", is_flag=True, help="Exporter aussi le SBOM CycloneDX 1.5")
@click.option("--anonymize", is_flag=True, help="Anonymiser le rapport (exemple public)")
@click.option("--watch", "watch_name", default=None, help="Enregistrer le SBOM horodaté sous ce nom (surveillance continue)")
@click.option("--deep", is_flag=True,
              help="Chaîne externe si installée : unblob → Syft → Grype/Trivy/cve-bin-tool → capa/FLOSS")
@click.option("--tool-timeout", type=float, default=None,
              help="Délai maximal par outil externe, en secondes (défaut : adapté à l'outil)")
@click.option("--json-output", is_flag=True, help="Sortie JSON machine")
def report_salomon_firmware(firmware_path, output, fmt, metadata, offer, target_type,
                            max_strings, sbom, anonymize, watch_name, json_output,
                            deep, tool_timeout):
    """Analyse un firmware et produit le PDF de conformité SALOMON (CRA / ETSI / IEC 62443)."""
    _run_salomon_target(firmware_path, output, fmt, metadata, max_strings, sbom,
                        anonymize, offer, target_type, json_output, watch_name=watch_name,
                        deep=deep, tool_timeout=tool_timeout)


@report.command("salomon-audit")
@click.argument("cible_path", type=click.Path(exists=True, dir_okay=False))
@click.option("--output", type=click.Path(dir_okay=False), default="rapport_salomon.pdf",
              show_default=True, help="Fichier de sortie (livrable client : PDF SALOMON)")
@click.option("--format", "fmt", type=click.Choice(["pdf", "html", "md"]),
              default="pdf", show_default=True, help="Format de sortie")
@click.option("--metadata", type=click.Path(exists=True, dir_okay=False),
              default=None, help="JSON de métadonnées de mission")
@click.option("--offer", type=click.Choice(_SALOMON_OFFERS), default="preaudit",
              show_default=True,
              help="Offre SALOMON : preaudit, approfondi, intrusion (autorisée), reverse")
@click.option("--target-type", type=click.Choice(_SALOMON_TARGET_TYPES), default="binaire",
              show_default=True,
              help="Type de cible : firmware, driver, kernel, protocole, binaire, embarque, industriel")
@click.option("--max-strings", default=50000, show_default=True,
              help="Nombre maximum de chaînes analysées")
@click.option("--sbom", is_flag=True, help="Exporter aussi le SBOM CycloneDX 1.5")
@click.option("--anonymize", is_flag=True, help="Anonymiser le rapport (exemple public)")
@click.option("--watch", "watch_name", default=None, help="Enregistrer le SBOM horodaté sous ce nom (surveillance continue)")
@click.option("--deep", is_flag=True,
              help="Chaîne externe si installée : unblob → Syft → Grype/Trivy/cve-bin-tool → capa/FLOSS")
@click.option("--tool-timeout", type=float, default=None,
              help="Délai maximal par outil externe, en secondes (défaut : adapté à l'outil)")
@click.option("--json-output", is_flag=True, help="Sortie JSON machine")
def report_salomon_audit(cible_path, output, fmt, metadata, offer, target_type,
                         max_strings, sbom, anonymize, watch_name, json_output,
                         deep, tool_timeout):
    """Audit bas niveau d'une cible embarquée/connectée (pas seulement firmware).

    Cibles : firmware, pilote (driver), module noyau, protocole/capture,
    binaire embarqué, système embarqué, objet connecté industriel.
    Offres : pré-audit CRA, audit approfondi, recherche de vulnérabilités et
    intrusion AUTORISÉE, reverse engineering. Livrable client : PDF SALOMON.
    """
    _run_salomon_target(cible_path, output, fmt, metadata, max_strings, sbom,
                        anonymize, offer, target_type, json_output, watch_name=watch_name,
                        deep=deep, tool_timeout=tool_timeout)


@report.command("salomon-tools")
@click.option("--json-output", is_flag=True, help="Sortie JSON machine")
def report_salomon_tools(json_output):
    """Diagnostic des outils firmware : extraction, SBOM, CVE et reverse."""
    from modules.firmware.firmware_analyzer import FirmwareAnalyzer
    from modules.integration.firmware_toolchain import toolchain_status

    diag = FirmwareAnalyzer.tools_status()
    chain = {row["key"]: row for row in toolchain_status()}
    payload = {**diag, "toolchain": {
        key: {"present": row["present"], "path": row["path"],
              "version": row["version"], "license": row["license"],
              "homepage": row["homepage"], "role": row["role"],
              "install_hint": row["install_hint"]}
        for key, row in chain.items()
    }}
    if json_output:
        click.echo(json.dumps(payload, ensure_ascii=False, indent=2))
        return
    section("OUTILS FIRMWARE SALOMON")
    t = Table(box=box.SIMPLE, show_header=True, padding=(0, 2))
    t.add_column("Outil", style="dim cyan", width=16)
    t.add_column("État", style="bold white")
    t.add_column("Licence", style="dim", width=14)
    for key in ("unblob", "binwalk", "sasquatch", "unsquashfs",
                "syft", "grype", "trivy", "osv-scanner", "cve-bin-tool",
                "capa", "floss", "lief", "emba", "firmae", "qiling"):
        row = chain.get(key) or {}
        status = f"présent ({row['path']})" if row.get("present") else "absent"
        t.add_row(key, status, str(row.get("license") or "—"))
    console.print(Panel(t, title="[bold]Chaîne firmware (extraction → SBOM → CVE → reverse)[/]",
                        border_style="blue"))
    for w in diag.get("warnings") or []:
        warn(w)
    if not chain.get("unblob", {}).get("present"):
        info("Installer unblob (MIT) : python -m pip install unblob "
             "(extraction récursive ; binwalk reste le repli).")
    if not chain.get("syft", {}).get("present"):
        info("Installer Syft (Apache-2.0) pour un SBOM outillé : "
             "https://github.com/anchore/syft")


@report.group("salomon-watch")
def salomon_watch_group():
    """Surveillance continue SALOMON (SBOM horodatés et delta nouvelles CVE)."""


@salomon_watch_group.command("add")
@click.argument("target_path", type=click.Path(exists=True, dir_okay=False))
@click.option("--name", required=True, help="Identifiant du firmware surveillé")
@click.option("--max-strings", default=50000, show_default=True)
@click.option("--json-output", is_flag=True)
def salomon_watch_add(target_path, name, max_strings, json_output):
    """Enregistre un SBOM horodaté (depuis un firmware ou un JSON SBOM) pour surveillance."""
    from modules.knowledge.cve_correlation import save_watch_baseline
    from modules.reporting.salomon_report import _file_hashes

    p = Path(target_path)
    if p.suffix.lower() == ".json":
        try:
            raw = json.loads(p.read_text(encoding="utf-8"))
        except Exception as exc:
            raise click.ClickException(f"JSON illisible: {exc}")
        sbom_raw = raw.get("sbom") if isinstance(raw, dict) else None
        if isinstance(sbom_raw, dict):
            comps = sbom_raw.get("components") or sbom_raw.get("packages") or []
        elif isinstance(sbom_raw, list):
            comps = sbom_raw
        else:
            comps = raw.get("components", []) if isinstance(raw, dict) else []
        cves = raw.get("cves") if isinstance(raw, dict) else None
        sha = ((raw.get("firmware") or {}).get("sha256") if isinstance(raw, dict) else "") or ""
        res = save_watch_baseline(name, components=comps, cves=cves, target=str(target_path), sha256=sha)
    else:
        payload, comps = _build_salomon_target_payload(target_path, max_strings)
        sha = (payload.get("firmware") or {}).get("sha256") or _file_hashes(target_path).get("sha256", "")
        res = save_watch_baseline(name, components=comps, target=str(target_path), sha256=sha)
    if json_output:
        click.echo(json.dumps(res, ensure_ascii=False, indent=2))
        return
    ok(f"Firmware '{name}' enregistré ({res['components']} composants, {res['cves']} CVE) -> {res['path']}")


@salomon_watch_group.command("list")
@click.option("--json-output", is_flag=True)
def salomon_watch_list(json_output):
    """Liste les firmwares surveillés."""
    from modules.knowledge.cve_correlation import list_watch_baselines

    items = list_watch_baselines()
    if json_output:
        click.echo(json.dumps(items, ensure_ascii=False, indent=2))
        return
    if not items:
        info("Aucun firmware enregistré en surveillance continue.")
        return
    t = Table(box=box.SIMPLE, title="Firmwares surveillés (SALOMON)")
    t.add_column("Nom", style="cyan")
    t.add_column("Composants")
    t.add_column("CVE baseline")
    t.add_column("Enregistré le")
    for it in items:
        t.add_row(it["name"], str(it["components"]), str(it["cves"]), it["recorded_utc"])
    console.print(t)


@salomon_watch_group.command("check")
@click.argument("name")
@click.option("--output", type=click.Path(dir_okay=False), default=None,
              help="Génère un rapport court SALOMON de delta CVE (PDF, HTML ou MD)")
@click.option("--format", "fmt", type=click.Choice(["pdf", "html", "md"]),
              default="pdf", show_default=True)
@click.option("--json-output", is_flag=True)
def salomon_watch_check(name, output, fmt, json_output):
    """Compare le SBOM enregistré à l'index CVE courant (delta nouvelles CVE)."""
    from modules.knowledge.cve_correlation import diff_watch_baseline
    from modules.reporting.salomon_report import SalomonReportGenerator

    delta = diff_watch_baseline(name)
    if delta.get("status") != "ok":
        raise click.ClickException(delta.get("error", "comparaison impossible"))
    if output:
        rep = SalomonReportGenerator().save_watch_delta(delta, output_path=output, fmt=fmt)
        delta["report"] = rep
    if json_output:
        click.echo(json.dumps(delta, ensure_ascii=False, indent=2, default=str))
        return
    section(f"SURVEILLANCE CONTINUE — {delta['name']}")
    info(f"Audit précédent : {delta['baseline_recorded_utc']} ({delta['previous_cves']} CVE)")
    info(f"Index courant   : {delta['current_index_generated']} ({delta['current_cves']} CVE)")
    info(f"Nouvelles CVE   : {len(delta['new_cves'])} | Résolues : {len(delta['resolved_cves'])}")
    if output and isinstance(delta.get("report"), dict):
        ok(f"Rapport delta généré : {delta['report'].get('path')}")


@report.group("cve-db")
def cve_db_group():
    """Base CVE locale hors ligne (OSV) pour la corrélation SBOM → CVE des rapports SALOMON."""


@cve_db_group.command("download")
@click.option("--ecosystem", "ecosystems", multiple=True, default=("Debian",),
              show_default=True, help="Écosystème OSV (répétable). Debian ≈ 91 Mo, une seule fois.")
@click.option("--output", type=click.Path(dir_okay=False), default=None,
              help="Chemin de l'index local (défaut: ~/.r3con/cve/osv-index.json)")
@click.option("--json-output", is_flag=True, help="Sortie JSON machine")
def cve_db_download(ecosystems, output, json_output):
    """Télécharge les advisories OSV et construit l'index CVE local (une fois, puis hors ligne)."""
    from modules.knowledge.cve_correlation import download_index

    dest = Path(output) if output else None
    with spinner("Téléchargement des advisories OSV (une seule fois)..."):
        try:
            status = download_index(ecosystems=ecosystems, dest=dest)
        except Exception as exc:
            raise click.ClickException(f"Téléchargement CVE impossible: {exc}")
    if json_output:
        click.echo(json.dumps(status, ensure_ascii=False, indent=2, default=str))
        return
    section("BASE CVE LOCALE — OSV")
    t = Table(box=box.SIMPLE, show_header=False, padding=(0, 3))
    t.add_column(style="dim cyan", width=22)
    t.add_column(style="bold white")
    t.add_row("Index", str(status.get("path")))
    t.add_row("Sources", ", ".join(status.get("sources") or []))
    t.add_row("Paquets suivis", str(status.get("packages", 0)))
    t.add_row("Vulnérabilités", str(status.get("vulnerabilities", 0)))
    t.add_row("Généré le", str(status.get("generated") or "—"))
    console.print(Panel(t, title="[bold]Corrélation CVE hors ligne prête[/]",
                        border_style="green"))
    info("Les rapports SALOMON corréleront automatiquement le SBOM à cette base.")


@cve_db_group.command("status")
@click.option("--output", type=click.Path(dir_okay=False), default=None,
              help="Chemin de l'index local (défaut: ~/.r3con/cve/osv-index.json)")
@click.option("--json-output", is_flag=True, help="Sortie JSON machine")
def cve_db_status(output, json_output):
    """Affiche l'état de la base CVE locale (présente/absente, fraîcheur)."""
    from modules.knowledge.cve_correlation import index_status

    status = index_status(Path(output) if output else None)
    if json_output:
        click.echo(json.dumps(status, ensure_ascii=False, indent=2, default=str))
        return
    if not status.get("present"):
        warn(f"Aucun index CVE local en {status.get('path')}")
        info("Lancez une fois: r3con report cve-db download")
        return
    ok(f"Index CVE présent: {status['path']} "
       f"({status.get('vulnerabilities', 0)} vulnérabilités, généré le {status.get('generated')})")
