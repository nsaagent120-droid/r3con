"""Tests de la chaîne d'outils firmware (--deep) : parseurs, exécution sûre, CLI.

Hermétiques : faux exécutables écrits dans tmp_path, aucun réseau, aucune
installation. Le seul test non hermétique (vrai unblob sur SquashFS synthétique)
est skippé si les outils réels sont absents.
"""
from __future__ import annotations

import json
import stat
from pathlib import Path

import pytest

from modules.integration import firmware_toolchain as ft


def make_exe(tmp_path: Path, name: str, body: str) -> str:
    path = tmp_path / name
    path.write_text("#!/bin/sh\n" + body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)
    return str(path)


# ───────────────────────────── parseurs ─────────────────────────────

def test_parse_unblob_report_counts_handlers_and_errors():
    data = [{
        "task": {"path": "/fw.bin", "depth": 0, "blob_id": "a"},
        "reports": [
            {"__typename__": "ChunkReport", "handler_name": "squashfs_v4_le",
             "start_offset": 0, "end_offset": 10, "size": 10,
             "extraction_reports": [
                 {"__typename__": "ExtractorDependencyNotFoundReport",
                  "severity": "ERROR", "dependencies": ["sasquatch"]},
             ]},
            {"__typename__": "UnknownChunkReport", "start_offset": 10,
             "end_offset": 20, "size": 10},
            {"__typename__": "ExtractionSkippedReport", "reason": "magic skip"},
        ],
    }]
    out = ft.parse_unblob_report(data)
    assert out["handlers"] == {"squashfs_v4_le": 1}
    assert out["unknown_chunks"] == 1 and out["skipped"] == 1
    assert out["dependencies_missing"] == ["sasquatch"]
    assert out["errors"] and out["errors"][0]["severity"] == "ERROR"


def test_parse_cyclonedx_components_filters_noise_and_dedups():
    doc = {"components": [
        {"type": "application", "name": "busybox", "version": "1.36.1",
         "purl": "pkg:generic/busybox@1.36.1",
         "properties": [{"name": "syft:package:foundBy",
                         "value": "binary-classifier-cataloger"},
                        {"name": "syft:location:0:path", "value": "/bin/busybox"}]},
        {"type": "application", "name": "busybox", "version": "1.36.1",
         "purl": "pkg:generic/busybox@1.36.1"},  # doublon
        {"type": "file", "name": "/etc/passwd"},  # bruit sans version/purl
        {"type": "library", "name": "openssl", "version": "3.0.0",
         "purl": "pkg:deb/debian/openssl@3.0.0",
         "properties": [{"name": "syft:package:foundBy",
                         "value": "dpkg-db-cataloger"}]},
    ]}
    comps = ft.parse_cyclonedx_components(doc)
    names = {c["name"]: c for c in comps}
    assert set(names) == {"busybox", "openssl"}
    assert names["busybox"]["source"] == "syft-sbom"
    assert names["openssl"]["source"] == "dpkg-status"
    assert names["openssl"]["ecosystem"] == "deb"


def test_parse_grype_trivy_cve_bin_tool_shapes():
    grype = {"matches": [{"vulnerability": {
        "id": "CVE-2024-0001", "severity": "high",
        "cvss": [{"version": "3.1", "base_score": 9.8}],
        "kev": {"cisaKev": True}, "fix": {"versions": ["1.2.4"]},
        "description": "overflow"},
        "artifact": {"name": "openssl", "version": "1.1.1"}}]}
    parsed = ft._parse_grype(grype)
    assert parsed[0]["id"] == "CVE-2024-0001" and parsed[0]["cvss"] == 9.8
    assert parsed[0]["exploitability"] == "possible"

    trivy = {"Results": [{"Target": "rootfs", "Vulnerabilities": [{
        "VulnerabilityID": "CVE-2023-9999", "PkgName": "zlib",
        "InstalledVersion": "1.2.11", "Severity": "CRITICAL",
        "FixedVersion": "1.2.12",
        "CVSS": {"nvd": {"V2Score": 7.5}}}]}]}
    parsed = ft._parse_trivy(trivy)
    assert parsed[0]["component"] == "zlib" and parsed[0]["fixed_version"] == "1.2.12"

    cbt = [{"cve_number": "CVE-2022-1111", "product": "busybox",
            "version": "1.35.0", "severity": "HIGH", "score": 7.5,
            "path": "/bin/busybox"}]
    parsed = ft._parse_cve_bin_tool(cbt)
    assert parsed[0]["id"] == "CVE-2022-1111" and parsed[0]["source"] == "cve-bin-tool"


def test_parse_capa_and_floss():
    capa = {"rules": {"exec_shell": {"meta": {
        "name": "execute shell command", "namespace": "host-interaction/shell",
        "att&ck": ["Execution"]}}, "quiet_rule": {"meta": {"name": "x"}}}}
    findings = ft.parse_capa(capa, source_path="bin/httpd")
    assert findings[0]["severity"] == "MEDIUM" and findings[0]["tool"] == "capa"
    assert findings[0]["location"] == {"file": "bin/httpd"}

    floss = {"strings": {"decoded": [{"string": "telnetd -l /bin/sh"}],
                          "static": [{"string": "telnetd -l /bin/sh"},
                                     {"string": "OK"}]}}
    assert ft.parse_floss(floss) == ["telnetd -l /bin/sh", "OK"]


# ───────────────────────────── exécution sûre ─────────────────────────────

def test_run_command_missing_and_no_shell():
    assert ft.run_command(["definitely-not-a-real-binary-xyz"])["status"] == "missing"
    res = ft.run_command(["/bin/echo", "a;b|c"])
    assert res["status"] == "ok" and "a;b|c" in res["stdout"]


def test_run_command_timeout_kills_group(tmp_path):
    slow = make_exe(tmp_path, "slow", "sleep 30\n")
    res = ft.run_command([slow], timeout=1.0)
    assert res["status"] == "timeout" and res["elapsed_s"] < 10


def test_run_unblob_missing_tool(monkeypatch):
    monkeypatch.setattr(ft, "tool_path", lambda *a, **k: None)
    res = ft.run_unblob("/whatever.bin", "/tmp/never-created-out")
    assert res["status"] == "missing"


def test_run_unblob_with_fake_executable(tmp_path, monkeypatch):
    fake = make_exe(tmp_path, "unblob", """
dest=""; report=""; prev=""
for a in "$@"; do
  if [ "$prev" = "--extract-dir" ]; then dest="$a"; fi
  if [ "$prev" = "--report" ]; then report="$a"; fi
  prev="$a"
done
mkdir -p "$dest"
printf 'hello\\n' > "$dest/hello.txt"
printf '[{"task":{"path":"/fw","depth":0,"blob_id":"x"},"reports":[{"__typename__":"ChunkReport","handler_name":"tar","extraction_reports":[]}]}]' > "$report"
exit 0
""")
    monkeypatch.setenv("R3CON_TOOL_UNBLOB", fake)
    (tmp_path / "fw.bin").write_bytes(b"\x00" * 512)
    out = tmp_path / "out"
    res = ft.run_unblob(str(tmp_path / "fw.bin"), str(out))
    assert res["status"] == "ok" and res["files"] >= 1
    assert res["handlers"] == {"tar": 1}


def test_extract_carved_squashfs_post_step(tmp_path, monkeypatch):
    fake = make_exe(tmp_path, "sasquatch", """
dest=""; prev=""
for a in "$@"; do if [ "$prev" = "-d" ]; then dest="$a"; fi; prev="$a"; done
mkdir -p "$dest/sbin"
printf 'telnetd -l /bin/sh\\n' > "$dest/sbin/service"
exit 0
""")
    monkeypatch.setenv("R3CON_TOOL_SASQUATCH", fake)
    root = tmp_path / "carve"
    (root / "fw_extract").mkdir(parents=True)
    (root / "fw_extract" / "1024-5120.squashfs_v4_le").write_bytes(b"hsqs" + b"\x00" * 64)
    summary = ft.extract_carved_squashfs(str(root))
    service = root / "fw_extract" / "1024-5120.squashfs_v4_le_extract" / "sbin" / "service"
    assert summary["extracted"] and service.is_file()


def test_run_syft_with_fake_executable(tmp_path, monkeypatch):
    fake = make_exe(tmp_path, "syft", """
out=""
for a in "$@"; do case "$a" in cyclonedx-json=*) out="${a#cyclonedx-json=}";; esac; done
printf '%s' '{"components":[{"type":"application","name":"busybox","version":"1.36.1","purl":"pkg:generic/busybox@1.36.1","properties":[{"name":"syft:package:foundBy","value":"binary-classifier-cataloger"}]}]}' > "$out"
exit 0
""")
    monkeypatch.setenv("R3CON_TOOL_SYFT", fake)
    root = tmp_path / "rootfs"
    root.mkdir()
    res = ft.run_syft(str(root), str(tmp_path / "sbom.json"))
    assert res["status"] == "ok" and res["count"] == 1
    assert res["components"][0]["name"] == "busybox"


def test_pick_analysis_binaries(tmp_path):
    root = tmp_path / "rootfs"
    (root / "bin").mkdir(parents=True)
    elf = root / "bin" / "httpd"
    elf.write_bytes(b"\x7fELF" + b"\x00" * 32)
    txt = root / "bin" / "readme"
    txt.write_bytes(b"BusyBox v1.36.1\n")
    link = root / "bin" / "link"
    try:
        link.symlink_to(elf)
    except OSError:
        pass
    inv = [(p, p.stat().st_size) for p in sorted(root.rglob("*")) if p.is_file()]
    picked = ft.pick_analysis_binaries(root, inv)
    assert elf in picked and txt not in picked


# ───────────────────────────── registre / CLI ─────────────────────────────

def test_tool_manager_specs_licences_and_plan():
    from modules.integration.tool_manager import SPECS, ToolManager

    by_key = {s.key: s for s in SPECS}
    for key in ("unblob", "syft", "grype", "trivy", "osv-scanner",
                "cve-bin-tool", "capa", "floss", "lief",
                "emba", "firmae", "qiling",
                "nmap", "nuclei", "sqlmap", "hydra", "metasploit"):
        assert key in by_key, key
        assert by_key[key].license not in ("", "unknown"), key
    assert "ofrak" not in by_key  # licence Community non commerciale : exclu

    plan = {item["key"]: item for item in ToolManager().install_plan(["capa", "nuclei"])}
    # Un outil déjà installé n'a pas de commande d'installation : accepter les
    # deux états pour que le test reste valable sur une machine équipée.
    assert plan["capa"]["status"] in ("available", "already_present")
    if plan["capa"]["status"] == "available":
        assert plan["capa"]["command"][0].endswith("python") or "python" in plan["capa"]["command"][0]
    assert plan["nuclei"]["status"] in ("manual", "available", "already_present")


def test_firmware_toolchain_cli_json():
    from click.testing import CliRunner

    from cli.groups.firmware import firmware

    result = CliRunner().invoke(firmware, ["toolchain", "--json-output"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    keys = {t["key"]: t for t in payload["tools"]}
    assert keys["unblob"]["license"] == "MIT"
    assert keys["capa"]["license"] == "Apache-2.0"
    assert payload["total"] >= 10


def test_salomon_tools_cli_json():
    from click.testing import CliRunner

    from cli.groups.report import report

    result = CliRunner().invoke(report, ["salomon-tools", "--json-output"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["toolchain"]["unblob"]["license"] == "MIT"
    assert "binwalk" in payload


def test_external_cves_merged_in_report_payload():
    from modules.reporting.salomon_report import SalomonReportGenerator

    payload = {
        "sbom": {"components": [{"name": "openssl", "version": "3.0.0"}]},
        "cves": [], "cves_evaluated": False,
        "cves_external": [{
            "id": "CVE-2024-0001", "component": "openssl", "version": "3.0.0",
            "severity": "CRITICAL", "cvss": 9.8, "exploitability": "possible",
            "source": "grype",
        }],
        "toolchain": {"requested": True, "runs": [
            {"tool": "unblob", "status": "ok"}, {"tool": "capa", "status": "missing"},
            {"tool": "floss", "status": "failed"}]},
    }
    built = SalomonReportGenerator().build_payload(data=payload, target="fw.bin")
    assert built["cves_evaluated"] is True
    # L'index OSV local peut ajouter ses propres CVE avant le CVE externe :
    # on vérifie la fusion, pas la position.
    assert any(c.get("id") == "CVE-2024-0001" for c in built["cves"])
    assert "grype" in (built.get("cves_source") or "")
    md = SalomonReportGenerator().generate_markdown(data=built, metadata={})
    assert "Chaîne outillée" in md and "unblob" in md
    assert "capa" in md  # absent : étape non exécutée, dit tel quel
    assert "en échec" in md and "floss" in md  # failed : résultat non retenu


def test_squashfs_not_extracted_recognizes_unblob_layout(tmp_path):
    """unblob + post-traitement → `<blob>_extract/…` : racine bien extraite."""
    from cli.groups.report import _squashfs_not_extracted

    root = tmp_path / "unblob"
    blob = root / "fw.bin_extract" / "1024-5120.squashfs_v4_le"
    blob.parent.mkdir(parents=True)
    blob.write_bytes(b"hsqs" + b"\x00" * 64)
    service = blob.parent / "1024-5120.squashfs_v4_le_extract" / "sbin" / "service"
    service.parent.mkdir(parents=True)
    service.write_text("telnetd\n", encoding="utf-8")
    inv = [(p, p.stat().st_size) for p in (blob, service)]
    assert _squashfs_not_extracted(inv, root) is False
    # Sans le dossier _extract, le blob seul reste « non extrait ».
    assert _squashfs_not_extracted([(blob, blob.stat().st_size)], root) is True


def test_tools_intrusion_cli_inventory_only():
    from click.testing import CliRunner

    from cli.groups.tools import tools

    result = CliRunner().invoke(tools, ["intrusion", "--json-output"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    keys = {t["key"] for t in payload["tools"]}
    assert {"nmap", "nuclei", "sqlmap", "hydra", "metasploit"} <= keys
    assert payload["authorization_required"] is True
    assert all(t["license"] for t in payload["tools"])


def test_deep_end_to_end_real_unblob(tmp_path):
    """Vrai unblob + sasquatch sur SquashFS synthétique : Telnet doit être vu."""
    import shutil
    import subprocess

    from click.testing import CliRunner

    from modules.integration.firmware_toolchain import tool_path

    if not (shutil.which("mksquashfs") and tool_path("unblob", ("unblob",))
            and (tool_path("sasquatch", ("sasquatch",))
                 or Path.home().joinpath(".local/bin/sasquatch").is_file()
                 or shutil.which("unsquashfs"))):
        pytest.skip("mksquashfs/unblob/sasquatch absents")

    from cli.groups.report import report

    root = tmp_path / "racine"
    (root / "sbin").mkdir(parents=True)
    (root / "sbin" / "service").write_text(
        "#!/bin/sh\ntelnetd -l /bin/sh -p 2323\n", encoding="utf-8")
    squash = tmp_path / "racine.squashfs"
    subprocess.run(["mksquashfs", str(root), str(squash), "-quiet", "-noappend"],
                   check=True, capture_output=True, timeout=120)
    fw_file = tmp_path / "firmware.bin"
    fw_file.write_bytes(b"\x00" * 1024 + squash.read_bytes() + b"\x00" * 300000)

    out = tmp_path / "rapport.md"
    result = CliRunner().invoke(report, [
        "salomon-audit", str(fw_file), "--offer", "intrusion",
        "--format", "md", "--output", str(out), "--deep", "--json-output",
    ])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["stats"]["findings"] >= 1
    text = out.read_text(encoding="utf-8")
    assert "Telnet" in text
    assert "unblob" in text
