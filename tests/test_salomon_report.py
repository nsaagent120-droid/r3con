"""Tests du rapport de conformité firmware SALOMON (CRA / ETSI / IEC 62443)."""
from __future__ import annotations

import json
from pathlib import Path

from modules.firmware.component_extractor import extract_components
from modules.reporting.salomon_report import SalomonReportGenerator

FIRMWARE_BYTES = (
    b"OpenSSL 1.0.2k BusyBox v1.31.1 dropbear 2019.78 dnsmasq 2.80\n"
    b"telnetd -l /bin/sh\n"
    b"wget http://update.example/fw.bin\n"
    b"admin=admin\n"
)

PAYLOAD = {
    "target": "firmware.bin",
    "firmware": {
        "path": "firmware.bin",
        "size": 512,
        "size_human": "512 o",
        "arch_hints": ["ELF at 0x0: ARM 32-bit little-endian"],
        "component_counts": {"SquashFS (little-endian)": 1, "ELF binary": 3},
        "service_hints": ["telnetd", "dropbear"],
        "entropy": {"high_entropy_regions": 2},
    },
    "sbom": {
        "format": "CycloneDX 1.5",
        "components": [
            {"name": "openssl", "version": "1.0.2k", "ecosystem": "generic",
             "purl": "pkg:generic/openssl@1.0.2k", "source": "binary-strings", "confidence": 0.45},
            {"name": "busybox", "version": "1.31.1", "ecosystem": "generic",
             "purl": "pkg:generic/busybox@1.31.1", "source": "binary-strings", "confidence": 0.45},
        ],
    },
    "cves": [
        {"id": "CVE-2019-0001", "component": "linux-kernel", "version": "4.19",
         "severity": "MEDIUM", "cvss": 6.5, "exploitability": "theoretical",
         "reachability": "Local", "fixed_version": "5.4.2", "description": "Faible."},
        {"id": "CVE-2021-3711", "component": "openssl", "version": "1.0.2k",
         "severity": "CRITICAL", "cvss": 9.8, "exploitability": "likely",
         "reachability": "Réseau (TLS)", "fixed_version": "1.1.1l",
         "description": "Débordement SM2.", "cwe": "CWE-120"},
    ],
    "cves_evaluated": True,
    "secrets": [
        {"type": "Secret: identifiant par défaut", "severity": "CRITICAL",
         "match": "admin=admin", "location": "0x12f",
         "recommendation": "Imposer un secret unique."},
    ],
    "secrets_evaluated": True,
    "crypto": [
        {"type": "Broken Cipher (DES)", "severity": "CRITICAL", "cwe": "CWE-327",
         "location": "libauth.so", "line": 88, "recommendation": "Utiliser AES-GCM."},
    ],
    "crypto_evaluated": True,
    "protections": {"RELRO": "Partial", "Canary": "No", "NX": "Yes", "PIE": "No"},
    "findings": [
        {"finding_type": "telnet-backdoor", "severity": "CRITICAL",
         "description": "Telnetd avec shell direct", "tool": "firmware"},
        {"finding_type": "insecure-update", "severity": "HIGH",
         "description": "Mise à jour via http:// non signée", "tool": "firmware"},
    ],
    "tests_done": ["Secrets", "Cryptographie", "Surface d'attaque", "Mises à jour", "Intégrité"],
    "report_meta": {"r3con_version": "8.17.0", "tool_versions": {"r3con": "8.17.0"}},
}

META = {
    "client": "ACME IoT",
    "mission_ref": "SAL-ACME-2026-001",
    "author": "PNC-P",
    "retest_date": "2026-12-20",
    "classification": "Confidentiel",
}


def _md(payload):
    return SalomonReportGenerator().generate_markdown(data=payload, metadata=META)


def test_all_required_sections_present():
    md = _md(PAYLOAD)
    for heading in (
        "1. Synthèse exécutive",
        "2. Périmètre, artefacts et autorisation",
        "3. Méthodologie et chaîne de valeur",
        "4. Identité du firmware et extraction",
        "5. Inventaire logiciel — SBOM",
        "6. Vulnérabilités connues (CVE) et exploitabilité",
        "7. Secrets codés en dur",
        "8. Cryptographie faible et protections absentes",
        "9. Conformité CRA / ETSI EN 303 645 / IEC 62443",
        "10. Recommandations priorisées et plan de correction",
        "11. Limites et réserves",
        "12. Annexes",
    ):
        assert heading in md


def test_sbom_and_metadata_rendered():
    md = _md(PAYLOAD)
    assert "ACME IoT" in md
    assert "SAL-ACME-2026-001" in md
    assert "openssl" in md and "1.0.2k" in md
    assert "busybox" in md and "1.31.1" in md


def test_cves_sorted_by_exploitability():
    md = _md(PAYLOAD)
    body = md.split("## 6.", 1)[1].split("## 7.", 1)[0]
    assert body.index("CVE-2021-3711") < body.index("CVE-2019-0001")
    assert "2 CVE identifiée(s), dont **1 exploitable(s)**" in body


def test_secret_value_never_printed():
    md = _md(PAYLOAD)
    assert "admin=admin" not in md
    assert "Empreinte" in md


def test_conformity_and_verdict():
    md = _md(PAYLOAD)
    section = md.split("## 9.", 1)[1].split("## 10.", 1)[0]
    assert "Conforme" in section and "Non conforme" in section
    assert "CRA" in section and "ETSI EN 303 645" in section and "IEC 62443" in section
    assert "Non conforme — corrections prioritaires requises" in md


def test_empty_payload_is_honest(tmp_path, monkeypatch):
    monkeypatch.setenv("R3CON_CVE_INDEX", str(tmp_path / "absent.json"))
    md = SalomonReportGenerator().generate_markdown(
        data={"target": "inconnu", "findings": []}, metadata={})
    assert "Non évalué" in md
    assert "SBOM" in md
    assert "pré-audit" in md.lower()


def test_hashes_computed_from_local_file(tmp_path):
    fw = tmp_path / "firmware.bin"
    fw.write_bytes(FIRMWARE_BYTES)
    payload = {"target": str(fw), "firmware": {"path": str(fw)}, "findings": []}
    md = SalomonReportGenerator().generate_markdown(data=payload)
    import hashlib
    assert hashlib.sha256(FIRMWARE_BYTES).hexdigest() in md
    assert hashlib.md5(FIRMWARE_BYTES).hexdigest() in md


def test_save_markdown_html_and_sbom(tmp_path):
    gen = SalomonReportGenerator()
    md_path = tmp_path / "r.md"
    sbom_path = tmp_path / "r.sbom.json"
    result = gen.save(output_path=str(md_path), fmt="md", data=PAYLOAD,
                      metadata=META, sbom_path=str(sbom_path))
    assert result["status"] == "ok" and md_path.is_file()
    assert result["stats"]["components"] == 2
    document = json.loads(sbom_path.read_text(encoding="utf-8"))
    assert document["bomFormat"] == "CycloneDX"
    assert document["metadata"]["component"]["type"] == "firmware"

    html_path = tmp_path / "r.html"
    result = gen.save(output_path=str(html_path), fmt="html", data=PAYLOAD)
    assert result["format"] == "html" and "<html" in html_path.read_text(encoding="utf-8")


def test_backward_compatible_list_of_findings():
    findings = [{"finding_type": "buffer-overflow", "severity": "HIGH",
                 "description": "read non borné", "tool": "r3con"}]
    md = SalomonReportGenerator().generate_markdown(findings=findings, target="./chall")
    assert "buffer-overflow" not in md  # pas de fuite brute
    assert "## 9. Conformité" in md


def test_component_extractor_from_strings():
    components = extract_components(FIRMWARE_BYTES.decode("utf-8", errors="ignore").splitlines())
    names = {c["name"]: c["version"] for c in components}
    assert names.get("openssl") == "1.0.2k"
    assert names.get("busybox") == "1.31.1"


def test_cli_salomon_rich_payload(tmp_path):
    from click.testing import CliRunner
    from cli.groups.report import report

    src = tmp_path / "analyse.json"
    src.write_text(json.dumps(PAYLOAD), encoding="utf-8")
    meta = tmp_path / "mission.json"
    meta.write_text(json.dumps(META), encoding="utf-8")
    out = tmp_path / "rapport.md"

    result = CliRunner().invoke(report, [
        "salomon", str(src), "--metadata", str(meta),
        "--output", str(out), "--format", "md", "--sbom", "--json-output",
    ])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["status"] == "ok"
    assert payload["stats"]["components"] == 2
    assert out.is_file()
    assert Path(payload["sbom"]["path"]).is_file()


def test_cli_salomon_anonymize(tmp_path):
    """Rapport type public : identité client et chemins masqués, preuves conservées."""
    from click.testing import CliRunner
    from cli.groups.report import report

    src = tmp_path / "analyse.json"
    data = json.loads(json.dumps(PAYLOAD))
    data["target"] = "/home/client/très_privé/firmware.bin"
    data["firmware"]["path"] = "/home/client/très_privé/firmware.bin"
    src.write_text(json.dumps(data), encoding="utf-8")
    meta = tmp_path / "mission.json"
    meta.write_text(json.dumps(META), encoding="utf-8")
    out = tmp_path / "rapport_type.md"

    result = CliRunner().invoke(report, [
        "salomon", str(src), "--metadata", str(meta),
        "--output", str(out), "--format", "md", "--anonymize", "--json-output",
    ])
    assert result.exit_code == 0, result.output
    text = out.read_text(encoding="utf-8")
    assert "Client témoin (anonymisé)" in text
    assert "SAL-EXEMPLE-000" in text
    assert "ACME IoT" not in text
    assert "très_privé" not in text and "/home/client" not in text
    assert "firmware.bin" in text  # nom de fichier conservé
    assert "admin=admin" not in text  # secret toujours masqué


def test_cli_salomon_firmware_anonymize(tmp_path):
    from click.testing import CliRunner
    from cli.groups.report import report

    fw = tmp_path / "firmware.bin"
    fw.write_bytes(FIRMWARE_BYTES)
    out = tmp_path / "rapport_type.md"

    result = CliRunner().invoke(report, [
        "salomon-firmware", str(fw), "--output", str(out), "--format", "md",
        "--anonymize", "--json-output",
    ])
    assert result.exit_code == 0, result.output
    text = out.read_text(encoding="utf-8")
    assert "Exemple public" in text
    assert str(tmp_path) not in text  # chemin complet masqué
    import hashlib
    assert hashlib.sha256(FIRMWARE_BYTES).hexdigest() in text  # preuve conservée


def test_html_uses_salomon_brand(tmp_path):
    gen = SalomonReportGenerator()
    html_path = tmp_path / "r.html"
    gen.save(output_path=str(html_path), fmt="html", data=PAYLOAD, metadata=META)
    html = html_path.read_text(encoding="utf-8")
    assert "SALOMON" in html and "Groupe Citadel" in html
    assert "#0a2239" in html and "#b9972f" in html  # bleu marine / or du PDF de lancement
    assert "#b91c1c" not in html  # ancien rouge générique retiré


def test_pdf_fallback_markdown(tmp_path):
    """Sans WeasyPrint, le PDF retombe proprement en Markdown signalé."""
    gen = SalomonReportGenerator()
    out = tmp_path / "r.pdf"
    result = gen.save(output_path=str(out), fmt="pdf", data=PAYLOAD, metadata=META)
    if result.get("format") == "pdf":
        assert out.is_file()  # WeasyPrint présent dans cet environnement
    else:
        assert result["format"] == "markdown"
        assert result["fallback"] == "markdown"
        assert Path(result["path"]).is_file()
        assert "Cf. §" not in Path(result["path"]).read_text(encoding="utf-8")


def test_cli_salomon_firmware_automatic(tmp_path):
    from click.testing import CliRunner
    from cli.groups.report import report

    fw = tmp_path / "firmware.bin"
    fw.write_bytes(FIRMWARE_BYTES)
    out = tmp_path / "rapport.md"

    result = CliRunner().invoke(report, [
        "salomon-firmware", str(fw), "--output", str(out), "--format", "md", "--json-output",
    ])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["status"] == "ok"
    assert out.is_file()
    text = out.read_text(encoding="utf-8")
    assert "Inventaire logiciel — SBOM" in text
    assert "openssl" in text.lower()
    assert "admin=admin" not in text


def test_offer_intrusion_driver_sections():
    """Offre intrusion autorisée sur un pilote : structure offensive, pas CRA."""
    data = json.loads(json.dumps(PAYLOAD))
    data["findings"].append({
        "id": "SAL-001", "finding_type": "hardcoded-credential", "severity": "CRITICAL",
        "description": "Identifiant codé en dur dans le pilote: admin=admin",
        "location": {"file": "pilote.sys", "function": "DriverEntry", "line": 42},
        "cwe": "CWE-798", "cvss": 9.1, "tool": "r3con",
        "evidence": {"code": "admin=admin"},
    })
    meta = {**META, "offer": "intrusion", "target_type": "driver",
            "authorization_ref": "AUTH-2026-0042"}
    md = SalomonReportGenerator().generate_markdown(data=data, metadata=meta)

    for heading in (
        "Rapport de recherche de vulnérabilités et d’intrusion autorisée — SALOMON",
        "1. Synthèse exécutive",
        "2. Périmètre, autorisation et règles d’engagement",
        "3. Méthodologie, preuve et chaîne d’attaque",
        "4. Plan de test et surface d’attaque",
        "5. Classification du risque",
        "6. Constats techniques détaillés",
        "7. Preuves et artefacts contrôlés",
        "8. Recommandations de correction",
        "10. Limites et réserves",
        "11. Annexes",
    ):
        assert heading in md
    assert "Pilote (driver)" in md
    assert "AUTH-2026-0042" in md
    assert "hardcoded-credential" in md
    assert "CWE-798" in md
    # Preuve d'un secret : jamais en clair, même en offre intrusion.
    assert "admin=admin" not in md
    assert "Valeur masquée" in md
    # Pas de grille de conformité CRA dans le livrable intrusion.
    assert "## 9. Conformité CRA" not in md


def test_offer_reverse_title_and_method():
    meta = {**META, "offer": "reverse", "target_type": "kernel"}
    md = SalomonReportGenerator().generate_markdown(
        data=json.loads(json.dumps(PAYLOAD)), metadata=meta)
    assert "Rapport de reverse engineering — SALOMON" in md
    assert "Reverse engineering" in md
    assert "Module noyau" in md
    assert "## 6. Constats techniques détaillés" in md


def test_cra_with_driver_target_type():
    """Pré-audit CRA sur un pilote : les titres s'adaptent, la grille reste CRA."""
    meta = {**META, "offer": "preaudit", "target_type": "driver"}
    md = SalomonReportGenerator().generate_markdown(
        data=json.loads(json.dumps(PAYLOAD)), metadata=meta)
    assert "## 4. Identité du pilote et extraction" in md
    assert "## 9. Conformité CRA / ETSI EN 303 645 / IEC 62443" in md
    assert "Pilote (driver) analysé" in md


def test_cli_salomon_audit_intrusion_pdf_default(tmp_path):
    """salomon-audit : PDF par défaut (livrable client), offre/type dans les stats."""
    from click.testing import CliRunner
    from cli.groups.report import report

    fw = tmp_path / "pilote.sys"
    fw.write_bytes(FIRMWARE_BYTES)
    out = tmp_path / "rapport.pdf"

    result = CliRunner().invoke(report, [
        "salomon-audit", str(fw), "--offer", "intrusion",
        "--target-type", "driver", "--output", str(out), "--json-output",
    ])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["status"] == "ok"
    assert payload["stats"]["offer"] == "intrusion"
    assert payload["stats"]["target_type"] == "driver"
    produced = Path(payload["path"])
    assert produced.is_file()
    if payload["format"] == "pdf":
        assert produced.read_bytes()[:4] == b"%PDF"  # vrai PDF SALOMON marqué
    else:  # WeasyPrint absent : repli Markdown signalé, jamais d'échec silencieux
        assert payload["format"] == "markdown"
        assert "Constats techniques détaillés" in produced.read_text(encoding="utf-8")


def test_identify_ignores_random_short_magics(tmp_path):
    """Campagne réelle : MZ/gzip au hasard dans les flux compressés = bruit, pas des composants."""
    from modules.firmware.firmware_analyzer import FirmwareAnalyzer

    blob = tmp_path / "bruit.bin"
    blob.write_bytes((b"MZ" * 300) + (b"\x1f\x8bZ" * 300) + b"\x00" * 64)
    fw = FirmwareAnalyzer(str(blob))
    assert fw.load()
    counts = fw.identify().get("component_counts", {})
    assert counts.get("gzip compressed", 0) == 0
    assert counts.get("PE binary (Windows/UEFI)", 0) == 0

    valid = tmp_path / "gzip.bin"
    valid.write_bytes(b"\x1f\x8b\x08\x00" + b"\x00" * 32 + b"contenu-utile-ici")
    fw2 = FirmwareAnalyzer(str(valid))
    assert fw2.load()
    assert fw2.identify().get("component_counts", {}).get("gzip compressed", 0) >= 1


def test_verification_disabled_no_kernel_warning_false_positive(tmp_path):
    """Un warning noyau 'may be insecure' n'est pas une vérification désactivée."""
    from modules.firmware.firmware_analyzer import FirmwareAnalyzer

    blob = tmp_path / "fw.bin"
    blob.write_bytes(
        b"warning: uses deprecated capabilities in a way that may be insecure\n"
        b"set context verify SSL_VERIFY_NONE\n")
    fw = FirmwareAnalyzer(str(blob))
    assert fw.load()
    fw.extract_strings()
    types = [f["type"] for f in fw.scan_vulns()]
    assert types.count("Verification Disabled") == 1


def test_cli_audit_dedupes_repeated_findings(tmp_path):
    """Même chaîne à 12 offsets = au plus 3 constats du même type dans le rapport."""
    from click.testing import CliRunner
    from cli.groups.report import report

    fw = tmp_path / "fw.bin"
    fw.write_bytes((b"jtag boundary scan debug interface\n" * 12)
                   + (b"telnetd service exposed here\n" * 8))
    out = tmp_path / "rapport.md"
    result = CliRunner().invoke(report, [
        "salomon-audit", str(fw), "--offer", "intrusion",
        "--format", "md", "--output", str(out), "--json-output",
    ])
    assert result.exit_code == 0, result.output
    text = out.read_text(encoding="utf-8")
    jtag_headings = [ln for ln in text.splitlines()
                     if ln.startswith("####") and "JTAG" in ln]
    assert 1 <= len(jtag_headings) <= 3


MINI_CVE_INDEX = {
    "generated": "2026-12-09T00:00:00Z",
    "sources": ["OSV:Debian"],
    "packages": {
        "openssl": [{
            "id": "CVE-2021-3711", "summary": "Débordement SM2 OpenSSL.",
            "cvss": 9.8, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "introduced": "1.0.2", "fixed": "1.0.2l", "fixed_version": "1.0.2l",
            "last_affected": None, "cwe": "CWE-120",
        }],
        "busybox": [{
            "id": "CVE-2022-0001", "summary": "Faille BusyBox.",
            "cvss": 7.5, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            "introduced": "1.20.0", "fixed": "1.20.3", "fixed_version": "1.20.3",
            "last_affected": None, "cwe": None,
        }],
    },
}


def test_cvss_v3_base_scores():
    from modules.knowledge.cve_correlation import cvss_v3_base_score

    assert cvss_v3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert cvss_v3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H") == 10.0
    assert cvss_v3_base_score("pas-un-vecteur") is None


def test_version_compare_debian_style():
    from modules.knowledge.cve_correlation import compare_versions, is_affected

    assert compare_versions("1.0.2", "1.0.2k") < 0
    assert compare_versions("1.0.2k", "1.0.2l") < 0
    assert compare_versions("2.6.31", "2.6.32") < 0
    assert compare_versions("1.28.4", "1.28.4") == 0
    assert is_affected("1.0.2k", "1.0.2", "1.0.2l")
    assert not is_affected("1.1.1", "1.0.2", "1.0.2l")
    assert not is_affected("inconnue", "1.0.2", "1.0.2l")


def test_correlate_components_from_mini_index():
    from modules.knowledge.cve_correlation import correlate_components

    cves = correlate_components(
        [{"name": "openssl", "version": "1.0.2k"},
         {"name": "busybox", "version": "1.35.0"}],  # 1.35 > correctif 1.20.3 : non affecté
        index=MINI_CVE_INDEX)
    assert [c["id"] for c in cves] == ["CVE-2021-3711"]
    assert cves[0]["severity"] == "CRITICAL"
    assert cves[0]["exploitability"] == "likely"
    assert cves[0]["fixed_version"] == "1.0.2l"
    assert "Réseau" in cves[0]["reachability"]


def test_correlate_caps_per_component_with_total():
    """Le noyau matche des milliers d'historiques : top 25 gardé, total conservé."""
    from modules.knowledge.cve_correlation import correlate_components

    linux = {"packages": {"linux": [
        {"id": f"CVE-2020-{1000 + i}", "summary": f".kernel {i}",
         "cvss": 5.0 + i * 0.1, "cvss_vector": "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:L/A:L",
         "introduced": "0", "fixed": "99.0", "fixed_version": "99.0",
         "last_affected": None, "cwe": None} for i in range(40)]}}
    cves = correlate_components([{"name": "linux-kernel", "version": "2.6.31"}], index=linux)
    assert len(cves) == 25
    assert cves[0]["_matches_total"] == 40
    assert cves[0]["cvss"] >= cves[-1]["cvss"]  # tri CVSS décroissant respecté


def test_generator_auto_correlates_from_local_index(tmp_path, monkeypatch):
    index_path = tmp_path / "osv-index.json"
    index_path.write_text(json.dumps(MINI_CVE_INDEX), encoding="utf-8")
    monkeypatch.setenv("R3CON_CVE_INDEX", str(index_path))

    data = json.loads(json.dumps(PAYLOAD))
    data.pop("cves", None)
    data.pop("cves_evaluated", None)
    data["sbom"] = {"components": [
        {"name": "openssl", "version": "1.0.2k", "source": "binary-strings"}]}
    out = tmp_path / "r.md"
    result = SalomonReportGenerator().save(
        output_path=str(out), fmt="md", data=data, metadata=META)
    assert result["stats"]["cves"] >= 1
    text = out.read_text(encoding="utf-8")
    section6 = text.split("## 6.", 1)[1].split("## 7.", 1)[0]
    assert "CVE-2021-3711" in section6
    assert "index OSV local" in section6


def test_cli_cve_db_status_absent(tmp_path, monkeypatch):
    from click.testing import CliRunner
    from cli.groups.report import report

    monkeypatch.setenv("R3CON_CVE_INDEX", str(tmp_path / "absent.json"))
    result = CliRunner().invoke(report, ["cve-db", "status", "--json-output"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["present"] is False


def test_elf_relocatable_kernel_module_arch_hint(tmp_path):
    """Un .ko est un ELF relogeable (type 1) : son architecture doit être vue."""
    import struct

    from modules.firmware.firmware_analyzer import FirmwareAnalyzer

    blob = tmp_path / "driver.ko"
    header = bytearray(64)
    header[:4] = b"\x7fELF"
    header[4] = 1  # 32-bit
    header[5] = 1  # little-endian
    struct.pack_into("<H", header, 16, 1)    # ET_REL (module noyau)
    struct.pack_into("<H", header, 18, 40)   # EM_ARM
    struct.pack_into("<I", header, 20, 1)    # EV_CURRENT
    blob.write_bytes(bytes(header) + b"\x00" * 128 + b"driver-string-utile\n")
    fw = FirmwareAnalyzer(str(blob))
    assert fw.load()
    hints = fw.identify().get("arch_hints", [])
    assert any("ARM" in h for h in hints), hints


def test_salomon_audit_extracts_squashfs_rootfs(tmp_path):
    """Firmware = en-tête + SquashFS : la racine extraite est analysée (telnet vu)."""
    import shutil
    import subprocess

    import pytest
    if not shutil.which("mksquashfs"):
        pytest.skip("mksquashfs absent")

    from click.testing import CliRunner
    from cli.groups.report import report

    root = tmp_path / "racine"
    (root / "sbin").mkdir(parents=True)
    (root / "sbin" / "service").write_text(
        "#!/bin/sh\ntelnetd -l /bin/sh -p 2323\n", encoding="utf-8")
    (root / "www").mkdir(parents=True)
    (root / "www" / "app.lua").write_text(
        'local cmd = luci.http.formvalue("cmd")\nos.execute(cmd)\n', encoding="utf-8")
    squash = tmp_path / "racine.squashfs"
    subprocess.run(["mksquashfs", str(root), str(squash), "-quiet", "-noappend"],
                   check=True, capture_output=True, timeout=120)
    fw_file = tmp_path / "firmware.bin"
    fw_file.write_bytes(b"\x00" * 1024 + squash.read_bytes())
    fw_file.write_bytes(fw_file.read_bytes() + b"\x00" * 300000)  # > seuil extraction

    out = tmp_path / "rapport.md"
    result = CliRunner().invoke(report, [
        "salomon-audit", str(fw_file), "--offer", "intrusion",
        "--format", "md", "--output", str(out), "--json-output",
    ])
    assert result.exit_code == 0, result.output
    text = out.read_text(encoding="utf-8")
    assert "Fichiers extraits" in text
    assert "Telnet" in text  # constat issu du script de la racine extraite
    assert "Web: exécution de commande Lua" in text  # motif web sur fichier extrait


def test_format_strings_are_not_secrets(tmp_path):
    """Campagne Tasmota : 'password=%s' est un template, pas un secret codé en dur."""
    from modules.firmware.firmware_analyzer import FirmwareAnalyzer

    blob = tmp_path / "fw.bin"
    blob.write_bytes(
        b"user=%s&password=%s&proto=mqtt\n"
        b'{"WARNING":"Need user=<username>&password=<password>"}\n'
        b"admin_password=correcthorsebatterystaple\n")
    fw = FirmwareAnalyzer(str(blob))
    assert fw.load()
    fw.extract_strings()
    findings = fw.scan_vulns()
    hardcoded = [f for f in findings if f["type"] == "Hardcoded Credential"]
    assert len(hardcoded) == 1  # seul le vrai mot de passe affecté
    assert "correcthorsebatterystaple" in hardcoded[0]["description"]


def test_gzipped_firmware_is_decompressed_for_analysis(tmp_path):
    """Un firmware .img.gz (OpenWrt x86) est décompressé avant analyse."""
    import gzip

    from click.testing import CliRunner
    from cli.groups.report import report

    fw = tmp_path / "image.img.gz"
    with gzip.open(fw, "wb") as fh:
        fh.write(b"\x00" * 512 + b"telnetd -l /bin/sh -p 2323\n"
                 + b"BusyBox v1.36.1 (2024.01.01) multi-call binary\n" + b"\x00" * 512)
    out = tmp_path / "rapport.md"
    result = CliRunner().invoke(report, [
        "salomon-audit", str(fw), "--offer", "intrusion",
        "--format", "md", "--output", str(out), "--json-output",
    ])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["stats"]["components"] >= 1  # BusyBox 1.36.1 vu après décompression
    text = out.read_text(encoding="utf-8")
    assert "Telnet" in text

    # Gzip corrompu : repli sur l'original, qui ne doit JAMAIS être supprimé.
    corrupt = tmp_path / "corrompu.img.gz"
    corrupt.write_bytes(b"\x1f\x8b" + b"\xff" * 256)
    out2 = tmp_path / "rapport2.md"
    result2 = CliRunner().invoke(report, [
        "salomon-audit", str(corrupt), "--offer", "preaudit",
        "--format", "md", "--output", str(out2), "--json-output",
    ])
    assert result2.exit_code == 0, result2.output
    assert corrupt.is_file() and corrupt.stat().st_size == 258


def test_default_cred_combo_requires_short_separator(tmp_path):
    """Campagne Tasmota : 'Web Admin … champ password' (HTML) n'est pas un combo."""
    from modules.firmware.firmware_analyzer import FirmwareAnalyzer

    blob = tmp_path / "fw.bin"
    blob.write_bytes(
        b"<b>Web Admin</b> panel with a password field and many other html controls\n")
    fw = FirmwareAnalyzer(str(blob))
    assert fw.load()
    fw.extract_strings()
    types = [f["type"] for f in fw.scan_vulns()]
    assert "Default Cred Combo" not in types
    assert "Default Credential" not in types

    blob.write_bytes(b"default login admin:password for the console\n")
    fw2 = FirmwareAnalyzer(str(blob))
    assert fw2.load()
    fw2.extract_strings()
    combos = [f for f in fw2.scan_vulns()
              if f["type"] in ("Default Cred Combo", "Default Credential")
              and "admin:password" in f["description"]]
    assert len(combos) == 1


def test_find_kernel_version_in_compressed_payloads():
    """bzImage gzip, uImage XZ et LZMA-alone : la bannière noyau est retrouvée."""
    import gzip as gzip_module
    import lzma

    from cli.groups.report import _find_kernel_version

    banner = b"Linux version 6.1.38 (builder@host) (gcc) #1 SMP\n"
    payload = b"\x00" * 2048 + banner + b"\x00" * 2048

    assert _find_kernel_version(gzip_module.compress(payload)) == "6.1.38"
    assert _find_kernel_version(lzma.compress(payload, format=lzma.FORMAT_XZ)) == "6.1.38"
    assert _find_kernel_version(
        lzma.compress(payload, format=lzma.FORMAT_ALONE)) == "6.1.38"
    assert _find_kernel_version(b"rien ici") == ""

    # En-tête uImage legacy : la version est dans le champ nom ( noyaux MIPS ).
    uimage = (b"\x27\x05\x19\x56" + b"\x00" * 28
              + b"MIPS OpenWrt Linux-5.15.167" + b"\x00" * 5 + b"\x00" * 256)
    assert _find_kernel_version(uimage) == "5.15.167"


def test_squashfs_not_extracted_detection(tmp_path):
    from cli.groups.report import _squashfs_not_extracted

    root = tmp_path / "extract"
    root.mkdir()
    blob = root / "100000.squashfs"
    blob.write_bytes(b"hsqs" + b"\x00" * 64)
    assert _squashfs_not_extracted([(blob, blob.stat().st_size)], root) is True

    extracted_file = root / "squashfs-root" / "etc" / "passwd"
    extracted_file.parent.mkdir(parents=True)
    extracted_file.write_text("root:x:0:0::/root:/bin/sh\n", encoding="utf-8")
    inventory = [(blob, blob.stat().st_size),
                 (extracted_file, extracted_file.stat().st_size)]
    assert _squashfs_not_extracted(inventory, root) is False


def test_package_status_parsers():
    """Reprise agent précédent : opkg/apk/dpkg -> composants SBOM sourcés."""
    from modules.firmware.component_extractor import (
        parse_apk_installed,
        parse_dpkg_status,
        parse_opkg_status,
        parse_os_release,
    )

    opkg = parse_opkg_status(
        "Package: busybox\nVersion: 1.36.1-r1\nArchitecture: x86_64\n\n"
        "Package: openssl-util\nVersion: 3.0.9-r1\n\n")
    assert [(c["name"], c["version"]) for c in opkg] == [
        ("busybox", "1.36.1-r1"), ("openssl-util", "3.0.9-r1")]
    assert opkg[0]["source"] == "opkg-status" and opkg[0]["confidence"] == 0.95

    apk = parse_apk_installed("P:musl\nV:1.2.4-r3\n\nP:zlib\nV:1.3-r0\n")
    assert [(c["name"], c["version"]) for c in apk] == [("musl", "1.2.4-r3"), ("zlib", "1.3-r0")]

    dpkg = parse_dpkg_status(
        "Package: curl\nVersion: 7.88.1-10+deb12u5\nStatus: install ok installed\n\n")
    assert [(c["name"], c["version"]) for c in dpkg] == [("curl", "7.88.1-10+deb12u5")]

    osrel = parse_os_release('NAME="OpenWrt"\nVERSION_ID="23.05.5"\nID=openwrt\n')
    assert osrel and osrel[0]["source"] == "os-release"


def test_rootfs_inventory_components(tmp_path):
    """Inventaire racine : opkg + modules noyau + bibliothèque versionnée."""
    from modules.firmware.component_extractor import extract_rootfs_components

    root = tmp_path / "racine"
    (root / "usr/lib/opkg").mkdir(parents=True)
    (root / "usr/lib/opkg/status").write_text(
        "Package: busybox\nVersion: 1.36.1-r1\n\nPackage: dnsmasq\nVersion: 2.90-r1\n\n",
        encoding="utf-8")
    mod = root / "lib/modules/5.15.167/kernel/net"
    mod.mkdir(parents=True)
    (mod / "e1000e.ko").write_bytes(b"\x7fELF" + b"\x00" * 64)
    lib = root / "lib"
    lib.mkdir(exist_ok=True)
    (lib / "libssl.so.1.1").write_bytes(b"\x7fELF" + b"\x00" * 64)
    inventory = [(p, p.stat().st_size) for p in sorted(root.rglob("*")) if p.is_file()]

    comps = extract_rootfs_components(inventory, root)
    by_name = {c["name"]: c for c in comps}
    assert by_name["busybox"]["version"] == "1.36.1-r1"
    assert by_name["dnsmasq"]["source"] == "opkg-status"
    assert by_name["linux-kernel"]["version"] == "5.15.167"
    assert "libssl" in by_name


def test_kernel_version_info_sources():
    """Noyau : vermagic (.ko), FIT/DTB et Android boot image."""
    import struct

    from cli.groups.report import _find_kernel_version_info

    assert _find_kernel_version_info(b"vermagic=6.6.1 SMP preempt mod_unload \x00") == \
        ("6.6.1", "vermagic")

    fit = bytearray(4096)
    fit[0:4] = b"\xd0\x0d\xfe\xed"
    struct.pack_into(">I", fit, 4, 4096)
    fit[40:80] = b"Linux-6.10.2\x00".ljust(40, b"\x00")
    assert _find_kernel_version_info(bytes(fit)) == ("6.10.2", "fit-dtb")

    android = bytearray(2048)
    android[0:8] = b"ANDROID!"
    struct.pack_into("<I", android, 8, 4096)    # kernel_size
    struct.pack_into("<I", android, 36, 2048)   # page_size
    android[64:120] = b"Linux-5.10.226 stuff\x00".ljust(56, b"\x00")
    version, source = _find_kernel_version_info(bytes(android))
    assert version == "5.10.226"
    assert source.startswith("android")


def test_tools_status_shape():
    from modules.firmware.firmware_analyzer import FirmwareAnalyzer

    diag = FirmwareAnalyzer.tools_status()
    for tool in ("binwalk", "sasquatch", "unsquashfs"):
        assert tool in diag
        assert "present" in diag[tool] and "path" in diag[tool]
    assert isinstance(diag.get("warnings"), list)


def test_watch_delta_roundtrip(tmp_path, monkeypatch):
    """Surveillance : baseline figée, delta contre l'index courant, rapport écrit."""
    from modules.knowledge.cve_correlation import (
        diff_watch_baseline,
        save_watch_baseline,
    )

    watch_dir = tmp_path / "watch"
    monkeypatch.setenv("R3CON_WATCH_DIR", str(watch_dir))
    comps = [{"name": "openssl", "version": "1.0.2k"}]
    saved = save_watch_baseline("routeur-test", components=comps, cves=[],
                                target="fw.bin", sha256="abc", watch_dir=watch_dir)
    assert saved["status"] == "ok" and saved["cves"] == 0

    delta = diff_watch_baseline("routeur-test", index=MINI_CVE_INDEX, watch_dir=watch_dir)
    assert delta["status"] == "ok"
    assert [c["id"] for c in delta["new_cves"]] == ["CVE-2021-3711"]

    out = tmp_path / "delta.md"
    rep = SalomonReportGenerator().save_watch_delta(delta, output_path=str(out), fmt="md")
    assert rep["status"] == "ok" and rep["new_cves"] == 1
    text = out.read_text(encoding="utf-8")
    assert "Nouvelles CVE" in text and "CVE-2021-3711" in text


def test_html_cover_and_toc(tmp_path):
    html_path = tmp_path / "r.html"
    SalomonReportGenerator().save(output_path=str(html_path), fmt="html",
                                  data=PAYLOAD, metadata=META)
    html = html_path.read_text(encoding="utf-8")
    assert "salomon-cover" in html and "cover-brand" in html
    assert 'class="toc"' in html or "class='toc'" in html.replace('"', "'")
    assert "SALOMON — Groupe Citadel" in html  # métadonnées auteur du PDF-dessous


def test_real_pdf_header_when_weasyprint_present(tmp_path):
    try:
        import importlib
        importlib.import_module("weasyprint")
    except Exception:
        import pytest
        pytest.skip("WeasyPrint absent de cet environnement")
    out = tmp_path / "rapport_salomon.pdf"
    result = SalomonReportGenerator().save(
        output_path=str(out), fmt="pdf", data=PAYLOAD, metadata=META)
    assert result["format"] == "pdf"
    assert out.read_bytes()[:4] == b"%PDF"
    assert out.stat().st_size > 5000


def test_conformity_coverage_blocks_verdict():
    """Un score élevé sur une couverture faible ne doit pas devenir un verdict."""
    results = ([{"status": "Conforme"}] * 8
               + [{"status": "Non évalué"}] * 4)
    score = SalomonReportGenerator._conformity_score(results)
    assert score["evaluated"] == 8
    assert score["total"] == 12
    assert score["coverage"] == 67
    verdict = SalomonReportGenerator._verdict(
        score["score"], score["counts"], coverage=score["coverage"],
        evaluated=score["evaluated"], total=score["total"])
    assert "Non évaluable en l'état" in verdict
    assert "8/12" in verdict


def test_cve_not_conforme_without_sbom():
    """Sans inventaire versionné, l'exigence CVE reste « Non évalué »."""
    data = {
        "target": "firmware.rfu",
        "firmware": {"path": "firmware.rfu",
                     "extraction": {"rootfs_present": False,
                                    "method": "binwalk — payloads extraits"}},
        "sbom": {"components": []},
        "cves": [],
        "cves_evaluated": True,
        "secrets_evaluated": True,
        "crypto_evaluated": True,
        "findings": [],
        "tests_done": ["Reconnaissance et inventaire", "Secrets", "Cryptographie"],
    }
    md = SalomonReportGenerator().generate_markdown(data=data, metadata={})
    assert "Non évaluable en l'état" in md
    section = md.split("## 9.", 1)[1].split("## 10.", 1)[0]
    cve_row = next(line for line in section.splitlines()
                   if "Vulnérabilités connues" in line)
    assert "Non évalué" in cve_row
    assert "| Conforme |" not in cve_row
    assert "monolithique" in md or "système de fichiers racine" in md


def test_pjl_container_detected(tmp_path):
    """Un en-tête PJL/RFU doit exposer modèle et version, pas rester anonyme."""
    from modules.firmware.firmware_analyzer import FirmwareAnalyzer

    fw = tmp_path / "HP_Test.rfu"
    fw.write_bytes(
        b"\x1b%-12345X@PJL DEFAULT SERVICEMODE = HPBOISEID\r\n"
        b"@PJL COMMENT VERSION=20200612\r\n"
        b"@PJL COMMENT DATECODE=20200612\r\n"
        b"@PJL COMMENT MODEL=HP Color LaserJet M254dw\r\n"
        b"@PJL COMMENT MODEL=HP Color LaserJet M254cdw\r\n"
        b"@PJL UPGRADE SIZE=6061376\r\n"
        b"@PJL UPGRADE SIZE=1000\r\n"
        b"\x1b%-12345X" + b"\x00" * 4096)
    analyzer = FirmwareAnalyzer(str(fw))
    assert analyzer.load()
    pjl = analyzer.identify().get("pjl") or {}
    assert pjl.get("container") == "PJL/RFU"
    assert pjl.get("version") == "20200612"
    assert "HP Color LaserJet M254dw" in pjl.get("models", [])
    assert pjl.get("upgrade_segments") == 2
    assert pjl.get("upgrade_size") == "6062376"


def test_rootfs_presence_detection(tmp_path):
    """Une extraction de payloads sans arborescence Unix n'est pas une racine."""
    from cli.groups.report import _rootfs_present

    root = tmp_path / "extract"
    osrel = root / "_fw.bin.extracted" / "squashfs-root" / "etc" / "os-release"
    osrel.parent.mkdir(parents=True)
    osrel.write_text("ID=openwrt\n", encoding="utf-8")
    assert _rootfs_present([(osrel, osrel.stat().st_size)], root) is True

    mono = tmp_path / "mono"
    blob = mono / "_fw.rfu.extracted" / "11F00CB"
    blob.parent.mkdir(parents=True)
    blob.write_bytes(b"payload")
    assert _rootfs_present([(blob, blob.stat().st_size)], mono) is False


def test_established_nonconformities_override_coverage():
    """Une non-conformité prouvée ne doit pas être masquée par « Non évaluable »."""
    results = ([{"status": "Non conforme"}] * 12
               + [{"status": "Conforme"}] * 1
               + [{"status": "Non évalué"}] * 5)
    score = SalomonReportGenerator._conformity_score(results)
    assert score["coverage"] < 75
    verdict = SalomonReportGenerator._verdict(
        score["score"], score["counts"], coverage=score["coverage"],
        evaluated=score["evaluated"], total=score["total"])
    assert verdict.startswith("Non conforme")
    assert "Non évaluable" not in verdict


def test_jtag_regex_requires_word_boundary(tmp_path):
    """« swd » isolé par de la ponctuation ne doit pas produire un faux JTAG."""
    from modules.firmware.firmware_analyzer import FirmwareAnalyzer

    fw = tmp_path / "blob.bin"
    fw.write_bytes(b"\x00" * 64
                   + b"pSwd>y/ and ,CsWD8 noise and `sWD:v, more\x00"
                   + b"exposed serial wire debug header\x00")
    analyzer = FirmwareAnalyzer(str(fw))
    assert analyzer.load()
    jtag = [f for f in analyzer.scan_vulns() if f["type"] == "JTAG Interface"]
    assert len(jtag) == 1, jtag
    assert "serial wire debug" in jtag[0]["description"]


def test_nested_archives_detected(tmp_path):
    """Une archive dans l'archive (ZIP -> .fpg -> .efu) doit être signalée."""
    from cli.groups.report import _nested_archives

    root = tmp_path / "extract"
    outer = root / "_fw.zip.extracted" / "StylusPro4900" / "M001605110.fpg"
    outer.parent.mkdir(parents=True)
    outer.write_bytes(b"PK\x03\x04" + b"\x00" * 2048)
    plain = root / "_fw.zip.extracted" / "readme.txt"
    plain.write_text("firmware update\n", encoding="utf-8")

    found = _nested_archives([(outer, outer.stat().st_size),
                              (plain, plain.stat().st_size)], root)
    assert found == ["_fw.zip.extracted/StylusPro4900/M001605110.fpg"]
    # La copie de l'archive source (même taille que la cible) n'est pas imbriquée.
    assert _nested_archives([(outer, outer.stat().st_size)], root,
                            exclude_size=outer.stat().st_size) == []


def test_service_hints_ignore_binary_noise(tmp_path):
    """« ssh » dans du binaire compressé n'est pas un service exposé."""
    from modules.firmware.firmware_analyzer import FirmwareAnalyzer

    noise = tmp_path / "noise.bin"
    noise.write_bytes(b"\x00" * 128 + b"\x91\xd6\x88ssh\x8d\xf4\x94" + b"\xff" * 128)
    analyzer = FirmwareAnalyzer(str(noise))
    assert analyzer.load()
    assert analyzer.identify().get("service_hints") == []

    banner = tmp_path / "banner.bin"
    banner.write_bytes(b"\x00" * 64 + b"sshd: OpenSSH_7.9 telnetd ready\n" + b"\x00" * 64)
    analyzer = FirmwareAnalyzer(str(banner))
    assert analyzer.load()
    hints = analyzer.identify().get("service_hints") or []
    assert "ssh" in hints and "telnetd" in hints


def test_attack_surface_not_evaluated_without_inventory():
    """Sans racine ni SBOM, l'absence de service observée n'est pas une preuve."""
    data = {
        "target": "monolith.rfu",
        "firmware": {"path": "monolith.rfu", "service_hints": [],
                     "extraction": {"rootfs_present": False}},
        "sbom": {"components": []},
        "findings": [],
        "cves_evaluated": True,
        "secrets_evaluated": True,
        "crypto_evaluated": True,
        "tests_done": ["Reconnaissance", "Surface d'attaque"],
    }
    md = SalomonReportGenerator().generate_markdown(data=data, metadata={})
    section = md.split("## 9.", 1)[1].split("## 10.", 1)[0]
    rows = [line for line in section.splitlines() if "Surface d'attaque" in line]
    assert rows, section
    assert all("Non évalué" in row for row in rows), rows


def test_score_not_published_below_coverage_threshold():
    """Un score parfait sur une minorité d'exigences ne doit pas être publié."""
    data = {
        "target": "monolith.rfu",
        "firmware": {"path": "monolith.rfu", "service_hints": [],
                     "extraction": {"rootfs_present": False}},
        "sbom": {"components": []},
        "findings": [],
        "cves_evaluated": True,
        "secrets_evaluated": True,
        "crypto_evaluated": True,
        "tests_done": ["Reconnaissance", "Secrets", "Cryptographie", "Surface d'attaque"],
    }
    md = SalomonReportGenerator().generate_markdown(data=data, metadata={})
    assert "Score non publié" in md
    assert "100 / 100" not in md
    assert "Non évaluable en l'état" in md
