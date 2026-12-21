"""Tests d'intégration FIRMSTRIKE ↔ r3con (hermétiques, hors ligne).

Couvre : conversion des constats, chaîne d'exploitation, plan d'attaque,
exports STIX/SARIF, conformité ETSI/IEC, remédiation, PoC filigranés,
analyse d'image/racine, journal d'audit chaîné et CLI.
"""
from __future__ import annotations

import json
from pathlib import Path

from modules.integration import firmstrike_bridge as fb

PAYLOAD = {
    "target": "firmware.bin",
    "firmware": {"path": "firmware.bin", "size": 4096},
    "sbom": {"components": [{"name": "busybox", "version": "1.36.1"}]},
    "findings": [
        {"severity": "CRITICAL", "type": "Telnet backdoor with custom port",
         "description": "telnetd -l /bin/sh", "location": {"file": "sbin/service"}},
        {"severity": "HIGH", "type": "Command injection",
         "description": "os.execute(cmd)"},
        {"severity": "HIGH", "type": "Hard-coded credential",
         "description": "password=admin"},
        {"severity": "MEDIUM", "type": "TLS faible", "description": "SSLv3"},
    ],
}


# ───────────────────────── mapping & planification ─────────────────────────

def test_findings_from_payload_maps_kind_and_severity():
    drafts = fb.findings_from_payload(PAYLOAD)
    kinds = {d.title: d.kind for d in drafts}
    assert kinds["Telnet backdoor with custom port"] == "exposed_service"
    assert kinds["Command injection"] == "rce"
    assert kinds["Hard-coded credential"] == "secret"
    assert kinds["TLS faible"] == "weak_config"
    assert {d.severity for d in drafts} == {"critical", "high", "medium"}
    assert all(d.module == "r3con" for d in drafts)


def test_findings_from_payload_dedupes_and_handles_garbage():
    payload = {"findings": [
        {"severity": "HIGH", "type": "X", "description": "d"},
        {"severity": "HIGH", "type": "X", "description": "d"},
        "pas un dict",
        {"severity": "inconnu", "type": "Y"},
    ]}
    drafts = fb.findings_from_payload(payload)
    assert len(drafts) == 2
    assert drafts[1].severity == "info"


def test_chain_reports_blockers_honestly():
    chain = fb.chain_from_payload(PAYLOAD)
    steps = chain["steps"]
    assert [s["kind"] for s in steps][:3] == ["secret", "weak_config", "exposed_service"]
    rce = next(s for s in steps if s["kind"] == "rce")
    assert rce["requires"] == ["auth_bypass"]
    assert rce["satisfied"] is False
    assert chain["complete"] is False
    assert chain["blockers"]


def test_plan_is_staged_and_offline_where_possible():
    plan = fb.plan_from_payload(PAYLOAD, target="routeur-test")
    ids = [s["id"] for s in plan["stages"]]
    assert ids[0] == "scope"
    assert {"static", "report"} <= set(ids)
    assert plan["offline_stages"] >= 2
    assert plan["needs_live_actions"] is True
    emulation = next(s for s in plan["stages"] if s["id"] == "emulation")
    assert emulation["requires_confirmation"] is True


def test_plan_without_findings_warns():
    plan = fb.plan_from_payload({"findings": []}, target="vide")
    assert plan["warnings"]


# ───────────────────────── exports & conformité ─────────────────────────

def test_stix_bundle_shape():
    bundle = fb.stix_bundle(PAYLOAD, scan_id="test-1")
    assert bundle["type"] == "bundle"
    types = [o["type"] for o in bundle["objects"]]
    assert "identity" in types
    assert types.count("indicator") == 4
    for obj in bundle["objects"]:
        if obj["type"] == "indicator":
            assert obj["pattern_type"] == "stix"


def test_sarif_locations_and_levels():
    log = fb.sarif_log(PAYLOAD, firmware="firmware.bin")
    run = log["runs"][0]
    assert log["version"] == "2.1.0"
    assert len(run["results"]) == 4
    levels = {r["level"] for r in run["results"]}
    assert levels <= {"error", "warning", "note"}
    assert any(r.get("locations") for r in run["results"])


def test_compliance_matrices_statuses():
    data = fb.compliance_matrices(PAYLOAD)
    etsi = data["etsi_en_303_645"]["results"]
    assert any(row["status"] == "fail" for row in etsi)
    assert any(row["status"] in ("pass", "na") for row in etsi)
    assert isinstance(data["iec_62443"], list)


# ───────────────────────── remédiation & PoC ─────────────────────────

def test_remediation_strategies_and_ota():
    data = fb.remediation_plan(PAYLOAD)
    by_title = {item["title"]: item for item in data["strategies"]}
    assert by_title["Hard-coded credential"]["strategy"] == "rotate_and_remove"
    assert by_title["Command injection"]["strategy"] == "harden_config"
    assert by_title["TLS faible"]["strategy"] == "crypto_migration"
    assert "checklist" in data["ota_checklist"].lower()


def test_poc_pack_is_inert_and_watermarked(tmp_path):
    data = fb.write_poc_pack(PAYLOAD, tmp_path, limit=2)
    assert data["count"] == len(data["written"]) >= 2
    for path in map(Path, data["written"]):
        text = path.read_text(encoding="utf-8")
        assert "R3C-00" in text          # filigrane du constat
        assert "def check(" in text      # sonde bénigne, pas d'exploit armé
        assert "rm -rf" not in text


# ───────────────────────── analyse locale ─────────────────────────

def test_scan_image_never_leaks_secret_value(tmp_path):
    target = tmp_path / "config.bin"
    target.write_text(
        "password=SuperSecret123\napi_key=AKIAIOSFODNN7EXAMPLE\n"
        "server=https://ota.example.org/fw\n",
        encoding="utf-8")
    data = fb.scan_image(target)
    dumped = json.dumps(data)
    assert "SuperSecret123" not in dumped
    assert "AKIAIOSFODNN7EXAMPLE" not in dumped
    assert data["secrets"]
    assert all(len(hit["fingerprint"]) == 12 for hit in data["secrets"])
    assert any("ota.example.org" in e["value"] for e in data["endpoints"])


def test_scan_root_and_raw_findings(tmp_path):
    root = tmp_path / "rootfs"
    (root / "etc").mkdir(parents=True)
    (root / "etc" / "config.ini").write_text("password=UltraSecret!\n", encoding="utf-8")
    (root / "etc" / "net.conf").write_text("mqtt://10.1.2.3:1883\n", encoding="utf-8")

    scan = fb.scan_root(root)
    assert scan["secrets"]
    summary = fb.scan_summary(scan)
    assert summary["secrets"] >= 1

    findings = fb.raw_findings(scan)
    assert findings and all("tool" in f for f in findings)
    assert "UltraSecret!" not in json.dumps(findings)
    assert any(f["severity"] == "HIGH" for f in findings)


# ───────────────────────── politique & audit ─────────────────────────

def _policy_files(tmp_path, *, expired: bool = False):
    policy = tmp_path / "firmstrike.policy.yaml"
    policy.write_text(
        "version: 1\n"
        "local:\n  decision: ALLOW\n"
        "network:\n  decision: ALLOW\n  require_scope: true\n"
        "hardware:\n  decision: REQUIRE_CONFIRMATION\n"
        "exploitation:\n  decision: REQUIRE_CONFIRMATION\n",
        encoding="utf-8")
    scope = tmp_path / "authorized.yaml"
    scope.write_text(
        "version: 1\n"
        f"expires: {'2020-01-01T00:00:00Z' if expired else '2099-01-01T00:00:00Z'}\n"
        "targets:\n  ips:\n    - 192.0.2.10/32\n  domains:\n    - '*.lab.example.org'\n",
        encoding="utf-8")
    return policy, scope


def test_policy_fails_closed_without_signature(tmp_path):
    policy, scope = _policy_files(tmp_path)
    local = fb.policy_check("local.scan", "firmware.bin",
                            policy_path=policy, scope_path=scope)
    assert local["decision"] == "ALLOW"
    network = fb.policy_check("network.scan", "192.0.2.10",
                              policy_path=policy, scope_path=scope)
    assert network["decision"] == "DENY"
    assert "not signed" in network["reason"] or "signature" in network["reason"]
    assert network["allowed"] is False


def test_policy_scope_matching_when_signed(tmp_path, monkeypatch):
    policy, scope = _policy_files(tmp_path)
    # Upstream lit la signature détachée dans ``<authorized>.yaml.sig``.
    Path(f"{scope}.sig").write_bytes(b"signature-de-test")
    from modules.firmstrike.core.policy import PolicyEngine

    class AlwaysValid:
        def sign(self, data: bytes) -> bytes:
            return b"sig"

        def verify(self, data: bytes, signature: bytes) -> bool:
            return True

    engine = PolicyEngine.load(policy, scope, verifier=AlwaysValid())
    assert engine.check("network.scan", "192.0.2.10").allowed is True
    assert engine.check("network.scan", "ota.lab.example.org").allowed is True
    assert engine.check("network.scan", "10.0.0.1").decision == "DENY"
    assert engine.check("hardware.flash_write", "192.0.2.10").needs_confirmation


def test_audit_chain_detects_tampering(tmp_path):
    from modules.firmstrike.core import audit as fs_audit

    log = tmp_path / "audit.jsonl"
    logger = fs_audit.AuditLogger(log, sign=False)
    logger.log("local.scan", "fw.bin", "ALLOW", "test 1")
    logger.log("network.scan", "192.0.2.10", "DENY", "hors scope")
    report = logger.verify()
    assert report.ok and report.checked == 2

    rows = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    rows[1]["reason"] = "falsifié"
    log.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    assert logger.verify().ok is False


# ───────────────────────── rapport SALOMON ─────────────────────────

def test_report_renders_attack_chain_and_firmstrike():
    from modules.reporting.salomon_report import SalomonReportGenerator

    payload = dict(PAYLOAD)
    payload.update({
        "offer": "intrusion",
        "attack_chain": fb.chain_from_payload(PAYLOAD),
        "attack_plan": fb.plan_from_payload(PAYLOAD, target="fw.bin"),
        "firmstrike": {"secrets": 2, "crypto_patterns": 1, "key_material": 0,
                       "endpoints": 3, "components": 4, "copyleft": 1},
        "report_meta": {"offer": "intrusion", "r3con_version": "8.17.0"},
    })
    built = SalomonReportGenerator().build_payload(
        data=payload, target="fw.bin", metadata={"offer": "intrusion"})
    md = SalomonReportGenerator().generate_markdown(data=built, metadata={"offer": "intrusion"})
    assert "Chaîne d'exploitation planifiée" in md
    assert "Analyse FIRMSTRIKE" in md
    assert "aucune action exécutée" in md.lower()


# ───────────────────────── CLI ─────────────────────────

def test_cli_about_and_scan(tmp_path):
    from click.testing import CliRunner

    from cli.groups.firmstrike import firmstrike

    runner = CliRunner()
    about = runner.invoke(firmstrike, ["about", "--json-output"])
    assert about.exit_code == 0, about.output
    info = json.loads(about.output)
    assert info["license"] == "Apache-2.0"
    assert "m12_attack_planning" in info["embedded"]

    target = tmp_path / "fw.bin"
    target.write_text("password=Secret123\n", encoding="utf-8")
    scan = runner.invoke(firmstrike, ["scan", str(target), "--json-output"])
    assert scan.exit_code == 0, scan.output
    result = json.loads(scan.output)
    assert result["secrets"]
    assert "Secret123" not in scan.output


def test_cli_plan_export_and_policy(tmp_path):
    from click.testing import CliRunner

    from cli.groups.firmstrike import firmstrike

    runner = CliRunner()
    payload_file = tmp_path / "rapport.json"
    payload_file.write_text(json.dumps(PAYLOAD), encoding="utf-8")

    plan = runner.invoke(firmstrike, ["plan", str(payload_file), "--json-output"])
    assert plan.exit_code == 0, plan.output
    data = json.loads(plan.output)
    assert data["chain"]["steps"] and data["plan"]["stages"]

    out = tmp_path / "bundle.json"
    export = runner.invoke(firmstrike, [
        "export", str(payload_file), "--format", "stix", "--output", str(out)])
    assert export.exit_code == 0, export.output
    assert json.loads(out.read_text())["type"] == "bundle"

    policy, scope = _policy_files(tmp_path)
    denied = runner.invoke(firmstrike, [
        "policy", "--action", "network.scan", "--target", "192.0.2.10",
        "--policy", str(policy), "--scope", str(scope), "--json-output"])
    assert denied.exit_code == 3
    assert json.loads(denied.output)["decision"] == "DENY"
