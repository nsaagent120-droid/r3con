"""Groupe ``firmstrike`` — sous-système FIRMSTRIKE intégré à r3con.

Analyse statique approfondie, planification d'attaque (jamais d'exécution),
remédiation, exports STIX/SARIF, politique de périmètre et journal d'audit.

Tout s'exécute **hors ligne** ; aucun outil n'est installé ni lancé
automatiquement, et aucune action réseau n'est déclenchée par ces commandes.
"""
from __future__ import annotations

import json
from pathlib import Path

import click
from rich import box
from rich.table import Table

from .helpers import console, info, ok, section, warn


def _load_payload(path: str) -> dict:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except OSError as exc:
        raise click.ClickException(f"lecture impossible : {exc}")
    except json.JSONDecodeError as exc:
        raise click.ClickException(f"JSON invalide : {exc}")
    if not isinstance(data, dict):
        raise click.ClickException("le rapport doit être un objet JSON")
    return data


def _bridge():
    from modules.integration import firmstrike_bridge as bridge

    return bridge


@click.group()
def firmstrike():
    """FIRMSTRIKE — analyse, plan d'attaque, remédiation (hors ligne)."""


@firmstrike.command("about")
@click.option("--json-output", is_flag=True)
def firmstrike_about(json_output):
    """Provenance, licence et périmètre de l'intégration."""
    data = _bridge().upstream_info()
    if json_output:
        click.echo(json.dumps(data, ensure_ascii=False, indent=2))
        return
    section("FIRMSTRIKE — SOUS-SYSTÈME INTÉGRÉ")
    t = Table(box=box.SIMPLE_HEAVY, show_header=False)
    t.add_row("Projet", data["project"])
    t.add_row("Amont", data["upstream"])
    t.add_row("Licence", data["license"])
    t.add_row("Version embarquée", data["version"])
    t.add_row("Modules", ", ".join(data["embedded"]))
    t.add_row("Exclus", ", ".join(data["excluded"]))
    console.print(t)
    info("Tout est hors ligne : planification seulement, aucune action réseau.")


@firmstrike.command("scan")
@click.argument("target", type=click.Path(exists=True, dir_okay=False))
@click.option("--extract", "extract_dir", type=click.Path(), default=None,
              help="Extraire dans ce dossier avant l'analyse (sinon analyse directe)")
@click.option("--json-output", is_flag=True)
def firmstrike_scan(target, extract_dir, json_output):
    """Triage + secrets + crypto + endpoints + conteneurs d'une image."""
    with console.status("Analyse FIRMSTRIKE…"):
        data = _bridge().scan_image(target, out_dir=extract_dir)
    if json_output:
        click.echo(json.dumps(data, ensure_ascii=False, indent=2))
        return
    section("ANALYSE FIRMSTRIKE")
    t = Table(box=box.SIMPLE_HEAVY, show_header=False)
    t.add_row("Cible", data["target"])
    t.add_row("Type", data["kind"])
    t.add_row("Entropie", f"{data['entropy']} ({data['high_entropy_blocks']} blocs ≥ 7,0)")
    t.add_row("Conteneur", data["container"]["primary"])
    t.add_row("Secrets", str(len(data["secrets"])))
    t.add_row("Endpoints", str(len(data["endpoints"])))
    t.add_row("Motifs crypto", str(len(data["crypto_patterns"]["hits"])))
    t.add_row("Matériel de clé", str(len(data["key_material"])))
    console.print(t)
    for secret in data["secrets"][:8]:
        warn(f"{secret['pattern']} — {secret['source']} (empreinte {secret['fingerprint']})")
    info("Aucune valeur secrète n'est affichée : seules les empreintes le sont.")


@firmstrike.command("root")
@click.argument("root", type=click.Path(exists=True, file_okay=False))
@click.option("--json-output", is_flag=True)
def firmstrike_root(root, json_output):
    """Analyse FIRMSTRIKE d'une racine déjà extraite (unblob/binwalk)."""
    with console.status("Analyse de la racine…"):
        data = _bridge().scan_root(root)
    if json_output:
        click.echo(json.dumps(data, ensure_ascii=False, indent=2))
        return
    section("ANALYSE DE RACINE EXTRAITE")
    t = Table(box=box.SIMPLE_HEAVY, show_header=False)
    t.add_row("Secrets", str(len(data["secrets"])))
    t.add_row("Endpoints", str(len(data["endpoints"])))
    t.add_row("Motifs crypto", str(len(data["crypto_patterns"]["hits"])))
    t.add_row("Composants", str(len(data["components"])))
    t.add_row("Licences (copyleft)", str(data["licenses"]["copyleft"]))
    console.print(t)


@firmstrike.command("plan")
@click.argument("payload_file", type=click.Path(exists=True, dir_okay=False))
@click.option("--target", default="", help="Nom de cible (défaut : celui du rapport)")
@click.option("--json-output", is_flag=True)
def firmstrike_plan(payload_file, target, json_output):
    """Chaîne d'exploitation + plan par étapes (planification seule)."""
    payload = _load_payload(payload_file)
    bridge = _bridge()
    chain = bridge.chain_from_payload(payload)
    plan = bridge.plan_from_payload(payload, target=target)
    data = {"chain": chain, "plan": plan}
    if json_output:
        click.echo(json.dumps(data, ensure_ascii=False, indent=2))
        return
    section("CHAÎNE D'EXPLOITATION (théorique)")
    t = Table(box=box.SIMPLE_HEAVY)
    t.add_column("#", width=3)
    t.add_column("Type", width=16)
    t.add_column("Constat")
    t.add_column("Sévérité", width=10)
    t.add_column("Prérequis", width=14)
    for index, step in enumerate(chain["steps"], start=1):
        state = "OK" if step["satisfied"] else "bloqué"
        t.add_row(str(index), step["kind"], step.get("title", step["finding_id"]),
                  step.get("severity", "—"), state)
    console.print(t)
    if chain["complete"]:
        ok("Chaîne complète : tous les prérequis sont satisfaits.")
    else:
        warn(f"Chaîne incomplète — maillons bloqués : {', '.join(chain['blockers'])}")
    section("PLAN PAR ÉTAPES (aucune exécution)")
    for stage in plan["stages"]:
        mode = "hors ligne" if stage["offline_capable"] else "live (scope signé requis)"
        console.print(f"  {stage['id']:16} {stage['title']} [{mode}]")
    info(f"Durée estimée : {plan['estimated_minutes']} min — "
         f"{plan['offline_stages']}/{len(plan['stages'])} étapes hors ligne")
    for warning in plan.get("warnings") or []:
        warn(warning)


@firmstrike.command("remediate")
@click.argument("payload_file", type=click.Path(exists=True, dir_okay=False))
@click.option("--output", type=click.Path(), default=None, help="Dossier de sortie")
@click.option("--json-output", is_flag=True)
def firmstrike_remediate(payload_file, output, json_output):
    """Stratégies de remédiation + checklist OTA signée."""
    payload = _load_payload(payload_file)
    data = _bridge().remediation_plan(payload)
    written = []
    if output:
        out = Path(output)
        out.mkdir(parents=True, exist_ok=True)
        (out / "remediation.json").write_text(
            json.dumps(data["strategies"], ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8")
        (out / "ota-checklist.md").write_text(data["ota_checklist"], encoding="utf-8")
        written = [str(out / "remediation.json"), str(out / "ota-checklist.md")]
        data["written"] = written
    if json_output:
        click.echo(json.dumps(data, ensure_ascii=False, indent=2))
        return
    section("REMÉDIATION")
    t = Table(box=box.SIMPLE_HEAVY)
    t.add_column("Constat", width=9)
    t.add_column("Sévérité", width=10)
    t.add_column("Stratégie", width=20)
    t.add_column("Générateurs")
    for item in data["strategies"]:
        t.add_row(item["finding"], item["severity"], item["strategy"],
                  ", ".join(item["generators"]) or "—")
    console.print(t)
    for path in written:
        ok(f"Écrit : {path}")


@firmstrike.command("poc")
@click.argument("payload_file", type=click.Path(exists=True, dir_okay=False))
@click.option("--output", required=True, type=click.Path(), help="Dossier de sortie")
@click.option("--limit", type=int, default=5, show_default=True)
@click.option("--json-output", is_flag=True)
def firmstrike_poc(payload_file, output, limit, json_output):
    """PoC inertes et filigranés (preuve bénigne, jamais d'exploit armé)."""
    payload = _load_payload(payload_file)
    data = _bridge().write_poc_pack(payload, Path(output), limit=limit)
    if json_output:
        click.echo(json.dumps(data, ensure_ascii=False, indent=2))
        return
    section("POC INERTES (filigranés)")
    for path in data["written"]:
        info(path)
    ok(f"{data['count']} fichier(s) écrit(s) — chaque PoC porte le filigrane du constat.")


@firmstrike.command("export")
@click.argument("payload_file", type=click.Path(exists=True, dir_okay=False))
@click.option("--format", "fmt", type=click.Choice(["stix", "sarif"]), required=True)
@click.option("--output", required=True, type=click.Path())
def firmstrike_export(payload_file, fmt, output):
    """Exporte les constats en STIX 2.1 ou SARIF 2.1.0."""
    payload = _load_payload(payload_file)
    bridge = _bridge()
    data = (bridge.stix_bundle(payload) if fmt == "stix"
            else bridge.sarif_log(payload, firmware=str(payload.get("target") or "")))
    path = Path(output)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    ok(f"Export {fmt.upper()} écrit : {path}")


@firmstrike.command("compliance")
@click.argument("payload_file", type=click.Path(exists=True, dir_okay=False))
@click.option("--json-output", is_flag=True)
def firmstrike_compliance(payload_file, json_output):
    """Matrices ETSI EN 303 645 et IEC 62443 dérivées des constats."""
    payload = _load_payload(payload_file)
    data = _bridge().compliance_matrices(payload)
    if json_output:
        click.echo(json.dumps(data, ensure_ascii=False, indent=2))
        return
    section("ETSI EN 303 645")
    t = Table(box=box.SIMPLE_HEAVY)
    t.add_column("Provision", width=14)
    t.add_column("Statut", width=10)
    t.add_column("Intitulé")
    for row in data["etsi_en_303_645"]["results"]:
        t.add_row(row["provision"], row["status"].upper(), row["title"])
    console.print(t)
    section("IEC 62443")
    t = Table(box=box.SIMPLE_HEAVY)
    t.add_column("Exigence", width=14)
    t.add_column("Statut", width=10)
    t.add_column("Détail")
    for row in data["iec_62443"]:
        t.add_row(str(row.get("requirement", "")), str(row.get("status", "")).upper(),
                  str(row.get("title") or row.get("note") or ""))
    console.print(t)


@firmstrike.command("policy")
@click.option("--action", required=True, help="Ex. network.scan, hardware.flash_write")
@click.option("--target", required=True, help="IP, domaine, device id ou cible visée")
@click.option("--policy", "policy_path", type=click.Path(), default=None)
@click.option("--scope", "scope_path", type=click.Path(), default=None)
@click.option("--json-output", is_flag=True)
def firmstrike_policy(action, target, policy_path, scope_path, json_output):
    """Évalue une action contre le périmètre signé (fail-closed)."""
    try:
        data = _bridge().policy_check(
            action, target, policy_path=policy_path, scope_path=scope_path)
    except Exception as exc:
        raise click.ClickException(
            f"politique indisponible : {exc} — fournir un authorized.yaml signé "
            "(voir modules/firmstrike/data/authorized.yaml.example)")
    if json_output:
        click.echo(json.dumps(data, ensure_ascii=False, indent=2))
    else:
        (ok if data["allowed"] else warn)(
            f"{data['decision']} — {data['action']} sur {data['target']} : {data['reason']}")
    if not data["allowed"]:
        raise SystemExit(3)


@firmstrike.command("audit")
@click.option("--verify/--no-verify", default=True, help="Vérifier la chaîne après écriture")
@click.option("--json-output", is_flag=True)
def firmstrike_audit(verify, json_output):
    """État du journal d'audit chaîné (SHA-256 + GPG si présent)."""
    bridge = _bridge()
    data = bridge.audit_verify() if verify else {"ok": None}
    if json_output:
        click.echo(json.dumps(data, ensure_ascii=False, indent=2))
        return
    section("JOURNAL D'AUDIT")
    console.print(f"  Fichier : {data.get('path', '—')}")
    console.print(f"  Entrées vérifiées : {data.get('checked', 0)}")
    if data.get("ok"):
        ok("Chaîne et signatures valides.")
    else:
        for error in data.get("errors") or []:
            warn(error)
        if data.get("ok") is False:
            raise SystemExit(4)
