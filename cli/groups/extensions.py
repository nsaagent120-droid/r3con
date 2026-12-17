"""CLI publique des extensions r3con.

Commandes :
  r3con extensions list     → extensions chargées et erreurs
  r3con extensions doctor   → diagnostic du contrat d'API
  r3con extensions hooks    → hooks disponibles et nombre d'abonnés
"""
from __future__ import annotations

import json

import click

from cli.groups.helpers import console
from core.extensions import (
    EXTENSION_API_VERSION,
    ENTRY_POINT_GROUP,
    KNOWN_HOOKS,
    active_host,
    load_extensions,
)


def _host():
    host = active_host()
    if host is None:
        host = load_extensions()
    return host


@click.group(name="extensions")
def extensions_group():
    """Extensions r3con (API publique, hooks, diagnostic)."""


@extensions_group.command("list")
@click.option("--json", "as_json", is_flag=True, help="Sortie JSON")
def list_extensions(as_json: bool):
    """Liste les extensions découvertes et les échecs de chargement."""
    host = _host()
    status = host.status()
    if as_json:
        click.echo(json.dumps(status, indent=2, ensure_ascii=False))
        return
    if status["loaded"]:
        console.print("[bold]Extensions chargées[/]")
        for item in status["loaded"]:
            console.print(
                f"  [cyan]{item['name']}[/] {item['version']} "
                f"[dim]({item['edition']}, API {item['api_version']})[/]"
            )
    else:
        console.print("[dim]Aucune extension chargée.[/]")
    if status["failed"]:
        console.print("\n[bold red]Échecs[/]")
        for item in status["failed"]:
            console.print(f"  [red]{item['extension']}[/] — {item['error']}")


@extensions_group.command("hooks")
def list_hooks():
    """Affiche les hooks du contrat public et leurs abonnés."""
    host = _host()
    counts = host.status()["hooks"]
    for name in KNOWN_HOOKS:
        console.print(f"  [cyan]{name}[/] [dim]→ {counts.get(name, 0)} callback(s)[/]")


@extensions_group.command("doctor")
def doctor():
    """Diagnostic : version d'API, points de découverte, erreurs."""
    host = _host()
    status = host.status()
    console.print(f"[bold]API d'extension[/] : {EXTENSION_API_VERSION}")
    console.print(f"[bold]Groupe d'entry points[/] : {ENTRY_POINT_GROUP}")
    console.print(f"[bold]Édition[/] : {status['context']['edition']}")
    console.print(f"[bold]Cœur[/] : {status['context']['core_version']}")
    console.print(f"[bold]Chargées[/] : {len(status['loaded'])}")
    console.print(f"[bold]Échecs[/] : {len(status['failed'])}")
    for item in status["failed"]:
        console.print(f"  [red]{item['extension']}[/] — {item['error']}")
    if not status["failed"]:
        console.print("[green]Contrat d'extension conforme.[/]")
