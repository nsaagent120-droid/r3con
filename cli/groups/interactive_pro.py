"""Interactive Console PRO v8.8.0
Interface professionnelle et moderne pour r3con.

Fonctionnalités :
- Bannière animée
- Prompt coloré avec contexte
- Barre de statut
- Raccourcis clavier
- Historique des commandes
- Thèmes personnalisables
"""
from __future__ import annotations

import os
import sys
import json
import time
import shutil
from pathlib import Path
from typing import Dict, List, Optional

import click
from rich.panel import Panel
from rich.table import Table
from rich import box
from rich.columns import Columns
from rich.align import Align
from rich.text import Text
from rich.style import Style

from .helpers import console, print_banner, apply_theme, THEME_PRESETS, THEME_NAME, ok, warn, info, spinner
from modules.integration.execution_workspace import ExecutionWorkspace, WorkspaceLimits

# ── Thèmes de couleurs ──────────────────────────────────────────────

THEMES = {
    "matrix": {"primary": "#00ff41", "secondary": "#008f11", "accent": "#00ff41", "bg": "#0d0208"},
    "cyber": {"primary": "#00d4ff", "secondary": "#0f3460", "accent": "#00d4ff", "bg": "#0a0a0f"},
    "amber": {"primary": "#ffa502", "secondary": "#ff6348", "accent": "#ffa502", "bg": "#0a0a0f"},
    "mono": {"primary": "#e0e0e0", "secondary": "#747d8c", "accent": "#e0e0e0", "bg": "#0a0a0f"},
    "dracula": {"primary": "#bd93f9", "secondary": "#6272a4", "accent": "#ff79c6", "bg": "#282a36"},
    "nord": {"primary": "#88c0d0", "secondary": "#4c566a", "accent": "#81a1c1", "bg": "#2e3440"},
}

# ── Bannière ────────────────────────────────────────────────────────

def _print_banner_pro():
    """Bannière professionnelle."""
    banner = """
    ██████╗  ██████╗  ██████╗ ██████╗ ███████╗
    ██╔══██╗██╔═══██╗██╔════╝██╔═══██╗██╔════╝
    ██████╔╝██║   ██║██║     ██║   ██║█████╗
    ██╔══██╗██║   ██║██║     ██║   ██║██╔══╝
    ██║  ██║╚██████╔╝╚██████╗╚██████╔╝███████╗
    ╚═╝  ╚═╝ ╚═════╝  ╚═════╝ ╚═════╝ ╚══════╝
    """
    console.print(f"[bold cyan]{banner}[/]")
    console.print(f"[dim]  Security Research Toolkit v8.8.0 — PRO Interface[/]")
    console.print()

# ── Barre de statut ─────────────────────────────────────────────────

def _status_bar(state: Dict, theme: str = "cyber") -> Panel:
    """Barre de statut en bas de l'écran."""
    t = THEMES.get(theme, THEMES["cyber"])
    target = state.get("target") or "None"
    jobs = len(state.get("jobs", {}))
    history = len(state.get("history", []))

    status = Text()
    status.append("🎯 Target: ", style=t["primary"])
    status.append(f"{target[:30]}", style="bold white")
    status.append("  |  ", style="dim")
    status.append("⚡ Jobs: ", style=t["primary"])
    status.append(f"{jobs}", style="bold white")
    status.append("  |  ", style="dim")
    status.append("📜 History: ", style=t["primary"])
    status.append(f"{history}", style="bold white")
    status.append("  |  ", style="dim")
    status.append("🎨 Theme: ", style=t["primary"])
    status.append(f"{theme}", style="bold white")

    return Panel(status, box=box.SIMPLE, padding=(0, 1))

# ── Prompt ──────────────────────────────────────────────────────────

# Couleurs ANSI click par thème (input() ne comprend pas le markup Rich)
_PROMPT_COLORS = {
    "matrix": "green", "cyber": "bright_cyan", "amber": "yellow",
    "mono": "white", "dracula": "magenta", "nord": "cyan",
}

def _get_prompt(state: Dict, theme: str = "cyber") -> str:
    """Prompt coloré avec contexte (ANSI, compatible input()/readline)."""
    color = _PROMPT_COLORS.get(theme, "bright_cyan")
    target = state.get("target")
    if target:
        name = Path(target).name[:20]
        return (click.style(f"r3con({name})", fg=color, bold=True)
                + click.style("> ", fg=color))
    return click.style("r3con", fg=color, bold=True) + click.style("> ", fg=color)

# ── Raccourcis ──────────────────────────────────────────────────────

SHORTCUTS = {
    "analyze": "Analyse adaptative complète",
    "scan": "Scan avec plan explicable",
    "r2": "Open radare2",
    "gdb": "Open GDB",
    "disasm": "Disassemble binary",
    "audit": "Source code audit",
    "apk": "Android APK analysis",
    "firmware": "Firmware analysis",
    "malware": "Malware analysis",
    "network": "Network analysis",
    "fuzzing": "Fuzzing lab",
    "ai": "AI RAG query",
    "agent": "Autonomous agent",
    "report": "Generate report",
    "dashboard": "Web dashboard",
    "help": "Show commands",
    "exit": "Exit console",
}

# ── Interface PRO ───────────────────────────────────────────────────

@click.command("interactive-pro")
@click.option("--theme", default="cyber", help="Color theme")
@click.pass_context
def interactive_pro(ctx, theme="cyber"):
    """Console interactive PRO avec interface moderne."""
    if theme not in THEMES:
        theme = "cyber"

    _print_banner_pro()
    console.print(Panel(
        f"  [bold {THEMES[theme]['primary']}]Bienvenue dans r3con PRO[/]\n"
        f"  [dim]Tapez [cyan]help[/] pour les commandes[/]\n"
        f"  [dim]Tapez [cyan]exit[/] pour quitter[/]",
        title=f"[bold {THEMES[theme]['primary']}] r3con Console PRO [/bold {THEMES[theme]['primary']}]",
        border_style=THEMES[theme]["primary"]
    ))

    state = {
        "target": None,
        "jobs": {},
        "history": [],
        "theme": theme,
    }

    # Readline partagé : flèches haut/bas (historique), complétion tab,
    # persistance ~/.r3con_history — comme la console classique
    from .interactive import _setup_readline, _save_readline, _rl_safe
    readline, history_file = _setup_readline()

    runtime = ExecutionWorkspace(limits=WorkspaceLimits(strict_network=False))

    while True:
        try:
            prompt = _rl_safe(_get_prompt(state, theme),
                              use_readline=readline is not None)
            console.print()
            console.print(_status_bar(state, theme))
            user_input = input(prompt).strip()
        except (EOFError, KeyboardInterrupt):
            console.print(f"\n  [dim]Goodbye.[/]")
            runtime.close()
            _save_readline(readline, history_file)
            break

        if not user_input:
            continue

        state["history"].append(user_input)
        lowered = user_input.lower()

        if lowered in ("exit", "quit", "q"):
            console.print(f"  [dim]Goodbye.[/]")
            runtime.close()
            _save_readline(readline, history_file)
            break

        if lowered in ("help", "?"):
            _help_pro(theme)
            continue

        if lowered == "theme" or lowered.startswith("theme "):
            parts = user_input.split(maxsplit=1)
            requested = parts[1].strip() if len(parts) > 1 else None
            if requested:
                if requested.lower() not in THEMES:
                    warn(f"Unknown theme. Available: {', '.join(THEMES.keys())}")
                else:
                    theme = requested.lower()
                    state["theme"] = theme
                    ok(f"Theme changed to {theme}")
            else:
                info(f"Active theme: {theme} | Available: {', '.join(THEMES.keys())}")
            continue

        if lowered == "clear":
            console.clear()
            _print_banner_pro()
            continue

        if lowered == "history":
            _show_history(state)
            continue

        if lowered == "jobs":
            _show_jobs(runtime, theme)
            continue

        if lowered.startswith("set target "):
            state["target"] = user_input[11:].strip()
            ok(f"Target set to {state['target']}")
            continue

        if lowered in ("show options", "options"):
            _show_options(state, theme)
            continue

        # Exécute la commande
        try:
            import shlex
            args = shlex.split(user_input)
            if not args:
                continue
            from cli.main import cli as root_cli
            command_names = set(root_cli.commands.keys())
            if args[0] not in command_names:
                warn(f"Unknown command: {args[0]}. Type 'help' for available commands.")
                continue

            if args[0] in {"analyze", "analyze-pro", "r2", "gdb", "disasm", "dynamic"} and state["target"] and len(args) == 1:
                args.append(state["target"])

            root_cli.main(args=["--no-banner", *args], prog_name="r3con", obj=ctx.obj, standalone_mode=False)
        except SystemExit:
            continue
        except click.ClickException as exc:
            console.print(f"  [bold red]Error:[/] {exc}")
        except (click.UsageError, ValueError) as exc:
            console.print(f"  [bold yellow]Usage:[/] {exc}")


def _help_pro(theme: str = "cyber"):
    """Affiche l'aide professionnelle."""
    t = THEMES.get(theme, THEMES["cyber"])

    categories = {
        "ANALYSE": ["analyze", "analyze-pro", "scan", "compare", "diff", "correlate"],
        "BINARY": ["disasm", "decompile", "r2", "gdb"],
        "AUDIT & RESEARCH": ["audit", "advanced", "research"],
        "MOBILE & FIRMWARE": ["apk", "firmware"],
        "MALWARE & NETWORK": ["malware", "network", "fuzzing"],
        "CLOUD & WEB": ["cloud", "container", "web", "secrets"],
        "AI & ML": ["ai", "agent", "ml", "ask", "explain", "summarize"],
        "REPORTING": ["report", "reports", "supply-chain", "dashboard"],
        "CONSOLE": ["run", "jobs", "stop", "theme", "set", "show", "history", "sessions", "config", "cache", "benchmark", "plugins", "tools", "workspace", "session"],
    }

    console.print()
    for cat, cmds in categories.items():
        console.print(f"  [bold {t['primary']}]{cat}[/]")
        for cmd in cmds:
            desc = SHORTCUTS.get(cmd, "")
            console.print(f"    [{t['accent']}]{cmd:<20}[/{t['accent']}] {desc}")
        console.print()


def _show_history(state: Dict):
    """Affiche l'historique."""
    console.print()
    console.print(f"  [bold]History ({len(state['history'])} commands)[/]")
    for i, cmd in enumerate(state["history"][-20:], 1):
        console.print(f"  [dim]{i:>3}[/]  {cmd}")


def _show_jobs(runtime: ExecutionWorkspace, theme: str = "cyber"):
    """Affiche les jobs."""
    t = THEMES.get(theme, THEMES["cyber"])
    console.print()
    if not runtime.jobs:
        info("No active jobs")
        return

    table = Table(box=box.SIMPLE_HEAVY)
    table.add_column("ID", style=t["primary"])
    table.add_column("Status", style="green")
    table.add_column("Command", style="white")
    for job_id in list(runtime.jobs):
        item = runtime.status(job_id)
        table.add_row(job_id, item["status"], " ".join(item["argv"])[:50])
    console.print(table)


def _show_options(state: Dict, theme: str = "cyber"):
    """Affiche les options."""
    t = THEMES.get(theme, THEMES["cyber"])
    console.print()
    console.print(f"  [{t['primary']}]TARGET[/]  {state['target'] or '(not set)'}")
    console.print(f"  [{t['primary']}]THEME[/]  {theme}")
    console.print(f"  [{t['primary']}]JOBS[/]    {len(state['jobs'])}")
    console.print(f"  [{t['primary']}]HISTORY[/] {len(state['history'])}")
