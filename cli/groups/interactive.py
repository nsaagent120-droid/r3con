"""Interactive console, r2, gdb, workspace, plugins, session."""
from __future__ import annotations
import os
import sys
import json
import subprocess
import shlex
from pathlib import Path
import click
from rich.panel import Panel
from rich.table import Table
from rich import box
from .helpers import console, print_banner, apply_theme, THEME_PRESETS, THEME_NAME, ok, warn, info, spinner
from modules.integration.execution_workspace import ExecutionWorkspace, WorkspaceLimits
sys.path.insert(0, str(Path(__file__).parent.parent.parent))
from core.plugin_system import default_registry, save_run

_CONSOLE_COMMANDS = [
    "help", "set", "show", "analyze", "analyze-pro", "r2", "gdb", "disasm", "dynamic",
    "audit", "advanced", "apk", "firmware", "research", "network", "tools", "plugins",
    "runtime", "run", "jobs", "stop", "history", "sessions", "theme", "clear", "exit", "quit",
    # Commandes manquantes du mode direct
    "agent", "ai", "ask", "benchmark", "cache", "cloud", "compare", "config",
    "container", "correlate", "dashboard", "decompile", "diff", "explain", "exploit",
    "fuzzing", "malware", "ml", "report", "reports", "scan", "secrets", "summarize",
    "supply-chain", "session", "workspace", "web", "extensions", "firmstrike",
]

def _setup_readline():
    try:
        import readline
        import glob
        history_file = Path(os.environ.get("R3CON_HISTORY", str(Path.home() / ".r3con_history")))
        try:
            readline.read_history_file(str(history_file))
        except FileNotFoundError:
            pass
        readline.set_history_length(1000)
        readline.parse_and_bind("tab: complete")
        def complete(text, state):
            line = readline.get_line_buffer()
            before = line[:readline.get_endidx()]
            if not before.strip() or (len(before.split()) <= 1 and not before.endswith(" ")):
                matches = [c for c in _CONSOLE_COMMANDS if c.startswith(text)]
            else:
                expanded = os.path.expanduser(text)
                pattern = expanded + "*"
                matches = glob.glob(pattern)
                if text.startswith("~"):
                    matches = [m.replace(str(Path.home()), "~", 1) for m in matches]
            return matches[state] if state < len(matches) else None
        readline.set_completer(complete)
        return readline, history_file
    except (ImportError, OSError):
        return None, None

def _save_readline(readline, history_file):
    if readline is not None and history_file is not None:
        try:
            readline.write_history_file(str(history_file))
        except OSError:
            pass

def _rl_safe(prompt: str, use_readline: bool = True) -> str:
    """Rend un prompt ANSI sûr pour readline.

    Sans les marqueurs \\001/\\002, readline compte les séquences
    d'échappement comme des caractères visibles : le curseur se décale,
    l'édition (flèches, retour arrière) semble « cassée ».
    """
    if not use_readline or "\x1b" not in prompt:
        return prompt
    out = []
    i = 0
    while i < len(prompt):
        if prompt[i] == "\x1b":
            j = prompt.find("m", i)
            if j != -1:
                out.append("\001" + prompt[i:j + 1] + "\002")
                i = j + 1
                continue
        out.append(prompt[i])
        i += 1
    return "".join(out)

@click.command("r2")
@click.argument("binary_path", type=click.Path(exists=True, dir_okay=False))
@click.option("--no-analysis", is_flag=True, help="Open r2 without automatic analysis")
def r2_command(binary_path, no_analysis):
    import shutil
    executable = shutil.which("r2") or shutil.which("radare2") or shutil.which("rizin") or shutil.which("rz")
    if not executable:
        raise click.ClickException("radare2/r2/rizin is not installed")
    command = [executable]
    if not no_analysis:
        command += ["-AA"]
    command.append(binary_path)
    console.print(f"[cyan]Launching {executable} directly. Type q to quit.[/]")
    raise SystemExit(subprocess.call(command))

@click.command("gdb")
@click.argument("binary_path", type=click.Path(exists=True, dir_okay=False))
@click.argument("gdb_args", nargs=-1)
def gdb_command(binary_path, gdb_args):
    import shutil
    executable = shutil.which("gdb")
    if not executable:
        raise click.ClickException("gdb is not installed")
    console.print("[cyan]Launching GDB directly; your ~/.gdbinit configuration is preserved.[/]")
    raise SystemExit(subprocess.call([executable, binary_path, *gdb_args]))

@click.command("session")
@click.option("--list", "list_s", is_flag=True)
@click.option("--clear", is_flag=True)
@click.option("--show", default=None)
@click.pass_context
def session_cmd(ctx, list_s, clear, show):
    from .helpers import section
    sm = ctx.obj["session"]
    if list_s:
        section("SESSIONS")
        sessions = sm.list_sessions()
        if not sessions:
            info("No sessions recorded yet.")
            return
        t = Table(box=box.SIMPLE_HEAVY)
        t.add_column("ID", style="cyan", width=10)
        t.add_column("Type", style="white", width=16)
        t.add_column("Target", style="dim", width=32)
        t.add_column("Time", style="dim cyan")
        for s in sessions:
            t.add_row(s["id"],s["type"],s["target"][:32],s["time"])
        console.print(t)
    elif clear:
        sm.clear(); ok("All sessions cleared.")
    elif show:
        data = sm.get(show)
        if data:
            from .helpers import hpanel
            hpanel(data["output"][:3000], f"Session {show}", "info")
        else:
            warn(f"Session {show} not found.")

@click.group("plugins")
def plugins_group():
    """List and run local tool adapters without installing anything."""

@plugins_group.command("list")
def plugins_list():
    registry = default_registry()
    table = Table(box=box.SIMPLE_HEAVY)
    table.add_column("Plugin", style="cyan")
    table.add_column("Executable", style="white")
    table.add_column("Available", style="green")
    table.add_column("Capabilities", style="dim")
    for item in registry.list():
        table.add_row(item["name"], item["executable"], "yes" if item["available"] else "no", ", ".join(item["capabilities"]))
    console.print(table)

@plugins_group.command("run")
@click.argument("target", type=click.Path(exists=True, dir_okay=False))
@click.option("--plugin", "plugin_names", multiple=True, help="Plugin name; repeat for several plugins.")
@click.option("--timeout", default=60, show_default=True)
@click.option("--output", default="./r3con-runs")
def plugins_run(target, plugin_names, timeout, output):
    registry = default_registry()
    names = list(plugin_names) or ["file", "strings"]
    unknown = [name for name in names if name not in {item["name"] for item in registry.list()}]
    if unknown:
        raise click.ClickException("Unknown plugin(s): " + ", ".join(unknown))
    result = registry.run(names, target, timeout=timeout)
    path = save_run(result, output)
    console.print(json.dumps(result, indent=2, ensure_ascii=False))
    ok(f"Run saved → {path}")

def _help():
    console.print()
    console.print(Panel(
        "  [bold cyan]ANALYSE[/]\n"
        "    [cyan]analyze <target> --profile auto[/]     Analyse adaptative complète\n"
        "    [cyan]analyze-pro <target> --profile full[/]  Pipeline efficace\n"
        "    [cyan]scan <target> [--explain-plan|--dry-run]  Scan avec plan explicable\n"
        "    [cyan]compare <old> <new> --kind binary[/]     Analyse différentielle\n"
        "    [cyan]diff <old> <new>[/]                      Diff rapports\n"
        "    [cyan]correlate <firmware> <pcap>[/]          Firmware/network correlation\n\n"
        "  [bold cyan]BINARY[/]\n"
        "    [cyan]disasm file <bin>[/]                     Disassemble binary\n"
        "    [cyan]disasm strings <bin> --ai[/]             Extract & analyze strings\n"
        "    [cyan]disasm imports <bin> --vuln-check[/]     Flag dangerous imports\n"
        "    [cyan]decompile all <bin>[/]                Try all decompilers\n"
        "    [cyan]decompile ghidra <bin>[/]             Ghidra headless\n"
        "    [cyan]dynamic crash <bin>[/]                 Local crash check\n"
        "    [cyan]dynamic function <bin> <fn>[/]        Analyze function\n"
        "    [cyan]r2 <file>[/]                              Open radare2 directly\n"
        "    [cyan]gdb <file>[/]                             Open GDB/pwndbg directly\n\n"
        "  [bold cyan]AUDIT & RESEARCH[/]\n"
        "    [cyan]audit file <src> --depth full[/]         Source code audit\n"
        "    [cyan]advanced heap <file>[/]                  Heap exploitation analysis\n"
        "    [cyan]advanced crypto <file>[/]                Cryptographic audit\n"
        "    [cyan]advanced kernel <file>[/]                Kernel vulnerability scan\n"
        "    [cyan]research cve-match <file>[/]             CVE pattern matching\n"
        "    [cyan]research hypothesis <file>[/]            0day hypothesis engine\n"
        "    [cyan]research patch-diff <v1> <v2>[/]        Reverse security patch\n\n"
        "  [bold cyan]MOBILE & FIRMWARE[/]\n"
        "    [cyan]apk analyze <apk>[/]                      Full Android APK analysis\n"
        "    [cyan]apk manifest <xml>[/]                     Analyze decoded manifest\n"
        "    [cyan]firmware analyze <img>[/]                 Full firmware analysis\n"
        "    [cyan]firmware extract <img>[/]                 Extract filesystem\n\n"
        "  [bold cyan]MALWARE & NETWORK[/]\n"
        "    [cyan]malware analyze <file>[/]                 Malware analysis PE/ELF\n"
        "    [cyan]network analyze <pcap>[/]                 Network analysis\n"
        "    [cyan]fuzzing plan <campaign>[/]                 Fuzzing lab\n\n"
        "  [bold cyan]CLOUD & WEB[/]\n"
        "    [cyan]cloud scan <dir>[/]                       Cloud/Container scan\n"
        "    [cyan]container scan <image>[/]                 Container image scan\n"
        "    [cyan]web analyze <file>[/]                   Web SAST analysis\n"
        "    [cyan]web nuclei <target>[/]                   Nuclei scan\n"
        "    [cyan]secrets scan <dir>[/]                      Secret scanner\n\n"
        "  [bold cyan]AI & ML[/]\n"
        "    [cyan]ai query <question>[/]                    AI RAG query\n"
        "    [cyan]ai summarize <findings.json>[/]           AI summary\n"
        "    [cyan]agent run <target>[/]                     Autonomous agent\n"
        "    [cyan]agent plan <target>[/]                    Agent dry-run\n"
        "    [cyan]ml embeddings <query>[/]                  ML semantic search\n"
        "    [cyan]ml rag <query>[/]                         ML RAG v2\n"
        "    [cyan]ask <report.json> <question>[/]          Question sur rapport\n"
        "    [cyan]explain <finding_id> --report <file>[/]   Explication finding\n"
        "    [cyan]summarize <report.json>[/]                Résumé rapport\n\n"
        "  [bold cyan]REPORTING & CI/CD[/]\n"
        "    [cyan]report pdf <findings.json>[/]             Generate PDF report\n"
        "    [cyan]report jira <findings.json>[/]            Export JIRA\n"
        "    [cyan]reports compare <old> <new>[/]            Comparer rapports\n"
        "    [cyan]supply-chain scan <dir>[/]                 Supply chain scan\n"
        "    [cyan]dashboard start[/]                        Start web dashboard\n\n"
        "  [bold cyan]CONSOLE[/]\n"
        "    [cyan]run <commande>[/]          Exécuter un outil dans un workspace borné\n"
        "    [cyan]jobs[/]                    Lister les jobs du workspace courant\n"
        "    [cyan]stop <id>[/]               Arrêter un job en cours\n"
        "    [cyan]theme [matrix|cyber|amber|mono][/]  Change terminal palette\n"
        "    [cyan]set target <file>[/]  Set the current target\n"
        "    [cyan]show options[/]       Show current context\n"
        "    [cyan]history[/]            Show command history\n"
        "    [cyan]sessions[/]           Show saved sessions\n"
        "    [cyan]config show[/]        Show configuration\n"
        "    [cyan]cache clear[/]        Clear caches\n"
        "    [cyan]benchmark <target>[/]  Performance benchmark\n"
        "    [cyan]plugins list[/]       List available plugins\n"
        "    [cyan]plugins run <target>[/]  Run plugins on target\n"
        "    [cyan]tools doctor[/]       Check tool availability\n"
        "    [cyan]workspace create|list[/]  Manage workspaces\n"
        "    [cyan]workspace tmux [bin][/]   Four-pane tmux lab (r3con+r2+gdb+shell)\n"
        "    [cyan]session --list[/]     List sessions\n\n"
        "  [dim]Commands are executed locally; use only authorized targets.[/]",
        title="[bold] r3con Commands [/]", border_style="dim cyan", padding=(0,2)
    ))
    console.print()

@click.command("interactive")
@click.pass_context
def interactive_mode(ctx):
    readline, history_file = _setup_readline()
    ai_engine = ctx.obj["ai"]
    session = ctx.obj["session"]
    chat_history = []
    print_banner(boot=True)
    console.print(Panel("Type [cyan]help[/] for commands. Execute [cyan]r2[/], [cyan]gdb[/], [cyan]analyze[/] and [cyan]dynamic[/] without restarting r3con.", title="[bold cyan] r3con console [/bold cyan]", border_style="cyan"))
    history = []
    state = {"target": None}
    # Les jobs locaux de la console suivent le même comportement que
    # ``runtime run`` : réseau bloqué par l'environnement, mais pas de refus
    # systématique lorsque le conteneur interdit ``unshare -n``. Le mode strict
    # reste disponible depuis la commande CLI ``runtime run --strict-network``.
    runtime = ExecutionWorkspace(limits=WorkspaceLimits(strict_network=False))
    while True:
        try:
            prompt_name = "r3con" + (f"({Path(state['target']).name})" if state["target"] else "")
            prompt = _rl_safe(click.style(prompt_name, fg="bright_cyan", bold=True) + click.style("> ", fg="cyan"),
                              use_readline=readline is not None)
            user_input = input(prompt).strip()
        except (EOFError, KeyboardInterrupt):
            console.print("\n  [dim]Goodbye.[/]")
            runtime.close()
            _save_readline(readline, history_file)
            break
        if not user_input:
            continue
        history.append(user_input)
        lowered = user_input.lower()
        if lowered in ("exit", "quit", "q"):
            console.print("  [dim]Goodbye.[/]")
            runtime.close()
            _save_readline(readline, history_file)
            break
        if lowered in ("help", "?"):
            _help(); continue
        if lowered == "theme" or lowered.startswith("theme "):
            parts = user_input.split(maxsplit=1)
            requested = parts[1].strip() if len(parts) > 1 else None
            if requested:
                if requested.lower() not in THEME_PRESETS:
                    warn("Unknown theme. Available: matrix, cyber, amber, mono")
                else:
                    apply_theme(requested)
                    ok(f"Theme changed to {THEME_NAME}")
            else:
                info(f"Active theme: {THEME_NAME} | Available: matrix, cyber, amber, mono")
            continue
        if lowered == "clear":
            chat_history = []
            console.clear(); print_banner(boot=False); continue
        if lowered == "history":
            for n, item in enumerate(history[-20:], 1):
                console.print(f"  [dim]{n:>2}[/]  {item}")
            continue
        if lowered == "sessions":
            for s in ctx.obj["session"].list_sessions()[:10]:
                console.print(f"  [cyan]{s['id']}[/]  {s['type']:<16} {s['time']}  [dim]{s['target'][:36]}[/]")
            continue
        if lowered == "jobs":
            if not runtime.jobs:
                info("Aucun job actif dans ce workspace.")
            else:
                table = Table(box=box.SIMPLE_HEAVY)
                table.add_column("ID", style="cyan")
                table.add_column("Status", style="green")
                table.add_column("Commande", style="white")
                for job_id in list(runtime.jobs):
                    item = runtime.status(job_id)
                    table.add_row(job_id, item["status"], " ".join(item["argv"])[:100])
                console.print(table)
            continue
        if lowered.startswith("stop "):
            job_id = user_input.split(maxsplit=1)[1].strip()
            try:
                result = runtime.stop(job_id)
                ok(f"Job {job_id} arrêté ({result['status']}).")
            except KeyError:
                warn(f"Job inconnu: {job_id}")
            continue
        if lowered.startswith("run "):
            try:
                command = shlex.split(user_input[4:])
                job_id = runtime.start(command)
                info(f"Job {job_id} lancé; utilisez 'jobs' ou 'stop {job_id}'.")
            except (ValueError, RuntimeError, FileNotFoundError) as exc:
                if isinstance(exc, FileNotFoundError):
                    warn(f"Outil introuvable : {command[0]}")
                else:
                    warn(str(exc))
            continue
        if lowered.startswith("set target "):
            state["target"] = user_input[11:].strip()
            ok(f"Target set to {state['target']}")
            continue
        if lowered in ("show options", "options"):
            console.print(f"  [cyan]TARGET[/]  {state['target'] or '(not set)'}")
            console.print("  [cyan]ENGINE[/]  radare2 by default; Ghidra with --with-ghidra")
            continue
        if lowered.startswith("analyze ") or lowered.startswith("analyze-pro "):
            parts = user_input.split(maxsplit=1)
            if len(parts) > 1:
                state["target"] = parts[1].strip()
                ok(f"Target set to {state['target']}")
            elif not state["target"]:
                warn("No target set. Use: set target <file> or analyze <file>")
                continue
        try:
            args = shlex.split(user_input)
            if not args:
                continue
            # Import cli dynamically to avoid circular
            from cli.main import cli as root_cli
            command_names = set(root_cli.commands.keys())
            if args[0] not in command_names:
                chat_history.append({"role": "user", "content": user_input})
                with spinner("AI thinking") as progress:
                    progress.add_task("", total=None)
                    response = ai_engine.chat(chat_history)
                chat_history.append({"role": "assistant", "content": response})
                session.save("interactive", "chat", response)
                console.print(Panel(response, title="[bold cyan] AI [/bold cyan]", border_style="dim cyan", padding=(0, 2)))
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
