"""Tests terminal/interactif v8.13.0 : readline, prompt, tmux, aide."""
from click.testing import CliRunner

from cli.main import cli
from cli.groups.interactive import _CONSOLE_COMMANDS, _setup_readline
from cli.groups.interactive_pro import _get_prompt, _status_bar


def _invoke(*args):
    return CliRunner().invoke(cli, ["--no-banner", *args])


class TestInteractiveTerminal:
    def test_prompt_is_ansi_not_rich_markup(self):
        p = _get_prompt({"target": None}, "cyber")
        assert "[/" not in p and "[#" not in p and "[bold" not in p

    def test_prompt_is_readline_safe(self):
        from cli.groups.interactive import _rl_safe
        raw = _get_prompt({"target": "/tmp/x.bin"}, "cyber")
        safe = _rl_safe(raw, use_readline=True)
        # Chaque séquence ANSI est enveloppée \001...\002
        assert "\x01\x1b[" in safe and "\x02" in safe
        # Sans readline : pas de marqueurs parasites
        assert "\x01" not in _rl_safe(raw, use_readline=False)

    def test_tmux_helpers(self):
        import sys
        mod = sys.modules.get("cli.groups.workspace")
        if mod is None:
            import cli.groups.workspace as mod
        cmds = mod._tmux_pane_commands("/tmp/my file.bin")
        assert cmds[1] == "r2 -AA '/tmp/my file.bin'"
        assert cmds[0].endswith("r3con interactive") and "/" in cmds[0]
        opts = mod._tmux_session_options("s")
        assert ["set-option", "-t", "s", "mouse", "on"] in opts
        assert ["set-option", "-t", "s", "history-limit", "50000"] in opts

    def test_no_dead_workspace_command(self):
        import cli.groups.interactive as inter
        assert not hasattr(inter, "workspace_command")

    def test_prompt_shows_target(self):
        p = _get_prompt({"target": "/tmp/my file.bin"}, "dracula")
        assert "my file.bin" in p

    def test_status_bar_no_crash_without_target(self):
        bar = _status_bar({"target": None, "jobs": {}, "history": []}, "cyber")
        assert bar is not None

    def test_readline_setup(self):
        readline, _history_file = _setup_readline()
        assert readline is not None  # flèches + historique + complétion

    def test_console_commands_cover_cli(self):
        # tools-doctor = alias de compatibilité, pas une vraie commande
        cli_names = set(cli.commands.keys()) - {"interactive", "interactive-pro",
                                                 "tools-doctor"}
        missing = {c for c in cli_names if c not in _CONSOLE_COMMANDS}
        assert not missing, f"commandes sans completion: {missing}"

    def test_dispatch_all_groups_reach_cli(self):
        for args in (["decompile", "--help"], ["agent", "--help"], ["ai", "--help"],
                     ["ml", "--help"], ["report", "--help"], ["dashboard", "--help"]):
            assert _invoke(*args).exit_code == 0

    def test_no_ai_panel_for_real_commands(self):
        r = _invoke("decompile", "/bin/ls")
        assert "OFFLINE MODE" not in (r.output or "")

    def test_tmux_dry_run(self):
        assert _invoke("workspace", "tmux", "--dry-run").exit_code == 0

    def test_help_lists_real_syntax(self):
        import io
        from rich.console import Console as RichConsole
        from cli.groups import interactive as inter

        buf = io.StringIO()
        old = inter.console
        inter.console = RichConsole(file=buf, width=200, force_terminal=False,
                                    color_system=None)
        try:
            inter._help()
        finally:
            inter.console = old
        text = buf.getvalue()
        for real in ("decompile all", "agent run", "ai query", "ml embeddings",
                     "workspace tmux", "session --list", "benchmark <target>",
                     "dynamic crash", "report pdf", "dashboard start"):
            assert real in text, f"aide manquante: {real}"
        for fake in ("decompile <bin>", "ai ask", "agent <objective>",
                     "ml score", "report generate", "session list",
                     "workspace <binary>", "web scan <url>", "dynamic status"):
            assert fake not in text, f"leurre restant: {fake}"
