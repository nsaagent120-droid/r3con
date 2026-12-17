"""Tests de l'API d'extension publique r3con (core/extensions.py).

Couvre : validation de manifeste, ordre et isolation des hooks, découverte
(module + entry point), désactivation, émission sans hôte, CLI extensions.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

from core.extensions import (
    EXTENSION_API_VERSION,
    KNOWN_HOOKS,
    Extension,
    ExtensionContext,
    ExtensionHost,
    ExtensionManifest,
    HookRegistry,
    build_context,
    capabilities,
    emit,
    load_extensions,
    set_active_host,
)


# ── manifestes ──────────────────────────────────────────────────────

def test_manifest_valid():
    m = ExtensionManifest(name="acme", version="1.0.0", edition="enterprise")
    assert m.problems() == []


def test_manifest_rejects_bad_api_version():
    m = ExtensionManifest(name="acme", version="1.0.0", api_version="99.0")
    problems = m.problems()
    assert any("incompatible" in p for p in problems)


def test_manifest_rejects_bad_edition():
    m = ExtensionManifest(name="acme", version="1.0.0", edition="cloud-ultra")
    assert any("édition inconnue" in p for p in m.problems())


def test_manifest_rejects_bad_name():
    m = ExtensionManifest(name="!!!", version="1.0.0")
    assert m.problems()


def test_manifest_to_dict_roundtrip():
    m = ExtensionManifest(name="acme", version="2.1.0", edition="pro",
                          capabilities=[{"name": "x"}], license="Apache-2.0")
    data = m.to_dict()
    assert data["name"] == "acme"
    assert data["capabilities"] == [{"name": "x"}]
    assert data["edition"] == "pro"


# ── registre de hooks ───────────────────────────────────────────────

def test_hook_registry_unknown_hook():
    with pytest.raises(ValueError):
        HookRegistry().on("nope.hook", lambda: None)


def test_hook_registry_rejects_non_callable():
    with pytest.raises(TypeError):
        HookRegistry().on("cli.register", "not-callable")


def test_hook_registry_priority_order():
    reg = HookRegistry()
    order = []
    reg.on("capabilities.list", lambda v: order.append("low") or v, priority=200)
    reg.on("capabilities.list", lambda v: order.append("high") or v, priority=10)
    reg.emit("capabilities.list", [])
    assert order == ["high", "low"]


def test_hook_registry_error_isolation():
    reg = HookRegistry("bad-ext")

    def boom(_):
        raise RuntimeError("extension cassée")

    reg.on("capabilities.list", boom, priority=1)
    reg.on("capabilities.list", lambda v: (v or []) + ["ok"], priority=2)
    result = reg.emit("capabilities.list", [])
    assert result == ["ok"]
    assert reg.errors and "RuntimeError" in reg.errors[0]["error"]
    assert reg.errors[0]["extension"] == "bad-ext"


def test_hook_emit_chain_transforms_payload():
    reg = HookRegistry()
    reg.on("findings.enrich", lambda fs: [dict(f, step=1) for f in fs])
    reg.on("findings.enrich", lambda fs: [dict(f, step=f["step"] + 1) for f in fs])
    out = reg.emit("findings.enrich", [{"id": 1}])
    assert out[0]["step"] == 2


# ── hôte d'extensions ───────────────────────────────────────────────

class _Good(Extension):
    manifest = ExtensionManifest(name="good", version="1.0", edition="pro")

    def register(self, hooks, context):
        hooks.on("capabilities.list", lambda v: (v or []) + [{"name": "good.cap"}])


class _BadApi(Extension):
    manifest = ExtensionManifest(name="oldapi", version="1.0", api_version="0.9")


class _NoManifest:
    pass


def test_host_load_instance_and_class():
    host = ExtensionHost(ExtensionContext(edition="community"))
    assert host.load_object(_Good(), "test:good")
    # une classe est instanciée automatiquement
    host2 = ExtensionHost(ExtensionContext(edition="community"))
    assert host2.load_object(_Good, "test:class")
    assert host2.loaded[0]["name"] == "good"


def test_host_rejects_incompatible_api():
    host = ExtensionHost(ExtensionContext())
    assert not host.load_object(_BadApi(), "test:oldapi")
    assert host.failed and "incompatible" in host.failed[0]["error"]


def test_host_rejects_object_without_manifest():
    host = ExtensionHost(ExtensionContext())
    assert not host.load_object(_NoManifest(), "test:nomani")
    assert host.failed


def test_host_register_adds_hooks():
    host = ExtensionHost(ExtensionContext(edition="enterprise"))
    host.load_object(_Good(), "test:good")
    assert len(host.hooks.callbacks("capabilities.list")) == 1


# ── découverte via R3CON_EXTENSIONS ─────────────────────────────────

def _write_demo_module(tmp_path: Path, name: str = "demo_ext_mod") -> Path:
    mod = tmp_path / f"{name}.py"
    mod.write_text(
        "from core.extensions import Extension, ExtensionManifest\n"
        "class Demo(Extension):\n"
        "    manifest = ExtensionManifest(name='demo-mod', version='0.1')\n"
        "    def register(self, hooks, context):\n"
        "        hooks.on('capabilities.list', lambda v: (v or []) + [{'name': 'mod.cap'}])\n"
        f"EXTENSION = Demo()\n",
        encoding="utf-8",
    )
    return mod


def test_discover_module_env(tmp_path, monkeypatch):
    mod = _write_demo_module(tmp_path)
    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.setenv("R3CON_EXTENSIONS", mod.stem)
    host = ExtensionHost(ExtensionContext())
    host.discover()
    assert [e["name"] for e in host.loaded] == ["demo-mod"]
    assert host.hooks.emit("capabilities.list", []) == [{"name": "mod.cap"}]


def test_discover_module_missing(monkeypatch):
    monkeypatch.setenv("R3CON_EXTENSIONS", "no_such_module_xyz")
    host = ExtensionHost(ExtensionContext())
    host.discover()
    assert host.loaded == []
    assert host.failed and "no_such_module_xyz" in host.failed[0]["extension"]


def test_discover_module_without_extension_symbol(tmp_path, monkeypatch):
    (tmp_path / "empty_ext_mod.py").write_text("X = 1\n", encoding="utf-8")
    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.setenv("R3CON_EXTENSIONS", "empty_ext_mod")
    host = ExtensionHost(ExtensionContext())
    host.discover()
    assert host.loaded == []
    assert any("EXTENSION" in f["error"] for f in host.failed)


# ── load_extensions / émission globale ─────────────────────────────

def test_load_extensions_disabled(monkeypatch):
    monkeypatch.setenv("R3CON_NO_EXTENSIONS", "1")
    monkeypatch.setenv("R3CON_EXTENSIONS", "anything")
    host = load_extensions()
    assert host.loaded == [] and host.failed == []


def test_load_extensions_registers_cli(tmp_path, monkeypatch):
    import click

    mod = tmp_path / "cli_ext_mod.py"
    mod.write_text(
        "import click\n"
        "from core.extensions import Extension, ExtensionManifest\n"
        "def _make():\n"
        "    @click.command('ext-smoke-cmd')\n"
        "    def c():\n"
        "        click.echo('ext-ok')\n"
        "    return c\n"
        "class CliDemo(Extension):\n"
        "    manifest = ExtensionManifest(name='clidemo', version='1.0')\n"
        "    def register(self, hooks, context):\n"
        "        hooks.on('cli.register', lambda group: group.add_command(_make()))\n"
        "EXTENSION = CliDemo()\n",
        encoding="utf-8",
    )
    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.setenv("R3CON_EXTENSIONS", "cli_ext_mod")
    monkeypatch.delenv("R3CON_NO_EXTENSIONS", raising=False)

    root = click.Group()
    load_extensions(root)
    assert "ext-smoke-cmd" in root.commands
    from click.testing import CliRunner
    runner = CliRunner()
    res = runner.invoke(root, ["ext-smoke-cmd"])
    assert res.output.strip().endswith("ext-ok")


def test_emit_without_host_returns_payload():
    set_active_host(None)
    assert emit("findings.enrich", [{"id": 1}]) == [{"id": 1}]
    assert emit("report.render", None, default={"f": "x"}) == {"f": "x"}


def test_capabilities_with_active_host():
    host = ExtensionHost(ExtensionContext())
    host.load_object(_Good(), "test:good")
    set_active_host(host)
    try:
        assert capabilities() == [{"name": "good.cap"}]
    finally:
        set_active_host(None)


def test_build_context_editions(monkeypatch):
    monkeypatch.setenv("R3CON_EDITION", "ENTERPRISE")
    ctx = build_context()
    assert ctx.edition == "enterprise"
    assert ctx.core_version
    monkeypatch.setenv("R3CON_EDITION", "bogus")
    assert build_context().edition == "community"


# ── CLI r3con extensions ───────────────────────────────────────────

def test_cli_extensions_doctor_clean(monkeypatch):
    from click.testing import CliRunner
    from cli.groups.extensions import extensions_group

    monkeypatch.delenv("R3CON_EXTENSIONS", raising=False)
    monkeypatch.delenv("R3CON_NO_EXTENSIONS", raising=False)
    set_active_host(None)
    runner = CliRunner()
    res = runner.invoke(extensions_group, ["doctor"])
    assert res.exit_code == 0, res.output
    assert "1.0" in res.output


def test_cli_extensions_list_json(monkeypatch):
    from click.testing import CliRunner
    from cli.groups.extensions import extensions_group

    monkeypatch.delenv("R3CON_EXTENSIONS", raising=False)
    set_active_host(None)
    runner = CliRunner()
    res = runner.invoke(extensions_group, ["list", "--json"])
    assert res.exit_code == 0, res.output
    data = json.loads(res.output)
    assert data["api_version"] == EXTENSION_API_VERSION
    assert set(data["hooks"]) == set(KNOWN_HOOKS)
