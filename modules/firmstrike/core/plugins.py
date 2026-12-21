"""Licence-safe Python plugin registry (Feature 12).

Plugins are declared in ``firmstrike.tools.yaml`` under ``plugins:`` and
audited **at load time**:

* permissive SPDX licences (MIT/Apache/BSD/ISC/…) may run in-process;
* **copyleft** (GPL/AGPL/LGPL/SSPL/MPL/EUPL) is *forced* into
  subprocess isolation — the core process never imports the code, so
  its licence cannot contaminate this codebase;
* unknown / missing licences are **rejected fail-closed** with a typed
  error naming every offender.

Execution: :func:`run_plugin` dispatches according to the enforced
mode; the subprocess path speaks JSON on stdin/stdout through
``firmstrike.core.plugin_host`` with a hard timeout.
"""

from __future__ import annotations

import importlib
import json
import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from modules.firmstrike.core.errors import ConfigurationError

DEFAULT_REGISTRY_PATH = Path(__file__).resolve().parents[1] / "data" / "firmstrike.tools.yaml"
_SUBPROCESS_TIMEOUT = 30

# minimal environment for isolated plugin subprocesses — secrets never pass
_PLUGIN_ENV_ALLOWLIST = frozenset(
    {
        "PATH",
        "HOME",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "PYTHONPATH",
        "PYTHONHOME",
        "PYTHONIOENCODING",
        "FIRMSTRIKE_HOME",
        "R3CON_FIRMSTRIKE_HOME",
        "SYSTEMROOT",
        "WINDIR",
    }
)

_PERMISSIVE = frozenset(
    {
        "MIT",
        "Apache-2.0",
        "BSD-2-Clause",
        "BSD-3-Clause",
        "BSD-4-Clause",
        "ISC",
        "0BSD",
        "Unlicense",
        "PSF-2.0",
        "Zlib",
    }
)
_COPYLEFT_PREFIXES = ("GPL", "AGPL", "LGPL", "SSPL", "MPL", "EUPL")


def classify_licence(declared: str) -> str:
    """→ ``permissive`` | ``copyleft`` | ``unknown`` (fail-closed class)."""
    value = (declared or "").strip()
    if not value:
        return "unknown"
    if value in _PERMISSIVE:
        return "permissive"
    upper = value.upper()
    for prefix in _COPYLEFT_PREFIXES:
        if upper.startswith(prefix):
            return "copyleft"
    return "unknown"


@dataclass(frozen=True)
class PluginSpec:
    """One audited plugin entry."""

    name: str
    entry: str  # "package.module:attribute"
    licence: str
    licence_class: str  # permissive | copyleft | unknown (rejected)
    mode: str  # enforced mode: inprocess | subprocess
    requested_mode: str
    description: str = ""

    @property
    def isolation_reason(self) -> str:
        if self.mode == "subprocess" and self.requested_mode != "subprocess":
            return f"copyleft ({self.licence}) forces subprocess isolation"
        if self.mode == "subprocess":
            return "declared subprocess mode"
        return "permissive licence — in-process allowed"


@dataclass(frozen=True)
class PluginRegistry:
    """Audited plugins from one registry file."""

    source: str
    plugins: tuple[PluginSpec, ...] = ()

    def get(self, name: str) -> PluginSpec:
        for spec in self.plugins:
            if spec.name == name:
                return spec
        known = ", ".join(s.name for s in self.plugins) or "none"
        raise ConfigurationError(f"unknown plugin {name!r} (known: {known})")


def load_registry(path: Path | str | None = None) -> PluginRegistry:
    """Load + licence-audit the ``plugins:`` section (fail-closed)."""
    if path is None:
        override = (
            os.environ.get("R3CON_FIRMSTRIKE_TOOLS_YAML")
            or os.environ.get("FIRMSTRIKE_TOOLS_YAML")
        )
        path = Path(override) if override else DEFAULT_REGISTRY_PATH
    registry_path = Path(path)
    if not registry_path.is_file():
        raise ConfigurationError(f"plugin registry not found: {registry_path}")
    try:
        data = yaml.safe_load(registry_path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise ConfigurationError(f"plugin registry unreadable: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigurationError(f"{registry_path} must contain a YAML mapping")
    section = data.get("plugins")
    if section is None:
        return PluginRegistry(source=str(registry_path), plugins=())
    if not isinstance(section, dict):
        raise ConfigurationError("plugins section must be a mapping")

    specs: list[PluginSpec] = []
    problems: list[str] = []
    for name, raw in section.items():
        if not isinstance(raw, dict):
            problems.append(f"{name}: entry must be a mapping")
            continue
        entry = str(raw.get("entry", "") or "")
        licence = str(raw.get("license") or raw.get("licence") or "")
        requested = str(raw.get("mode", "auto") or "auto")
        if ":" not in entry:
            problems.append(f"{name}: entry must look like 'module:attr'")
            continue
        if requested not in {"auto", "inprocess", "subprocess", "sub", "lib"}:
            problems.append(f"{name}: invalid mode {requested!r}")
            continue
        licence_class = classify_licence(licence)
        if licence_class == "unknown":
            problems.append(
                f"{name}: licence {licence or '<missing>'!r} is unknown — "
                "declare a recognised SPDX id (fail-closed)"
            )
            continue
        if requested in {"sub", "subprocess"}:
            mode = "subprocess"
        elif requested in {"inprocess", "lib"}:
            mode = "inprocess"
        else:  # auto
            mode = "inprocess"
        if licence_class == "copyleft":
            mode = "subprocess"  # golden rule: copyleft never linked
        specs.append(
            PluginSpec(
                name=str(name),
                entry=entry,
                licence=licence,
                licence_class=licence_class,
                mode=mode,
                requested_mode=requested,
                description=str(raw.get("description", "") or ""),
            )
        )
    if problems:
        raise ConfigurationError("plugin licence audit failed:\n  - " + "\n  - ".join(problems))
    return PluginRegistry(source=str(registry_path), plugins=tuple(specs))


def _split_entry(entry: str) -> tuple[str, str]:
    module, _, attr = entry.partition(":")
    if not module or not attr:
        raise ConfigurationError(f"invalid plugin entry {entry!r}")
    return module, attr


def _load_callable(entry: str) -> Any:
    module_name, attr = _split_entry(entry)
    try:
        module = importlib.import_module(module_name)
    except Exception as exc:
        raise ConfigurationError(f"plugin module {module_name!r} failed to import: {exc}") from exc
    try:
        target = getattr(module, attr)
    except AttributeError as exc:
        raise ConfigurationError(f"plugin entry {entry!r}: no attribute {attr!r}") from exc
    if not callable(target):
        raise ConfigurationError(f"plugin entry {entry!r} is not callable")
    return target


def run_plugin(
    registry: PluginRegistry,
    name: str,
    payload: dict[str, Any],
    *,
    timeout: float = _SUBPROCESS_TIMEOUT,
) -> dict[str, Any]:
    """Run ``name`` per its enforced mode; returns the plugin's dict."""
    spec = registry.get(name)
    if spec.mode == "inprocess":
        target = _load_callable(spec.entry)
        result = target(payload)
        if not isinstance(result, dict):
            raise ConfigurationError(
                f"plugin {name!r} returned {type(result).__name__}, expected dict"
            )
        return result
    # subprocess isolation — copyleft code never enters this process.
    # The child also gets a SANITISED environment: core-process secrets
    # (API keys, confirm key) are not inherited — allowlist only.
    child_env = {key: value for key, value in os.environ.items() if key in _PLUGIN_ENV_ALLOWLIST}
    try:
        completed = subprocess.run(
            [sys.executable, "-m", "modules.firmstrike.core.plugin_host", spec.entry],
            input=json.dumps(payload),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env=child_env,
        )
    except subprocess.TimeoutExpired as exc:
        raise ConfigurationError(f"plugin {name!r} timed out after {timeout}s (killed)") from exc
    if completed.returncode != 0:
        tail = (completed.stderr or "").strip().splitlines()[-1:]
        raise ConfigurationError(
            f"plugin {name!r} failed (exit {completed.returncode}): "
            f"{tail[0] if tail else 'no stderr'}"
        )
    try:
        result = json.loads(completed.stdout or "{}")
    except ValueError as exc:
        raise ConfigurationError(f"plugin {name!r} produced invalid JSON output") from exc
    if not isinstance(result, dict):
        raise ConfigurationError(f"plugin {name!r} returned a non-object")
    return result
