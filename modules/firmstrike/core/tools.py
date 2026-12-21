"""ToolsWrapper — subprocess integration for external OSS tools (Phase 1).

Reads ``firmstrike.tools.yaml`` (license + mode + binary per tool) and runs
tools as subprocesses only. The licence rule is enforced at run time: a
hard-copyleft tool declared anything other than ``mode: sub`` is refused
(:class:`ToolLicenseError`), a missing binary raises
:class:`ToolNotFoundError` with the ``install_tools.sh`` hint.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from modules.firmstrike.core.errors import (
    ConfigurationError,
    FirmstrikeError,
    ToolLicenseError,
    ToolNotFoundError,
)

_HARD_COPYLEFT_MARKERS = ("gpl", "agpl", "lgpl", "sspl", "cecill")


def _is_hard_copyleft(spdx: str) -> bool:
    lowered = spdx.lower()
    return any(marker in lowered for marker in _HARD_COPYLEFT_MARKERS)


@dataclass(frozen=True)
class ToolSpec:
    """One entry of the tool registry."""

    name: str
    license: str
    mode: str
    binary: str | None
    args: dict[str, list[str]] = field(default_factory=dict)
    notes: str = ""

    @property
    def copyleft(self) -> bool:
        """True for GPL/AGPL/LGPL-family licences."""
        return _is_hard_copyleft(self.license)


def _find_registry() -> Path:
    """Locate ``firmstrike.tools.yaml`` (env, cwd, parents, packaged data)."""
    override = (
        os.environ.get("R3CON_FIRMSTRIKE_TOOLS_YAML")
        or os.environ.get("FIRMSTRIKE_TOOLS_YAML")
    )
    if override:
        path = Path(override)
        if not path.is_file():
            raise ConfigurationError(f"R3CON_FIRMSTRIKE_TOOLS_YAML not found: {path}")
        return path
    here = Path.cwd()
    for candidate in [here, *here.parents[:6]]:
        registry = candidate / "firmstrike.tools.yaml"
        if registry.is_file():
            return registry
    # Données embarquées dans r3con : modules/firmstrike/data/
    packaged = Path(__file__).resolve().parents[1] / "data" / "firmstrike.tools.yaml"
    if packaged.is_file():
        return packaged
    raise ConfigurationError(
        "firmstrike.tools.yaml not found — set R3CON_FIRMSTRIKE_TOOLS_YAML"
    )


class ToolsWrapper:
    """Load the tool registry and run tools as audited subprocesses."""

    def __init__(self, registry_path: Path | str | None = None) -> None:
        """Load the registry from ``registry_path`` or the discovered default."""
        self.registry_path = Path(registry_path) if registry_path else _find_registry()
        self._tools = self._load()

    def _load(self) -> dict[str, ToolSpec]:
        data = yaml.safe_load(self.registry_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not isinstance(data.get("tools"), dict):
            raise ConfigurationError(
                f"{self.registry_path} must contain a top-level 'tools' mapping"
            )
        tools: dict[str, ToolSpec] = {}
        for name, entry in data["tools"].items():
            if not isinstance(entry, dict):
                raise ConfigurationError(f"tool {name!r}: entry must be a mapping")
            license_id = entry.get("license")
            mode = entry.get("mode")
            if not license_id:
                raise ConfigurationError(f"tool {name!r}: missing 'license'")
            if mode not in {"sub", "lib"}:
                raise ConfigurationError(f"tool {name!r}: invalid mode {mode!r} (must be sub|lib)")
            args = entry.get("args") or {}
            if not isinstance(args, dict):
                raise ConfigurationError(f"tool {name!r}: 'args' must be a mapping")
            tools[name] = ToolSpec(
                name=name,
                license=str(license_id),
                mode=str(mode),
                binary=entry.get("binary"),
                args={op: list(argv) for op, argv in args.items()},
                notes=str(entry.get("notes") or ""),
            )
        return tools

    def tools(self) -> dict[str, ToolSpec]:
        """Return every registered tool keyed by name."""
        return dict(self._tools)

    def spec(self, name: str) -> ToolSpec:
        """Return one tool spec or raise :class:`ToolNotFoundError`."""
        try:
            return self._tools[name]
        except KeyError as exc:
            raise ToolNotFoundError(name, hint="not declared in firmstrike.tools.yaml") from exc

    def is_available(self, name: str) -> bool:
        """True when the tool's binary resolves on ``PATH``."""
        tool = self.spec(name)
        if tool.binary is None:
            return False
        return shutil.which(tool.binary) is not None

    def build_args(self, name: str, operation: str, **params: str) -> list[str]:
        """Render the registry argument template for ``operation``."""
        tool = self.spec(name)
        template = tool.args.get(operation)
        if template is None:
            raise ConfigurationError(
                f"tool {name!r} has no operation {operation!r} "
                f"(known: {', '.join(sorted(tool.args)) or 'none'})"
            )
        try:
            return [part.format(**params) for part in template]
        except KeyError as exc:
            raise ConfigurationError(
                f"tool {name!r} operation {operation!r}: missing parameter {exc}"
            ) from exc

    def run(
        self,
        name: str,
        args: list[str] | None = None,
        *,
        input: bytes | None = None,
        timeout: float | None = 600.0,
        check: bool = False,
    ) -> subprocess.CompletedProcess[bytes]:
        """Run ``name`` as a subprocess (licence rule enforced first).

        Raises :class:`ToolLicenseError` for a copyleft tool not declared
        ``mode: sub`` and :class:`ToolNotFoundError` when the binary is
        missing from ``PATH``.
        """
        tool = self.spec(name)
        if tool.binary is None:
            raise ToolLicenseError(
                f"tool {name!r} is mode: {tool.mode} without an external binary — "
                "import it as a library instead of running it"
            )
        if tool.copyleft and tool.mode != "sub":
            raise ToolLicenseError(
                f"tool {name!r} is {tool.license} (copyleft): "
                "must be mode: sub (subprocess), never linked"
            )
        if shutil.which(tool.binary) is None:
            raise ToolNotFoundError(tool.binary)
        argv = [tool.binary, *(args or [])]
        completed = subprocess.run(
            argv,
            input=input,
            check=False,
            capture_output=True,
            timeout=timeout,
        )
        if check and completed.returncode != 0:
            stderr = completed.stderr.decode("utf-8", errors="replace").strip()
            raise FirmstrikeError(
                f"tool {name!r} exited {completed.returncode}: {stderr or 'no stderr'}"
            )
        return completed

    @staticmethod
    def parse_json(completed: subprocess.CompletedProcess[bytes]) -> Any:
        """Parse a tool's stdout as JSON (raises on invalid output)."""
        try:
            return json.loads(completed.stdout.decode("utf-8", errors="replace"))
        except json.JSONDecodeError as exc:
            raise FirmstrikeError(f"tool output is not valid JSON: {exc}") from exc
