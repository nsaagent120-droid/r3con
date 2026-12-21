"""Demo plugin used by the registry tests and the ``firmstrike plugins`` demo.

Licence: MIT (permissive) — safe to import in-process. The registry
demonstrates copyleft isolation by pointing a GPL-declared entry at this
same callable and forcing the subprocess path.
"""

from __future__ import annotations

from typing import Any


def run(payload: dict[str, Any]) -> dict[str, Any]:
    """Echo the payload with a marker — proves in/out of process."""
    return {"plugin": "firmstrike.demo", "echo": payload}


def env_probe(payload: dict[str, Any]) -> dict[str, Any]:
    """Report whether a marker env var is visible to this plugin process.

    Isolation tests: in-process mode sees the parent environment; the
    sanitised subprocess mode must not see core-process secrets.
    """
    import os

    marker = str(payload.get("marker", "FIRMSTRIKE_PLUGIN_PROBE"))
    return {
        "plugin": "firmstrike.demo",
        "marker": marker,
        "visible": marker in os.environ,
    }
