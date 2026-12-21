"""Subprocess host for licence-isolated plugins (Feature 12).

Usage: ``python -m firmstrike.core.plugin_host module:attr`` with the
payload JSON on stdin and the result JSON on stdout. The plugin code is
imported **here**, in this throwaway process — never in the core.
"""

from __future__ import annotations

import json
import sys


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 1:
        print("usage: python -m firmstrike.core.plugin_host module:attr", file=sys.stderr)
        return 2
    try:
        payload = json.load(sys.stdin)
    except ValueError:
        print("plugin_host: stdin must be a JSON object", file=sys.stderr)
        return 2
    if not isinstance(payload, dict):
        print("plugin_host: payload must be a JSON object", file=sys.stderr)
        return 2
    from modules.firmstrike.core.errors import ConfigurationError
    from modules.firmstrike.core.plugins import _load_callable

    try:
        target = _load_callable(args[0])
        result = target(payload)
    except ConfigurationError as exc:
        print(f"plugin_host: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # plugin bug must not take the host down silently
        print(f"plugin_host: plugin raised {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    if not isinstance(result, dict):
        print("plugin_host: plugin must return a dict", file=sys.stderr)
        return 1
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
