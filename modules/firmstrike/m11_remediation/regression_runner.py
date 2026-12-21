"""Post-remediation regression checks (M11).

Runs fixed-argv, shell-free check commands (timeouts bounded) and
classifies pass/fail — used by ``firmstrike remediate --verify`` to prove
the patch did not break the surrounding behaviour.
"""

from __future__ import annotations

import subprocess
from collections.abc import Sequence
from dataclasses import dataclass

from modules.firmstrike.core.errors import ConfigurationError

_DEFAULT_TIMEOUT_S = 60
_TAIL = 4000


@dataclass(frozen=True)
class CheckResult:
    """Outcome of one regression check."""

    name: str
    command: tuple[str, ...]
    passed: bool
    returncode: int | None
    timed_out: bool
    output: str


def run_check(
    command: Sequence[str], *, name: str = "", timeout: float = _DEFAULT_TIMEOUT_S
) -> CheckResult:
    """Run one check with a bounded timeout (shell-free argv)."""
    if not command:
        raise ConfigurationError("regression check command must not be empty")
    argv = tuple(command)
    label = name or " ".join(argv[:3])
    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except FileNotFoundError:
        return CheckResult(
            name=label,
            command=argv,
            passed=False,
            returncode=None,
            timed_out=False,
            output=f"tool unavailable: {argv[0]} not found",
        )
    except subprocess.TimeoutExpired:
        return CheckResult(
            name=label,
            command=argv,
            passed=False,
            returncode=None,
            timed_out=True,
            output=f"timed out after {timeout}s",
        )
    output = ((proc.stdout or "") + (proc.stderr or "")).strip()
    return CheckResult(
        name=label,
        command=argv,
        passed=proc.returncode == 0,
        returncode=proc.returncode,
        timed_out=False,
        output=output[-_TAIL:],
    )


def run_checks(
    commands: Sequence[Sequence[str]], *, timeout: float = _DEFAULT_TIMEOUT_S
) -> list[CheckResult]:
    """Run several checks in order; never stops early (full picture)."""
    return [run_check(cmd, timeout=timeout) for cmd in commands]


def all_passed(results: Sequence[CheckResult]) -> bool:
    """True when every check passed (empty set passes vacuously)."""
    return all(result.passed for result in results)
