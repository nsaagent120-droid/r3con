"""Kill switch: deadline + operator confirmation (M10, Phase 5).

Every validation run is bounded: :class:`KillSwitch` trips with a typed
:class:`KillSwitchError` when the monotonic deadline passes, and
:func:`require_confirmation` refuses to proceed without the exact
operator token. Timeouts are checked at ``tick()`` boundaries inside
long-running steps — nothing runs unbounded.
"""

from __future__ import annotations

import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass, field

from modules.firmstrike.core.errors import KillSwitchError


@dataclass
class KillSwitch:
    """Deadline-bounded run guard with optional confirmation token."""

    timeout_s: float = 300.0
    started_at: float = field(default_factory=time.monotonic)
    tripped: bool = False
    trip_reason: str = ""
    _deadline_at: float = field(init=False)

    def __post_init__(self) -> None:
        if self.timeout_s <= 0:
            raise ValueError("timeout must be > 0")
        self._deadline_at = self.started_at + self.timeout_s

    @classmethod
    def with_random_token(cls, timeout_s: float = 300.0) -> tuple[KillSwitch, str]:
        """Create a switch plus the operator token it demands."""
        return cls(timeout_s=timeout_s), secrets.token_hex(8)

    def elapsed(self) -> float:
        """Seconds since the switch was created."""
        return time.monotonic() - self.started_at

    def remaining(self) -> float:
        """Seconds left before the deadline trips (never negative)."""
        return max(0.0, self._deadline_at - time.monotonic())

    def tick(self, step: str = "") -> None:
        """Call between steps; raises once the deadline has passed."""
        if self.tripped:
            raise KillSwitchError(f"kill switch already tripped: {self.trip_reason}")
        if time.monotonic() >= self._deadline_at:
            self.tripped = True
            self.trip_reason = (
                f"deadline exceeded after {self.elapsed():.1f}s "
                f"(limit {self.timeout_s:.0f}s)" + (f" during {step}" if step else "")
            )
            raise KillSwitchError(self.trip_reason)

    def trip(self, reason: str = "operator requested stop") -> None:
        """Manual trip (Ctrl-C handler, operator command)."""
        self.tripped = True
        self.trip_reason = reason

    def remaining_or_trip(self, step: str = "") -> float:
        """Tick then return remaining seconds (for progress reporting)."""
        self.tick(step)
        return self.remaining()


def require_confirmation(expected: str, provided: str | None, *, action: str) -> None:
    """Refuse ``action`` unless ``provided`` carries valid confirmation.

    Signed time-boxed tokens (``fs2.…``) are verified cryptographically
    against ``action`` as purpose. The legacy raw secret still works only
    when ``FIRMSTRIKE_CONFIRM_LEGACY=1`` (documented migration hatch) and
    must match ``expected`` exactly. Raises :class:`KillSwitchError` —
    fail-closed: no token, no run.
    """
    if provided is not None and provided.startswith("fs2."):
        from modules.firmstrike.core.tokens import TokenError, verify_token

        try:
            verify_token(provided, action)
        except TokenError as exc:
            raise KillSwitchError(f"{action}: confirmation refused ({exc})") from exc
        return
    if not expected:
        raise KillSwitchError(f"{action}: no confirmation token configured")
    if provided is None:
        raise KillSwitchError(f"{action}: confirmation refused (missing or wrong token)")
    from modules.firmstrike.core.tokens import legacy_raw_accepted

    if not legacy_raw_accepted():
        raise KillSwitchError(
            f"{action}: confirmation refused — legacy un-signed token rejected "
            "(set FIRMSTRIKE_CONFIRM_LEGACY=1 to migrate, or issue a signed "
            "token with 'firmstrike token')"
        )
    if not secrets.compare_digest(expected, provided):
        raise KillSwitchError(f"{action}: confirmation refused (missing or wrong token)")


def guard_step(switch: KillSwitch, step: str, fn: Callable[[], object]) -> object:
    """Run one bounded step: tick before, execute, keep the switch armed."""
    switch.tick(step)
    return fn()
