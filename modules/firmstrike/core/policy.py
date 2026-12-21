"""PolicyEngine — scope enforcement for every offensive action (Phase 1).

Loads ``firmstrike.policy.yaml`` (what is allowed) and ``authorized.yaml``
(what is in scope, GPG-signed + expiring). Every network/hardware/exploitation
action MUST pass through :meth:`PolicyEngine.check` before execution.

Fail-closed behaviour: unsigned, expired or badly-signed scope => DENY for
every scope-dependent action. Local analysis stays available offline.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

import yaml

from modules.firmstrike.core.errors import ConfigurationError, ToolNotFoundError
from modules.firmstrike.core.signing import SignatureProvider


class Decision(StrEnum):
    """Outcome of a policy check."""

    ALLOW = "ALLOW"
    DENY = "DENY"
    REQUIRE_CONFIRMATION = "REQUIRE_CONFIRMATION"


@dataclass(frozen=True)
class PolicyResult:
    """A decision with its justification (always logged by callers)."""

    decision: Decision
    reason: str
    action: str
    target: str

    @property
    def allowed(self) -> bool:
        """True only for an unconditional ALLOW."""
        return self.decision is Decision.ALLOW

    @property
    def needs_confirmation(self) -> bool:
        """True when a human confirmation is required before execution."""
        return self.decision is Decision.REQUIRE_CONFIRMATION


def _load_yaml(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise ConfigurationError(f"configuration file not found: {path}")
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ConfigurationError(f"{path} must contain a YAML mapping")
    return data


def _parse_expiry(value: Any, *, source: Path) -> dt.datetime:
    if isinstance(value, dt.datetime):
        # YAML convertit ``expires: 2099-01-01T00:00:00Z`` (sans quotes) en
        # datetime : comportement légitime d'un scope écrit à la main.
        return value if value.tzinfo else value.replace(tzinfo=dt.UTC)
    if isinstance(value, dt.date):
        return dt.datetime(value.year, value.month, value.day, tzinfo=dt.UTC)
    if not isinstance(value, str):
        raise ConfigurationError(f"{source}: 'expires' must be an ISO-8601 string")
    try:
        parsed = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ConfigurationError(f"{source}: invalid 'expires' value {value!r}") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.UTC)
    return parsed


class PolicyEngine:
    """Evaluate actions against policy + signed authorization scope."""

    def __init__(
        self,
        *,
        policy: dict[str, Any],
        scope: dict[str, Any],
        scope_signature: bytes | None,
        verifier: SignatureProvider,
        now: dt.datetime | None = None,
        scope_source: Path | None = None,
    ) -> None:
        """Build an engine from already-parsed configuration mappings."""
        self.policy = policy
        self.scope = scope
        self.scope_signature = scope_signature
        self.verifier = verifier
        self._now = now
        self.scope_source = scope_source
        self._expiry = _parse_expiry(
            scope.get("expires"), source=scope_source or Path("authorized.yaml")
        )
        self._validate_decisions()

    @classmethod
    def load(
        cls,
        policy_path: Path | str,
        authorized_path: Path | str,
        *,
        verifier: SignatureProvider,
        now: dt.datetime | None = None,
    ) -> PolicyEngine:
        """Load policy + scope files; signature is read from ``<scope>.sig``."""
        policy_file = Path(policy_path)
        scope_file = Path(authorized_path)
        policy = _load_yaml(policy_file)
        scope = _load_yaml(scope_file)
        sig_file = Path(f"{scope_file}.sig")
        signature = sig_file.read_bytes() if sig_file.is_file() else None
        return cls(
            policy=policy,
            scope=scope,
            scope_signature=signature,
            verifier=verifier,
            now=now,
            scope_source=scope_file,
        )

    def _validate_decisions(self) -> None:
        """Fail fast on malformed decision values at load time."""
        for section_name in ("local", "network", "hardware", "exploitation"):
            section = self.policy.get(section_name)
            if section is None:
                continue
            if not isinstance(section, dict):
                raise ConfigurationError(f"policy section {section_name!r} must be a mapping")
            raw = section.get("decision", "DENY")
            try:
                Decision(str(raw))
            except ValueError as exc:
                raise ConfigurationError(
                    f"policy section {section_name!r}: invalid decision {raw!r}"
                ) from exc

    @property
    def _clock(self) -> dt.datetime:
        if self._now is not None:
            return self._now if self._now.tzinfo else self._now.replace(tzinfo=dt.UTC)
        return dt.datetime.now(dt.UTC)

    def scope_status(self) -> tuple[bool, str]:
        """Return ``(valid, reason)`` for the authorization scope."""
        if self.scope_signature is None:
            return False, "scope file is not signed (missing <authorized>.yaml.sig)"
        if self._clock > self._expiry:
            expired = self._expiry.isoformat()
            return False, f"scope expired at {expired}"
        try:
            valid = self.verifier.verify(
                self.scope_source.read_bytes() if self.scope_source else b"",
                self.scope_signature,
            )
        except ToolNotFoundError as exc:
            return False, f"cannot verify scope signature: {exc}"
        if not valid:
            return False, "scope signature verification failed"
        return True, "scope signature valid"

    def _section(self, name: str) -> dict[str, Any]:
        section = self.policy.get(name)
        return section if isinstance(section, dict) else {}

    def _targets(self) -> dict[str, Any]:
        targets = self.scope.get("targets")
        return targets if isinstance(targets, dict) else {}

    def _domain_in_scope(self, target: str) -> bool:
        domains = self._targets().get("domains") or []
        lowered = target.lower().rstrip(".")
        for entry in domains:
            if not isinstance(entry, str):
                continue
            pattern = entry.lower().rstrip(".")
            if pattern.startswith("*."):
                if lowered == pattern[2:] or lowered.endswith(pattern[1:]):
                    return True
            elif lowered == pattern:
                return True
        return False

    def _ip_in_scope(self, target: str) -> bool:
        try:
            address = ipaddress.ip_address(target)
        except ValueError:
            return False
        for entry in self._targets().get("ips") or []:
            if not isinstance(entry, str):
                continue
            try:
                network = ipaddress.ip_network(entry, strict=False)
            except ValueError:
                continue
            if address in network:
                return True
        return False

    def _device_in_scope(self, target: str) -> bool:
        for device in self._targets().get("devices") or []:
            if isinstance(device, dict) and device.get("id") == target:
                return True
        return False

    def _radio_in_scope(self, target: str) -> bool:
        for radio in self._targets().get("radio") or []:
            if not isinstance(radio, dict):
                continue
            if target in (radio.get("device_ids") or []):
                return True
        return False

    def target_in_scope(self, target: str) -> bool:
        """True when ``target`` matches any category of the signed scope."""
        return (
            self._domain_in_scope(target)
            or self._ip_in_scope(target)
            or self._device_in_scope(target)
            or self._radio_in_scope(target)
        )

    def _decision_of(self, family: str) -> Decision:
        raw = self._section(family).get("decision", "DENY")
        return Decision(str(raw))

    @classmethod
    def default(cls) -> PolicyEngine:
        """Load the runtime policy + scope files (env-overridable).

        ``FIRMSTRIKE_POLICY`` / ``FIRMSTRIKE_SCOPE`` override the default
        ``firmstrike.policy.yaml`` / ``authorized.yaml`` paths; missing
        files raise :class:`ConfigurationError` (fail-closed, typed).
        """
        import os

        from modules.firmstrike.core.signing import GpgSignatureProvider

        policy_path = Path(os.environ.get("FIRMSTRIKE_POLICY", "firmstrike.policy.yaml"))
        scope_path = Path(os.environ.get("FIRMSTRIKE_SCOPE", "authorized.yaml"))
        return cls.load(policy_path, scope_path, verifier=GpgSignatureProvider())

    def check(self, action: str, target: str) -> PolicyResult:
        """Evaluate ``action`` on ``target`` — the single entry point.

        Order: local actions are answered from policy alone; everything else
        requires a valid signed scope, then scope membership, then the
        per-family decision from ``firmstrike.policy.yaml``.
        """
        family = action.split(".", 1)[0]

        if family == "local":
            decision = self._decision_of("local")
            return PolicyResult(decision, "local analysis policy", action, target)

        valid, scope_reason = self.scope_status()
        if not valid:
            return PolicyResult(Decision.DENY, scope_reason, action, target)

        if family not in {"network", "hardware", "exploitation"}:
            return PolicyResult(Decision.DENY, f"unknown action family {family!r}", action, target)

        require_scope = bool(self._section(family).get("require_scope", True))
        if require_scope and not self.target_in_scope(target):
            return PolicyResult(Decision.DENY, "target outside signed scope", action, target)

        if action in {"hardware.flash_write", "hardware.flash_writes"}:
            flash = self._section("hardware").get("flash_writes")
            if isinstance(flash, dict) and "decision" in flash:
                return PolicyResult(
                    Decision(str(flash["decision"])),
                    "hardware flash write policy",
                    action,
                    target,
                )

        decision = self._decision_of(family)
        return PolicyResult(
            decision, f"{family} decision from modules.firmstrike.policy.yaml", action, target
        )
