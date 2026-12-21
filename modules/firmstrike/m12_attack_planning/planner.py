"""Attack stage planner (M12).

Turns findings + a signed target into a deterministic, policy-mapped
stage list: every stage names the policy action it needs, the tool it
would use and whether it can run offline here. Planning only — this
module never executes an attack step.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class Stage:
    """One planned attack stage."""

    id: str
    title: str
    policy_action: str  # what PolicyEngine.check() will be called with
    tool: str  # tool the stage would use ("" = offline/none)
    offline_capable: bool  # can run in this sandbox right now
    requires_confirmation: bool  # operator token needed at execution
    notes: str = ""

    def as_dict(self) -> dict[str, object]:
        """JSON view."""
        return {
            "id": self.id,
            "title": self.title,
            "policy_action": self.policy_action,
            "tool": self.tool,
            "offline_capable": self.offline_capable,
            "requires_confirmation": self.requires_confirmation,
            "notes": self.notes,
        }


@dataclass(frozen=True)
class AttackPlan:
    """A scope-gated plan of stages for one target."""

    target: str
    firmware: str
    stages: tuple[Stage, ...]
    findings: tuple[str, ...] = ()
    estimated_minutes: int = 0
    risks: tuple[str, ...] = ()
    warnings: list[str] = field(default_factory=list)
    threat_model: dict[str, Any] | None = None  # STRIDE model (Feature 11)

    @property
    def offline_stages(self) -> tuple[Stage, ...]:
        """Stages that can run in this sandbox right now."""
        return tuple(stage for stage in self.stages if stage.offline_capable)

    @property
    def needs_live_actions(self) -> bool:
        """True when the plan cannot be fully executed offline."""
        return any(not stage.offline_capable for stage in self.stages)

    def as_dict(self) -> dict[str, object]:
        """JSON view (report contract)."""
        return {
            "target": self.target,
            "firmware": self.firmware,
            "stages": [stage.as_dict() for stage in self.stages],
            "findings": list(self.findings),
            "estimated_minutes": self.estimated_minutes,
            "risks": list(self.risks),
            "warnings": list(self.warnings),
            "offline_stages": len(self.offline_stages),
            "needs_live_actions": self.needs_live_actions,
            "threat_model": self.threat_model,
        }

    def save(self, path: Path) -> Path:
        """Persist the plan as JSON."""
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.as_dict(), indent=2) + "\n", encoding="utf-8")
        return path


# Base stages every plan carries (policy actions are explicit + auditable).
_BASE: tuple[Stage, ...] = (
    Stage(
        id="scope",
        title="Verify signed scope + policy",
        policy_action="exploitation.plan_scope",
        tool="",
        offline_capable=True,
        requires_confirmation=False,
        notes="fail-closed: unsigned/expired scope aborts the plan",
    ),
    Stage(
        id="static",
        title="Static validation of candidate findings",
        policy_action="local.validate_static",
        tool="firmstrike validate",
        offline_capable=True,
        requires_confirmation=False,
    ),
    Stage(
        id="emulation",
        title="Emulated proof of exploitability",
        policy_action="exploitation.validate_emulation",
        tool="qemu",
        offline_capable=False,
        requires_confirmation=True,
        notes="runs only with QEMU + operator token",
    ),
    Stage(
        id="report",
        title="Signed findings + remediation hand-off",
        policy_action="local.report",
        tool="firmstrike report",
        offline_capable=True,
        requires_confirmation=False,
    ),
)

_KIND_EXTRAS: dict[str, tuple[Stage, ...]] = {
    "secret": (
        Stage(
            id="exfil_detect",
            title="Detect credential reuse across the image",
            policy_action="local.secrets_scan",
            tool="firmstrike scan",
            offline_capable=True,
            requires_confirmation=False,
        ),
    ),
    "exposed_service": (
        Stage(
            id="service_probe",
            title="Probe exposed service banner (lab only)",
            policy_action="network.probe",
            tool="",
            offline_capable=False,
            requires_confirmation=True,
            notes="network action — needs signed scope + confirmation",
        ),
    ),
    "weak_config": (
        Stage(
            id="config_audit",
            title="Audit hardened-config deltas",
            policy_action="local.validate_static",
            tool="firmstrike remediate",
            offline_capable=True,
            requires_confirmation=False,
        ),
    ),
}


def plan_attack(
    target: str,
    firmware: str,
    *,
    findings: list[str] | tuple[str, ...] = (),
    kinds: list[str] | tuple[str, ...] = (),
    threat_model: dict[str, Any] | None = None,
) -> AttackPlan:
    """Build the deterministic stage plan for ``target`` + ``firmware``.

    Always scope-first and offline-capable where possible; warnings carry
    honest caveats (live stages, no findings, etc.).
    """
    stages: list[Stage] = list(_BASE)
    risks: list[str] = []
    warnings: list[str] = []
    for kind in dict.fromkeys(kinds):  # stable, de-duplicated
        for extra in _KIND_EXTRAS.get(kind, ()):
            if all(existing.id != extra.id for existing in stages):
                stages.append(extra)
    if not findings:
        warnings.append("no findings supplied — plan covers baseline stages only")
    if not firmware:
        warnings.append("no firmware path — static stages will be skipped")
    if any(not stage.offline_capable for stage in stages):
        risks.append("live stages require signed scope + operator confirmation")
    # estimate: offline stages ~1 min each, live ~5
    estimate = sum(1 if stage.offline_capable else 5 for stage in stages)
    return AttackPlan(
        target=target,
        firmware=firmware,
        stages=tuple(stages),
        findings=tuple(findings),
        estimated_minutes=estimate,
        risks=tuple(risks),
        warnings=warnings,
        threat_model=threat_model,
    )
