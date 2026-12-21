"""Policy-gated finding validator (M10, Phase 5).

Three validation modes:

- ``static`` — deterministic local evidence checks (never networked);
- ``emulation`` — run a probe inside an emulator (QEMU etc.); requires
  the tool *and* an ALLOW decision for the ``exploitation`` policy family;
- ``material`` — hardware/lab confirmation (M1 hardware, flash reads).

Every mode is **policy-gated** first (`PolicyEngine.check`), audited, and
bounded by a :class:`KillSwitch`. Missing tools yield ``skipped`` with an
honest note — a verdict is only ``confirmed`` when evidence proves it.
"""

from __future__ import annotations

import datetime as dt
import shutil
from dataclasses import dataclass, field
from pathlib import Path

from modules.firmstrike.core.audit import AuditLogger
from modules.firmstrike.core.errors import (
    PolicyDeniedError,
    SignatureError,
    ToolNotFoundError,
)
from modules.firmstrike.core.policy import Decision, PolicyEngine
from modules.firmstrike.m10_validation.kill_switch import KillSwitch

MODES = ("static", "emulation", "material")

# which policy family gates each mode
_MODE_FAMILY = {
    "static": "local.validate_static",
    "emulation": "exploitation.validate_emulation",
    "material": "hardware.validate_material",
}


@dataclass
class ValidationReport:
    """Verdict for one finding validation run."""

    finding_id: str
    mode: str
    verdict: str  # "confirmed" | "refuted" | "inconclusive" | "skipped"
    reasons: list[str] = field(default_factory=list)
    tool_notes: list[str] = field(default_factory=list)
    evidence_path: str = ""
    watermarked_poc: str = ""
    generated_at: str = field(
        default_factory=lambda: dt.datetime.now(dt.UTC).isoformat(timespec="seconds")
    )

    @property
    def confirmed(self) -> bool:
        """True only for an evidence-backed confirmation."""
        return self.verdict == "confirmed"

    def as_dict(self) -> dict[str, object]:
        """JSON-friendly view."""
        return {
            "finding_id": self.finding_id,
            "mode": self.mode,
            "verdict": self.verdict,
            "reasons": list(self.reasons),
            "tool_notes": list(self.tool_notes),
            "evidence_path": self.evidence_path,
            "watermarked_poc": self.watermarked_poc,
            "generated_at": self.generated_at,
        }


def _policy_gate(policy: PolicyEngine, mode: str, target: str, *, confirmed: bool) -> None:
    """Raise PolicyDeniedError unless the mode's family allows ``target``.

    ``REQUIRE_CONFIRMATION`` passes only when the caller already obtained
    the operator token (CLI checks it before invoking the validator).
    """
    action = _MODE_FAMILY[mode]
    result = policy.check(action, target)
    if result.decision is Decision.ALLOW:
        return
    if result.decision is Decision.REQUIRE_CONFIRMATION and confirmed:
        return
    raise PolicyDeniedError(action, target, f"{result.decision.value}: {result.reason}")


def _validate_static(
    finding_id: str, evidence: Path | None, switch: KillSwitch
) -> ValidationReport:
    """Deterministic local evidence check (no tools, no network)."""
    report = ValidationReport(finding_id=finding_id, mode="static", verdict="inconclusive")
    if evidence is None or not evidence.is_file():
        report.reasons.append("no local evidence file supplied")
        return report
    report.evidence_path = str(evidence)
    switch.tick("static-read")
    try:
        data = evidence.read_bytes()[:8_000_000]
    except OSError as exc:
        report.reasons.append(f"evidence unreadable: {exc}")
        return report

    markers: list[tuple[bytes, str]] = [
        (b"password", "credential material present in evidence"),
        (b"psk=", "WPA PSK assignment present"),
        (b"PermitRootLogin yes", "root SSH login permitted"),
        (b"telnetd", "telnet service reference present"),
        (b"\x7fELF", "ELF binary present in evidence"),
    ]
    hits = [text for needle, text in markers if needle in data]
    if hits:
        report.verdict = "confirmed"
        report.reasons.extend(hits)
    else:
        report.reasons.append("evidence contains none of the static markers")
    return report


def _validate_emulation(
    finding_id: str, evidence: Path | None, switch: KillSwitch
) -> ValidationReport:
    """Emulation-backed validation — honest skip without QEMU/tooling."""
    report = ValidationReport(finding_id=finding_id, mode="emulation", verdict="skipped")
    qemu = shutil.which("qemu-system-arm") or shutil.which("qemu-arm-static")
    if qemu is None:
        report.tool_notes.append("tool unavailable: qemu not installed — emulation skipped")
        report.reasons.append("no emulator available (never faked)")
        return report
    # Tool present: still refuse to claim a verdict without an operator
    # script — an emulator alone proves nothing.
    report.tool_notes.append(f"emulator present: {qemu}")
    report.reasons.append(
        "emulation run requires an operator-supplied harness (not part of automated validation)"
    )
    switch.tick("emulation")
    return report


def _validate_material(
    finding_id: str, evidence: Path | None, switch: KillSwitch
) -> ValidationReport:
    """Hardware/lab validation — honest absence of lab tools."""
    report = ValidationReport(finding_id=finding_id, mode="material", verdict="skipped")
    flashrom = shutil.which("flashrom")
    if flashrom is None:
        report.tool_notes.append(
            "tool unavailable: flashrom not installed — material check skipped"
        )
    else:
        report.tool_notes.append(f"flashrom present: {flashrom}")
        report.reasons.append(
            "material validation requires the physical target + operator presence"
        )
    if evidence is not None and evidence.is_file():
        report.evidence_path = str(evidence)
        report.reasons.append("prior lab capture referenced (not re-verified here)")
    switch.tick("material")
    return report


_MODES_IMPL = {
    "static": _validate_static,
    "emulation": _validate_emulation,
    "material": _validate_material,
}


def validate_finding(
    finding_id: str,
    *,
    mode: str = "static",
    evidence: Path | None = None,
    policy: PolicyEngine | None = None,
    audit: AuditLogger | None = None,
    switch: KillSwitch | None = None,
    target: str | None = None,
    confirmed: bool = False,
) -> ValidationReport:
    """Validate one finding under policy + kill switch + audit.

    ``target`` is what the policy scope is checked against (defaults to
    the evidence path, else the finding id); ``confirmed=True`` records
    that the operator already supplied the confirmation token.

    Raises :class:`ValueError` for unknown modes,
    :class:`PolicyDeniedError` on refusal and :class:`KillSwitchError`
    when the deadline/switch has tripped — validation never runs outside
    an ALLOW decision and never past the kill switch.
    """
    if mode not in MODES:
        raise ValueError(f"unknown validation mode {mode!r} (known: {', '.join(MODES)})")
    engine = policy or PolicyEngine.default()
    switch = switch or KillSwitch()
    switch.tick("start")  # a pre-tripped switch stops everything
    gate_target = target or (str(evidence) if evidence is not None else finding_id)
    _policy_gate(engine, mode, gate_target, confirmed=confirmed)

    report = _MODES_IMPL[mode](finding_id, evidence, switch)

    # audit the validation (signed when GPG present; honest note otherwise)
    try:
        logger = audit or AuditLogger.default()
        logger.log(
            "local.validate",
            f"{finding_id}:{mode}",
            "ALLOW",
            f"verdict={report.verdict}",
        )
    except (ToolNotFoundError, SignatureError) as exc:
        report.tool_notes.append(f"audit entry skipped (GPG unavailable): {exc}")
    except Exception as exc:  # audit must not lose the verdict — note it
        report.tool_notes.append(f"audit entry skipped: {exc}")
    return report


def validate_with_poc(
    finding_id: str,
    category: str,
    *,
    mode: str = "static",
    evidence: Path | None = None,
    policy: PolicyEngine | None = None,
    out_dir: Path | None = None,
    switch: KillSwitch | None = None,
    target: str | None = None,
    confirmed: bool = False,
) -> ValidationReport:
    """Generate the watermarked PoC scaffold, then validate.

    The scaffold is written only after the policy gate passes; its
    watermark is recorded in the report for later regression checks.
    """
    from modules.firmstrike.m10_validation.poc_templates import (
        build_template,
        verify_watermark,
    )

    report = validate_finding(
        finding_id,
        mode=mode,
        evidence=evidence,
        policy=policy,
        switch=switch,
        target=target,
        confirmed=confirmed,
    )
    template = build_template(category, finding_id)
    if out_dir is not None:
        path = template.write(out_dir)
        report.watermarked_poc = str(path)
    else:
        report.watermarked_poc = template.filename
    if not verify_watermark(template.content, finding_id):
        report.verdict = "inconclusive"
        report.reasons.append("watermark verification failed")
    return report
