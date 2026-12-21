"""Two-person rule for hardware flash writes (Feature 8).

Any *flash write* (writing firmware to physical hardware) must be
approved by **two distinct operator identities** before the tool will
consider the operation authorised. Approvals are recorded per
operation+target digest in ``$FIRMSTRIKE_HOME/approvals/<sha>.json``
and checked fail-closed:

* missing / corrupt / wrong-version record → blocked;
* fewer than 2 *distinct* approver ids → blocked (a duplicate id never
  counts twice);
* optional policy allowlist (``two_person_rule.approvers``) restricts
  who may approve at all.

The gate is intentionally independent of network scope: even an
in-scope device needs two people to flash it.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from modules.firmstrike.core.errors import ConfigurationError
from modules.firmstrike.core.paths import firmstrike_home

_MAX_APPROVERS = 8
_ID_RE = re.compile(r"^[A-Za-z0-9._@+-]{2,64}$")


@dataclass(frozen=True)
class ApprovalRecord:
    """Who approved flashing this exact target, and when."""

    operation: str
    target_sha256: str
    approvers: list[dict[str, str]] = field(default_factory=list)

    @property
    def distinct_ids(self) -> list[str]:
        seen: list[str] = []
        for entry in self.approvers:
            ident = str(entry.get("id", ""))
            if ident and ident not in seen:
                seen.append(ident)
        return seen


def target_digest(target: Path | str) -> str:
    """sha256 of a file target, or of the literal string (e.g. 'mtd0')."""
    path = Path(target)
    if path.is_file():
        return hashlib.sha256(path.read_bytes()).hexdigest()
    return hashlib.sha256(str(target).encode("utf-8")).hexdigest()


def _record_path(operation: str, target_sha256: str) -> Path:
    safe_op = re.sub(r"[^a-z0-9]+", "-", operation.lower()).strip("-") or "op"
    digest = re.sub(r"[^0-9a-fA-F]", "", target_sha256)[:64]
    return firmstrike_home() / "approvals" / f"{safe_op}-{digest}.json"


def load_record(operation: str, target_sha256: str) -> ApprovalRecord | None:
    """Load an approval record; ``None`` when absent, corrupt handling below."""
    path = _record_path(operation, target_sha256)
    if not path.is_file():
        return None
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ConfigurationError(f"approval record unreadable: {exc}") from exc
    if not isinstance(payload, dict) or payload.get("version") != 1:
        raise ConfigurationError("approval record has unsupported version")
    if payload.get("operation") != operation or payload.get("target") != target_sha256:
        raise ConfigurationError("approval record does not match operation/target")
    approvers = payload.get("approvers")
    if not isinstance(approvers, list):
        raise ConfigurationError("approval record approvers is not a list")
    return ApprovalRecord(operation=operation, target_sha256=target_sha256, approvers=approvers)


def record_approval(
    operation: str,
    target: Path | str,
    approver: str,
    *,
    allowed_approvers: list[str] | None = None,
) -> ApprovalRecord:
    """Append one approver's sign-off; raises on duplicates or bad ids."""
    if not operation.strip():
        raise ConfigurationError("approval operation must be non-empty")
    ident = approver.strip()
    if not _ID_RE.match(ident):
        raise ConfigurationError("approver id must be 2-64 chars of [A-Za-z0-9._@+-]")
    if allowed_approvers is not None and ident not in allowed_approvers:
        raise ConfigurationError(
            f"approver {ident!r} is not in the policy two_person_rule.approvers allowlist"
        )
    sha = target_digest(target)
    record = load_record(operation, sha) or ApprovalRecord(operation=operation, target_sha256=sha)
    if ident in record.distinct_ids:
        raise ConfigurationError(
            f"approver {ident!r} already signed this {operation} — a second "
            "DISTINCT approver is required"
        )
    if len(record.approvers) >= _MAX_APPROVERS:
        raise ConfigurationError("approval record is full")
    updated = ApprovalRecord(
        operation=operation,
        target_sha256=sha,
        approvers=[
            *record.approvers,
            {"id": ident, "at": datetime.now(UTC).isoformat(timespec="seconds")},
        ],
    )
    path = _record_path(operation, sha)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "version": 1,
        "operation": operation,
        "target": sha,
        "approvers": updated.approvers,
        "created_at": datetime.now(UTC).isoformat(timespec="seconds"),
    }
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return updated


def check_two_persons(operation: str, target: Path | str, *, required: int = 2) -> tuple[bool, str]:
    """Gate check: (satisfied, human reason). Fail-closed on any doubt."""
    sha = target_digest(target)
    try:
        record = load_record(operation, sha)
    except ConfigurationError as exc:
        return False, f"approval record invalid — flash blocked ({exc})"
    if record is None:
        return (
            False,
            f"no approvals recorded for {operation} of {sha[:12]}… — "
            f"0/{required} distinct approvers",
        )
    ids = record.distinct_ids
    if len(ids) < required:
        return (
            False,
            f"{len(ids)}/{required} distinct approvers for {operation} "
            f"({', '.join(ids) or 'none'}) — flash blocked",
        )
    return True, f"{len(ids)}/{required} distinct approvers: {', '.join(ids)}"


def required_from_policy(policy_areas: dict[str, object]) -> tuple[int, list[str] | None]:
    """Read ``two_person_rule`` from the loaded policy (fail-closed sane)."""
    area = policy_areas.get("two_person_rule")
    if area is None:
        return 2, None
    if not isinstance(area, dict):
        raise ConfigurationError("policy two_person_rule must be a mapping")
    required = area.get("required", 2)
    if not isinstance(required, int) or required < 2:
        raise ConfigurationError("policy two_person_rule.required must be >= 2")
    approvers = area.get("approvers")
    if approvers is None:
        return required, None
    if not isinstance(approvers, list) or not all(isinstance(item, str) for item in approvers):
        raise ConfigurationError("policy two_person_rule.approvers must be a list of strings")
    return required, approvers
