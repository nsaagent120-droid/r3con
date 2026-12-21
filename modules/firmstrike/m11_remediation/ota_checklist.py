"""Signed-OTA update checklist generator (M11).

Produces the operational checklist for shipping a fixed component via
signed over-the-air update — signing, anti-rollback, atomicity and
recovery — parameterised by the affected components.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from modules.firmstrike.core.errors import ConfigurationError

_BASE_STEPS = (
    "Rotate the OTA signing key if there is any doubt about its custody.",
    "Sign the fixed image; verify the signature on-device before flashing.",
    "Bump the anti-rollback counter so older, vulnerable builds cannot return.",
    "Ship A/B or staged update: keep the previous slot bootable.",
    "Verify the update end-to-end (hash + signature + version monotonicity).",
    "Define the failure path: auto-revert if health checks fail.",
    "Publish the advisory/CVE reference with the fixed version.",
)


@dataclass(frozen=True)
class OtaChecklist:
    """A signed-OTA checklist for one finding."""

    finding_id: str
    components: tuple[str, ...]

    @property
    def document(self) -> str:
        """Markdown checklist (always the same honest core + components)."""
        lines = [
            f"# Signed OTA update checklist — {self.finding_id}",
            "",
            "Affected components: "
            + (", ".join(self.components) if self.components else "unspecified"),
            "",
        ]
        for step in _BASE_STEPS:
            lines.append(f"- [ ] {step}")
        lines += [
            "",
            "Rollback: keep the previous signed image + its rollback plan "
            f"(`remediation/{self.finding_id}/rollback.json`) until verified.",
            "",
        ]
        return "\n".join(lines)

    def write(self, out_dir: Path) -> Path:
        """Write the checklist; returns its path."""
        out_dir.mkdir(parents=True, exist_ok=True)
        path = out_dir / f"ota-checklist-{self.finding_id}.md"
        path.write_text(self.document, encoding="utf-8")
        return path


def build_checklist(finding_id: str, components: list[str] | tuple[str, ...] = ()) -> OtaChecklist:
    """Build the OTA checklist; refuses empty finding ids (fail-closed)."""
    if not finding_id.strip():
        raise ConfigurationError("ota checklist requires a finding id")
    return OtaChecklist(finding_id=finding_id, components=tuple(components))
