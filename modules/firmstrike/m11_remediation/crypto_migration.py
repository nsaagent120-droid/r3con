"""Crypto-migration plan generator (M11).

Produces a concrete, reviewable migration plan for known-weak
primitives: target algorithms, file-level steps and verification
commands. The plan is written as Markdown next to the report.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from modules.firmstrike.core.errors import ConfigurationError

# primitive -> (replacement, guidance)
_MIGRATIONS: dict[str, tuple[str, str]] = {
    "md5": ("SHA-256", "HMAC-SHA-256 for integrity; SHA-256 for fingerprints"),
    "sha1": ("SHA-256", "SHA-256 (or SHA-3 for domain separation)"),
    "des": ("AES-256-CBC", "AES-256 with random IV + HMAC (encrypt-then-MAC)"),
    "3des": ("AES-256-CBC", "AES-256 with random IV + HMAC"),
    "rc4": ("ChaCha20-Poly1305", "AEAD — never a bare stream cipher"),
    "ecb": ("AES-256-CBC", "AES-256-CBC/GCM with random IV — ECB leaks structure"),
}


@dataclass(frozen=True)
class CryptoMigration:
    """A crypto-migration plan for one finding."""

    finding_id: str
    primitives: dict[str, str]  # weak -> replacement
    steps: tuple[str, ...]

    @property
    def document(self) -> str:
        """Markdown plan (honest, operator-reviewable)."""
        lines = [
            f"# Crypto migration plan — {self.finding_id}",
            "",
            "| Weak primitive | Replacement | Guidance |",
            "| --- | --- | --- |",
        ]
        for weak, strong in sorted(self.primitives.items()):
            guidance = _MIGRATIONS.get(weak, ("modern AEAD", "review manually"))[1]
            lines.append(f"| `{weak}` | **{strong}** | {guidance} |")
        lines += ["", "## Steps", ""]
        lines += [f"{i}. {step}" for i, step in enumerate(self.steps, 1)]
        lines += [
            "",
            "## Verification",
            "",
            "1. Re-run `firmstrike validate --finding "
            + self.finding_id
            + " --method static` against the rebuilt image.",
            "2. Confirm `firmstrike crypto scan` reports no weak primitives.",
            "3. Keep the rollback plan (backup + hash) until the fleet stabilises.",
            "",
        ]
        return "\n".join(lines)

    def write(self, out_dir: Path) -> Path:
        """Write the Markdown plan; returns its path."""
        out_dir.mkdir(parents=True, exist_ok=True)
        path = out_dir / f"crypto-migration-{self.finding_id}.md"
        path.write_text(self.document, encoding="utf-8")
        return path


def build_migration_plan(finding_id: str, text: str) -> CryptoMigration:
    """Detect weak primitives in ``text`` and build the plan.

    Raises :class:`ConfigurationError` when no known weak primitive is
    present (never emit an empty migration plan).
    """
    lowered = text.lower()
    found: dict[str, str] = {}
    for weak, (strong, _guidance) in _MIGRATIONS.items():
        # word-ish match so "des" does not hit "design"
        if re.search(rf"(?<![a-z0-9]){re.escape(weak)}(?![a-z0-9])", lowered):
            found[weak] = strong
    if not found:
        raise ConfigurationError(
            f"no known weak primitive found for {finding_id} — refusing an empty plan"
        )
    steps = tuple(
        f"Replace every `{weak}` usage with `{strong}` (file-level audit via "
        f"`firmstrike crypto scan`)."
        for weak, strong in sorted(found.items())
    )
    steps += (
        "Re-encrypt stored data/keys under the new algorithm (test vectors first).",
        "Ship behind a versioned config flag with a rollback point.",
    )
    return CryptoMigration(finding_id=finding_id, primitives=found, steps=steps)
