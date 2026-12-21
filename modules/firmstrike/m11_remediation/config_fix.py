"""Config-file remediation patches (M11).

Rewrites known-insecure configuration lines to hardened values and emits
a unified diff the operator can review before applying.
"""

from __future__ import annotations

import difflib
import re
from dataclasses import dataclass
from pathlib import Path

from modules.firmstrike.core.errors import ConfigurationError

# (pattern, replacement, rationale) — applied line-wise, first match wins.
_RULES: tuple[tuple[re.Pattern[str], str, str], ...] = (
    (
        re.compile(r"^(\s*)PermitRootLogin\s+yes\s*$", re.IGNORECASE),
        r"\1PermitRootLogin no",
        "root login over the network disabled (CWE-284)",
    ),
    (
        re.compile(r"^(\s*)PasswordAuthentication\s+yes\s*$", re.IGNORECASE),
        r"\1PasswordAuthentication no",
        "password auth disabled in favour of keys (CWE-521)",
    ),
    (
        re.compile(r"^(\s*)PermitEmptyPasswords\s+yes\s*$", re.IGNORECASE),
        r"\1PermitEmptyPasswords no",
        "empty passwords rejected (CWE-287)",
    ),
    (
        re.compile(r"^(?P<pre>\s*)(?P<cmd>\S*inetd\S*|\S*busybox\S*).*telnetd.*$", re.IGNORECASE),
        r"\g<pre># firmstrike: telnet disabled — \g<cmd> line removed",
        "telnet removed — cleartext protocol (CWE-319)",
    ),
    (
        re.compile(r"^(\s*ftp\s+.*|listen=YES)$", re.IGNORECASE),
        r"\1# firmstrike: plain FTP disabled (CWE-319)",
        "plain FTP flagged for removal (CWE-319)",
    ),
)


@dataclass(frozen=True)
class ConfigFix:
    """One rewritten configuration block + its unified diff."""

    target: str  # logical file name, e.g. "sshd_config"
    before: str
    after: str
    diff: str
    changed_lines: int
    rationale: str

    @property
    def changed(self) -> bool:
        """True when the fix actually rewrites something."""
        return self.changed_lines > 0

    def write(self, out_dir: Path) -> Path:
        """Write the patch (``.patch``) and the fixed file (``.fixed``)."""
        out_dir.mkdir(parents=True, exist_ok=True)
        stem = self.target.replace("/", "_")
        patch_path = out_dir / f"{stem}.patch"
        fixed_path = out_dir / f"{stem}.fixed"
        patch_path.write_text(self.diff, encoding="utf-8")
        fixed_path.write_text(self.after, encoding="utf-8")
        return patch_path


# Secret-bearing lines: replace the value with a vault placeholder.
_SECRET_LINE = re.compile(
    r"^(?P<lead>\s*(?:password|passwd|psk|secret|api[_-]?key|token)\s*[:=]\s*)"
    r"(?P<value>[^\s#]+)(?P<tail>.*)$",
    re.IGNORECASE,
)


def generate_key_rotation(evidence_text: str, *, finding_id: str = "finding") -> ConfigFix:
    """Redact literal secrets from ``evidence_text`` into a rotation fix.

    Raises :class:`ConfigurationError` when no secret-shaped line exists —
    a key-rotation patch must never be an empty no-op.
    """
    before_lines = evidence_text.splitlines()
    after_lines: list[str] = []
    changed = 0
    for line in before_lines:
        match = _SECRET_LINE.match(line)
        if match and match.group("value") not in {"", "<redacted>"}:
            after_lines.append(
                f"{match.group('lead')}<ROTATE_IN_VAULT:{finding_id}>{match.group('tail')}"
            )
            changed += 1
        else:
            after_lines.append(line)
    if changed == 0:
        raise ConfigurationError(
            f"no secret-shaped line found for {finding_id} — refusing an empty rotation fix"
        )
    before = "\n".join(before_lines) + "\n"
    after = "\n".join(after_lines) + "\n"
    diff = "".join(
        difflib.unified_diff(
            before.splitlines(keepends=True),
            after.splitlines(keepends=True),
            fromfile="a/secrets",
            tofile="b/secrets",
        )
    )
    return ConfigFix(
        target="secrets",
        before=before,
        after=after,
        diff=diff,
        changed_lines=changed,
        rationale="literal secrets replaced with vault rotation placeholders",
    )


def generate_config_fix(evidence_text: str, *, target: str = "config") -> ConfigFix:
    """Rewrite known-bad lines in ``evidence_text`` and emit a diff.

    Raises :class:`ConfigurationError` when nothing matches — a generator
    that would produce an empty, misleading patch must refuse instead.
    """
    before_lines = evidence_text.splitlines()
    after_lines: list[str] = []
    changed = 0
    rationale = "no known insecure pattern matched"
    for line in before_lines:
        rewritten = line
        for pattern, replacement, why in _RULES:
            new_line = pattern.sub(replacement, line)
            if new_line != line:
                rewritten = new_line
                changed += 1
                rationale = why
                break
        after_lines.append(rewritten)
    if changed == 0:
        raise ConfigurationError(
            f"no known insecure configuration pattern in {target!r} — refusing to emit an empty fix"
        )
    before = "\n".join(before_lines) + "\n"
    after = "\n".join(after_lines) + "\n"
    diff = "".join(
        difflib.unified_diff(
            before.splitlines(keepends=True),
            after.splitlines(keepends=True),
            fromfile=f"a/{target}",
            tofile=f"b/{target}",
        )
    )
    return ConfigFix(
        target=target,
        before=before,
        after=after,
        diff=diff,
        changed_lines=changed,
        rationale=rationale,
    )
