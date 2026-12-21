"""Firmware-derived ``authorized.yaml`` **proposal** (Feature 9).

Scanning firmware can surface the identifiers that *probably* belong in
the signed scope: hostnames, domains, IPs. This module turns those into
a *proposal* file for human review — it **never** writes or modifies
``authorized.yaml`` itself, and the proposal carries a loud header: it
is inert until a human reviews it and signs it with GPG.

Extraction is offline and bounded (file count and size caps) and
heuristic: FQDNs are matched against a conservative TLD allowlist to
avoid version strings and file extensions.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from modules.firmstrike.core.errors import ConfigurationError

_MAX_FILES = 400
_MAX_FILE_BYTES = 256 * 1024
_MAX_DOMAINS = 100
_MAX_IPS = 100
_MAX_HOSTS = 50

# conservative TLD allowlist: real infrastructure TLDs + common internal ones
_TLDS = (
    "com|net|org|io|dev|app|cloud|tv|co|info|biz|ai|xyz|online|site|tech|"
    "network|store|me|life|work|sys|lab|local|lan|internal|home|corp|intranet"
)
_FQDN_RE = re.compile(
    rf"(?<![\w.-])([a-z0-9]([a-z0-9_-]{{0,61}}[a-z0-9])?\.)+({_TLDS})(?![\w.-])",
    re.IGNORECASE,
)
_IPV4_RE = re.compile(r"(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\d.])")


def _valid_ipv4(match: re.Match[str]) -> str | None:
    octets = [int(g) for g in match.groups()]
    if any(octet > 255 for octet in octets):
        return None
    first = octets[0]
    # never propose loopback / this-network / broadcast / multicast
    if first in {0, 127} or first >= 224:
        return None
    if octets == [255, 255, 255, 255]:
        return None
    return ".".join(str(o) for o in octets)


@dataclass
class ScopeProposal:
    """Candidate scope entries — inert until reviewed + signed."""

    firmware: str
    domains: list[str] = field(default_factory=list)
    ips: list[str] = field(default_factory=list)
    hosts: list[str] = field(default_factory=list)
    scanned_files: int = 0
    generated_at: str = ""

    def to_yaml(self) -> str:
        lines = [
            "# FIRMSTRIKE — proposed scope (NOT ACTIVE, NOT SIGNED)",
            "# ------------------------------------------------------",
            "# Auto-derived from firmware content by 'firmstrike propose-scope'.",
            "# REVIEW every entry, delete false positives, then:",
            "#   1. mv authorized.proposed.yaml authorized.yaml",
            "#   2. gpg --detach-sign --armor authorized.yaml",
            "# Until step 2 this file has NO authority — PolicyEngine",
            "# only ever reads the signed authorized.yaml.",
            "#",
            f"# generated_at: {self.generated_at}",
            f"# firmware: {self.firmware}",
            "# reviewed_required: true",
            "",
            "version: 1",
            "",
            'signed_by: "REPLACE_AFTER_REVIEW <reviewer@example.org>"',
            'gpg_fingerprint: "REPLACE_WITH_SIGNING_KEY_FINGERPRINT"',
            'expires: "REPLACE_WITH_EXPIRATION_ISO8601"',
            "",
            "targets:",
            "  devices:",
        ]
        if self.hosts:
            for host in self.hosts:
                lines.append(f'    - id: {host}\n      notes: "auto-proposed — review"')
        else:
            lines.append("    []")
        lines.append("  ips:")
        if self.ips:
            lines.extend(f"    - {ip}/32" for ip in self.ips)
        else:
            lines.append("    []")
        lines.append("  domains:")
        if self.domains:
            lines.extend(f"    - {domain}" for domain in self.domains)
        else:
            lines.append("    []")
        lines += [
            "  radio: []",
            "  cloud_buckets: []",
            "",
            "rate_limits:",
            "  requests_per_minute: 60",
            "  max_concurrent: 4",
            "",
        ]
        return "\n".join(lines)


def _iter_candidate_texts(firmware: Path) -> list[tuple[Path, str]]:
    """Extract the firmware (pipeline) and return bounded ``(path, text)``."""
    from modules.firmstrike.m2_static import extract

    work = firmware.parent / "propose-work"
    extract.extract(firmware, work)
    texts: list[tuple[Path, str]] = []
    files = sorted(
        (p for p in work.rglob("*") if p.is_file()),
        key=lambda p: len(str(p)),
    )
    for path in files:
        if len(texts) >= _MAX_FILES:
            break
        try:
            raw = path.read_bytes()[:_MAX_FILE_BYTES]
        except OSError:
            continue
        if b"\x00" in raw[:4096]:  # binary-ish: skip
            continue
        texts.append((path, raw.decode("utf-8", errors="replace")))
    return texts


def propose_scope(firmware: Path, *, max_domains: int = _MAX_DOMAINS) -> ScopeProposal:
    """Derive candidate scope entries from ``firmware`` (offline, bounded)."""
    if not firmware.is_file():
        raise ConfigurationError(f"firmware not found: {firmware}")
    proposal = ScopeProposal(
        firmware=str(firmware),
        generated_at=datetime.now(UTC).isoformat(timespec="seconds"),
    )
    domains: set[str] = set()
    ips: set[str] = set()
    hosts: set[str] = set()
    hostname_path = None
    for path, text in _iter_candidate_texts(firmware):
        proposal.scanned_files += 1
        for match in _FQDN_RE.finditer(text):
            domain = match.group(0).lower().rstrip(".")
            if domain.count(".") >= 1 and len(domain) <= 253:
                domains.add(domain)
        for match in _IPV4_RE.finditer(text):
            ip = _valid_ipv4(match)
            if ip:
                ips.add(ip)
        # hostname: classic etc/hostname file or HOSTNAME= assignments
        name: str | None = None
        if path.name == "hostname":
            first = text.splitlines()[0].strip() if text.splitlines() else ""
            if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,62}", first):
                name = first
        elif "HOSTNAME=" in text:
            for line in text.splitlines():
                if line.startswith("HOSTNAME="):
                    candidate = line.split("=", 1)[1].strip().strip('"')
                    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,62}", candidate):
                        name = candidate
                        break
        if name:
            hosts.add(name)
            hostname_path = name
    proposal.domains = sorted(domains)[:max_domains]
    proposal.ips = sorted(ips)[:_MAX_IPS]
    proposal.hosts = sorted(hosts)[:_MAX_HOSTS]
    _ = hostname_path
    return proposal


def save_proposal(proposal: ScopeProposal, out_path: Path) -> Path:
    """Write the proposal file; refuses to overwrite the LIVE scope file."""
    if out_path.name == "authorized.yaml":
        raise ConfigurationError(
            "refusing to write the live authorized.yaml — proposals go to a "
            "separate file (e.g. authorized.proposed.yaml) for review"
        )
    out_path.write_text(proposal.to_yaml(), encoding="utf-8")
    return out_path
