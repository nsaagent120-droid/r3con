"""Network endpoint extraction from strings/text (M3, Phase 3).

Deterministic regex extraction of URLs, host:port pairs and IPv4
addresses with optional ports — used to feed the attack-scope gate: an
endpoint found in firmware must still pass ``PolicyEngine`` before any
network action is ever attempted.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

_URL = re.compile(rb"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,}")
_HOSTPORT = re.compile(rb"\b((?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}|localhost):(\d{1,5})\b")
_IPV4 = re.compile(rb"\b((?:\d{1,3}\.){3}\d{1,3})(?::(\d{1,5}))?\b")

_MAX_STRING = 4096


@dataclass
class Endpoint:
    """One network endpoint observed in the firmware."""

    kind: str  # "url" | "host" | "ip"
    value: str
    port: int | None = None
    source: str = ""

    def as_dict(self) -> dict[str, object]:
        """JSON-friendly view."""
        return {
            "kind": self.kind,
            "value": self.value,
            "port": self.port,
            "source": self.source,
        }


@dataclass
class EndpointReport:
    """Endpoints found in one source (deduplicated, stable order)."""

    source: str
    endpoints: list[Endpoint] = field(default_factory=list)

    def as_dict(self) -> dict[str, object]:
        """JSON-friendly view."""
        return {"source": self.source, "endpoints": [e.as_dict() for e in self.endpoints]}


def _valid_ipv4(text: str) -> bool:
    """Reject out-of-range octets (regex alone would accept 999.1.1.1)."""
    parts = text.split(".")
    if len(parts) != 4:
        return False
    return all(part.isdigit() and 0 <= int(part) <= 255 for part in parts)


def scan_bytes(data: bytes, source: str) -> EndpointReport:
    """Extract endpoints from raw bytes (latin-1 safe)."""
    report = EndpointReport(source=source)
    seen: set[tuple[str, str, int | None]] = set()

    def add(kind: str, value: str, port: int | None) -> None:
        key = (kind, value, port)
        if key in seen:
            return
        seen.add(key)
        report.endpoints.append(Endpoint(kind=kind, value=value, port=port, source=source))

    for match in _URL.finditer(data):
        url = match.group(0).decode("latin-1")[:_MAX_STRING]
        add("url", url, None)

    for match in _HOSTPORT.finditer(data):
        host = match.group(1).decode("latin-1", errors="replace")
        port = int(match.group(2))
        if _valid_ipv4(host):
            continue  # IPv4 handled by the ip rule (keeps one entry per host)
        if 0 < port <= 65535:
            add("host", host, port)

    for match in _IPV4.finditer(data):
        ip = match.group(1).decode("ascii", errors="replace")
        if not _valid_ipv4(ip):
            continue
        ip_port = int(match.group(2)) if match.group(2) else None
        add("ip", ip, ip_port)

    return report


def scan_tree(root: Path, *, max_files: int = 300) -> EndpointReport:
    """Extract endpoints from every text-ish file under ``root``."""
    merged = EndpointReport(source=str(root))
    seen: set[tuple[str, str, int | None]] = set()
    count = 0
    for path in sorted(root.rglob("*")):
        if not path.is_file() or count >= max_files:
            continue
        count += 1
        try:
            data = path.read_bytes()[:1_000_000]
        except OSError:
            continue
        for endpoint in scan_bytes(data, str(path)).endpoints:
            key = (endpoint.kind, endpoint.value, endpoint.port)
            if key in seen:
                continue
            seen.add(key)
            merged.endpoints.append(endpoint)
    return merged
