"""Static attack-surface inventory (M7) — zero packets, ever.

Scans *extracted firmware text* for service banners, listen ports and
protocol fingerprints (MQTT, Modbus, UPnP/SSDP, Telnet, …). The result
is an honest hint list: nothing here was probed on a network, and any
live follow-up still requires the signed scope + PolicyEngine.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from modules.firmstrike.core.errors import ConfigurationError

# well-known service ports worth flagging when seen in configs/banners
PORT_HINTS: dict[int, str] = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    80: "http",
    443: "https",
    554: "rtsp",
    1900: "ssdp/upnp",
    5353: "mdns",
    1883: "mqtt",
    8883: "mqtts",
    502: "modbus",
    2404: "iec104",
    44818: "ethernet/ip",
    20000: "dnp3",
    7547: "cwmp/tr-069",
    8080: "http-alt",
    8443: "https-alt",
    2323: "telnet-alt",
    6667: "irc",
    3702: "ws-discovery",
}

# protocol fingerprints → keyword triggers (case-insensitive)
PROTOCOL_KEYWORDS: dict[str, tuple[str, ...]] = {
    "mqtt": ("mqtt",),
    "modbus": ("modbus",),
    "zigbee": ("zigbee", "znp"),
    "z-wave": ("z-wave", "zwave"),
    "ble": ("bluetooth le",),
    "upnp": ("upnp", "ssdp"),
    "telnet": ("telnetd",),
    "rtsp": ("rtsp",),
    "iec61850": ("iec61850", "goose"),
    "dnp3": ("dnp3",),
}

_MAX_FILES = 400
_MAX_FILE_BYTES = 256 * 1024


def _iter_texts(firmware: Path) -> list[tuple[str, str]]:
    from modules.firmstrike.m2_static import extract

    work = firmware.parent / "surface-work"
    extract.extract(firmware, work)
    texts: list[tuple[str, str]] = []
    for path in sorted(work.rglob("*"), key=lambda p: len(str(p))):
        if len(texts) >= _MAX_FILES:
            break
        if not path.is_file():
            continue
        try:
            raw = path.read_bytes()[:_MAX_FILE_BYTES]
        except OSError:
            continue
        if b"\x00" in raw[:4096]:
            continue
        texts.append((str(path.relative_to(work)), raw.decode("utf-8", errors="replace")))
    return texts


def collect_surface(firmware: Path) -> dict[str, Any]:
    """Static service/protocol hints from firmware content (no traffic)."""
    if not firmware.is_file():
        raise ConfigurationError(f"firmware not found: {firmware}")
    texts = _iter_texts(firmware)
    services: dict[tuple[str, int], dict[str, Any]] = {}
    protocols: dict[str, dict[str, Any]] = {}
    for name, text in texts:
        lowered = text.lower()
        for port, service in PORT_HINTS.items():
            if re.search(rf"(?<!\d):{port}(?!\d)", text) or re.search(
                rf"port[\s=]+{port}(?!\d)", lowered
            ):
                entry = services.setdefault(
                    (service, port), {"service": service, "port": port, "evidence": []}
                )
                if len(entry["evidence"]) < 5:
                    entry["evidence"].append(name)
        for protocol, keywords in PROTOCOL_KEYWORDS.items():
            hits = sum(lowered.count(keyword) for keyword in keywords)
            if hits:
                entry = protocols.setdefault(
                    protocol, {"protocol": protocol, "mentions": 0, "evidence": []}
                )
                entry["mentions"] += hits
                if len(entry["evidence"]) < 5:
                    entry["evidence"].append(name)
    return {
        "version": 1,
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "firmware": str(firmware),
        "files_scanned": len(texts),
        "services": sorted(services.values(), key=lambda e: e["port"]),
        "protocols": sorted(protocols.values(), key=lambda e: e["protocol"]),
        "packets_sent": 0,
        "note": (
            "static hints only — zero packets sent; any live probe needs "
            "the signed scope + PolicyEngine approval"
        ),
    }


def save_surface(surface: dict[str, Any], out_path: Path) -> Path:
    import json

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(surface, indent=2) + "\n", encoding="utf-8")
    return out_path
