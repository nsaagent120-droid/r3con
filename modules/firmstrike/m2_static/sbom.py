"""SBOM generation + KEV enrichment (Phase 10, Feature 6).

Builds a CycloneDX-shaped bill of materials from the offline component
inventory and optionally annotates it against a local CISA **Known
Exploited Vulnerabilities** catalog. The KEV catalog is never fetched at
runtime — operators supply the snapshot, and its absence is honest
(``kev: not_loaded``), never an implicit "no known exploited CVEs".
"""

from __future__ import annotations

import datetime as dt
import json
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from modules.firmstrike.core.errors import ConfigurationError
from modules.firmstrike.m2_static.cve_scan import Component, CveRecord

SBOM_SPEC = "1.5"


@dataclass(frozen=True)
class KevCatalog:
    """Loaded CISA KEV snapshot (cve_id -> title)."""

    entries: dict[str, str]
    source: str = ""

    def __contains__(self, cve_id: object) -> bool:
        return str(cve_id).upper() in self.entries

    @property
    def count(self) -> int:
        """Number of catalogued CVEs."""
        return len(self.entries)


def load_kev(path: Path) -> KevCatalog:
    """Load a CISA KEV JSON snapshot (``{"vulnerabilities": [{cveID…}]}``).

    Missing/malformed catalog → typed error: an empty KEV must never be
    mistaken for "nothing is exploited in the wild".
    """
    if not path.is_file():
        raise ConfigurationError(f"KEV catalog not found: {path}")
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ConfigurationError(f"KEV catalog unreadable: {path} ({exc})") from exc
    vulns = payload.get("vulnerabilities") if isinstance(payload, dict) else None
    if not isinstance(vulns, list):
        raise ConfigurationError(f"KEV catalog has no 'vulnerabilities' list: {path}")
    entries: dict[str, str] = {}
    for entry in vulns:
        if isinstance(entry, dict) and entry.get("cveID"):
            entries[str(entry["cveID"]).upper()] = str(entry.get("value", ""))
    if not entries:
        raise ConfigurationError(f"KEV catalog is empty: {path}")
    return KevCatalog(entries=entries, source=str(path))


def build_sbom(
    components: list[Component],
    *,
    firmware: str = "",
    cves: list[CveRecord] | None = None,
    kev: KevCatalog | None = None,
) -> dict[str, Any]:
    """CycloneDX-shaped SBOM from the offline inventory.

    * components only → honest ``inventory: components_only``;
    * ``kev=None`` → ``"kev": "not_loaded"`` (never "no KEVs");
    * loaded KEV → matched CVE ids listed under ``known_exploited``.
    """
    seen: set[tuple[str, str]] = set()
    sbom_components: list[dict[str, Any]] = []
    for component in components:
        key = component.key()
        if key in seen:
            continue
        seen.add(key)
        entry: dict[str, Any] = {
            "type": "application" if component.version else "file",
            "name": component.name,
            "version": component.version or "unknown",
            "source": component.source,
        }
        sbom_components.append(entry)

    known_exploited: list[str] = []
    cve_ids: list[dict[str, str]] = []
    for record in cves or []:
        cve_ids.append(
            {
                "id": record.cve_id,
                "component": record.component,
                "severity": record.severity,
            }
        )
        if kev is not None and record.cve_id in kev:
            known_exploited.append(record.cve_id)

    return {
        "bomFormat": "CycloneDX",
        "specVersion": SBOM_SPEC,
        "version": 1,
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "metadata": {
            "timestamp": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
            "tools": [{"name": "firmstrike", "components": ["offline-inventory"]}],
            "component": {
                "type": "firmware",
                "name": firmware or "unknown-firmware",
            },
            "inventory": "components_only",
        },
        "components": sbom_components,
        "vulnerabilities": cve_ids,
        "kev": ("not_loaded" if kev is None else {"catalog_size": kev.count, "source": kev.source}),
        "known_exploited": known_exploited,
    }


def save_sbom(sbom: dict[str, Any], path: Path) -> Path:
    """Persist the SBOM as JSON."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")
    return path
