"""Threat Intelligence Feed v8.2.0
Feed de threat intelligence temps réel.

Sources :
- MISP (Malware Information Sharing Platform)
- VirusTotal API
- Feed locaux (YARA, IOC)
- MITRE ATT&CK
"""
from __future__ import annotations

import json
import hashlib
import time
from pathlib import Path
from typing import Any, Dict, List, Optional
from dataclasses import dataclass, field
from enum import Enum


class IOCType(Enum):
    IP = "ip"
    DOMAIN = "domain"
    URL = "url"
    FILE_HASH = "file_hash"
    EMAIL = "email"
    CVE = "cve"
    YARA = "yara"


class ThreatLevel(Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class IOC:
    """Indicator of Compromise."""
    value: str
    ioc_type: IOCType
    threat_level: ThreatLevel
    source: str
    first_seen: str
    last_seen: str
    description: str = ""
    tags: List[str] = field(default_factory=list)


@dataclass
class ThreatIntelResult:
    """Résultat d'une recherche de threat intel."""
    query: str
    ioc_type: IOCType
    found: bool
    iocs: List[IOC] = field(default_factory=list)
    sources: List[str] = field(default_factory=list)
    timestamp: str = ""


class ThreatIntelFeed:
    """Feed de threat intelligence."""

    def __init__(self, cache_dir: Optional[str] = None, api_keys: Optional[Dict] = None):
        if cache_dir:
            self.cache_dir = Path(cache_dir)
        else:
            self.cache_dir = Path(__file__).resolve().parent / "cache"
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.api_keys = api_keys or {}
        self._local_iocs: Dict[str, List[IOC]] = {}
        self._load_local_feeds()

    def _load_local_feeds(self) -> None:
        """Charge les feeds IOC locaux."""
        ioc_file = self.cache_dir / "iocs.json"
        if ioc_file.is_file():
            try:
                data = json.loads(ioc_file.read_text(encoding="utf-8"))
                for item in data:
                    ioc = IOC(
                        value=item["value"],
                        ioc_type=IOCType(item["type"]),
                        threat_level=ThreatLevel(item["level"]),
                        source=item.get("source", "local"),
                        first_seen=item.get("first_seen", ""),
                        last_seen=item.get("last_seen", ""),
                        description=item.get("description", ""),
                        tags=item.get("tags", []),
                    )
                    self._local_iocs.setdefault(ioc.ioc_type.value, []).append(ioc)
            except (json.JSONDecodeError, KeyError, OSError):
                pass

    def search(self, query: str) -> ThreatIntelResult:
        """Recherche un IOC dans tous les feeds."""
        ioc_type = self._classify_ioc(query)

        # Recherche locale
        local_results = self._search_local(query, ioc_type)

        # Recherche VirusTotal (si clé API)
        vt_results = []
        if "virustotal" in self.api_keys:
            vt_results = self._search_virustotal(query, ioc_type)

        # Recherche MISP (si configuré)
        misp_results = []
        if "misp" in self.api_keys:
            misp_results = self._search_misp(query, ioc_type)

        # Combine les résultats
        all_iocs = local_results + vt_results + misp_results
        sources = list(set(ioc.source for ioc in all_iocs))

        return ThreatIntelResult(
            query=query,
            ioc_type=ioc_type,
            found=len(all_iocs) > 0,
            iocs=all_iocs,
            sources=sources,
            timestamp=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        )

    def _classify_ioc(self, query: str) -> IOCType:
        """Classifie le type d'IOC."""
        import re

        # IP address
        if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', query):
            return IOCType.IP

        # Domain
        if re.match(r'^[a-zA-Z0-9][-a-zA-Z0-9]*\.[a-zA-Z]{2,}$', query):
            return IOCType.DOMAIN

        # URL
        if query.startswith(("http://", "https://", "ftp://")):
            return IOCType.URL

        # File hash (MD5, SHA1, SHA256)
        if re.match(r'^[a-fA-F0-9]{32}$', query) or \
           re.match(r'^[a-fA-F0-9]{40}$', query) or \
           re.match(r'^[a-fA-F0-9]{64}$', query):
            return IOCType.FILE_HASH

        # Email
        if re.match(r'^[^@]+@[^@]+\.[^@]+$', query):
            return IOCType.EMAIL

        # CVE
        if re.match(r'^CVE-\d{4}-\d+$', query, re.IGNORECASE):
            return IOCType.CVE

        return IOCType.FILE_HASH

    def _search_local(self, query: str, ioc_type: IOCType) -> List[IOC]:
        """Recherche dans le feed local."""
        results = []
        type_key = ioc_type.value
        if type_key in self._local_iocs:
            for ioc in self._local_iocs[type_key]:
                if query.lower() in ioc.value.lower():
                    results.append(ioc)
        return results

    def _search_virustotal(self, query: str, ioc_type: IOCType) -> List[IOC]:
        """Recherche dans VirusTotal."""
        # Nécessite une clé API
        # Pour l'instant, retourne vide
        return []

    def _search_misp(self, query: str, ioc_type: IOCType) -> List[IOC]:
        """Recherche dans MISP."""
        # Nécessite une configuration MISP
        # Pour l'instant, retourne vide
        return []

    def add_ioc(self, value: str, ioc_type: IOCType, threat_level: ThreatLevel,
                source: str = "manual", description: str = "", tags: List[str] = None) -> None:
        """Ajoute un IOC au feed local."""
        ioc = IOC(
            value=value,
            ioc_type=ioc_type,
            threat_level=threat_level,
            source=source,
            first_seen=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            last_seen=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            description=description,
            tags=tags or [],
        )
        self._local_iocs.setdefault(ioc_type.value, []).append(ioc)
        self._save_local_feeds()

    def _save_local_feeds(self) -> None:
        """Sauvegarde les feeds IOC locaux."""
        data = []
        for iocs in self._local_iocs.values():
            for ioc in iocs:
                data.append({
                    "value": ioc.value,
                    "type": ioc.ioc_type.value,
                    "level": ioc.threat_level.value,
                    "source": ioc.source,
                    "first_seen": ioc.first_seen,
                    "last_seen": ioc.last_seen,
                    "description": ioc.description,
                    "tags": ioc.tags,
                })
        ioc_file = self.cache_dir / "iocs.json"
        ioc_file.write_text(json.dumps(data, indent=2), encoding="utf-8")

    def enrich_findings(self, findings: List[Dict]) -> List[Dict]:
        """Enrichit les findings avec la threat intel."""
        enriched = []
        for finding in findings:
            # Recherche de hashes dans le finding
            target_hash = finding.get("target_hash", "")
            if target_hash:
                result = self.search(target_hash)
                if result.found:
                    finding.setdefault("threat_intel", {})["hash"] = {
                        "found": True,
                        "iocs": [{"value": i.value, "level": i.threat_level.value} for i in result.iocs],
                    }

            # Recherche de CVEs
            cwe = finding.get("cwe", "")
            if cwe and cwe.startswith("CWE-"):
                result = self.search(cwe)
                if result.found:
                    finding.setdefault("threat_intel", {})["cwe"] = {
                        "found": True,
                        "iocs": [{"value": i.value, "level": i.threat_level.value} for i in result.iocs],
                    }

            enriched.append(finding)

        return enriched

    def get_feed_status(self) -> Dict[str, Any]:
        """Retourne le statut du feed."""
        total_iocs = sum(len(iocs) for iocs in self._local_iocs.values())
        return {
            "cache_dir": str(self.cache_dir),
            "total_iocs": total_iocs,
            "by_type": {k: len(v) for k, v in self._local_iocs.items()},
            "virustotal_configured": "virustotal" in self.api_keys,
            "misp_configured": "misp" in self.api_keys,
        }
