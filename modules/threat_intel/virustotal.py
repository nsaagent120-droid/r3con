"""VirusTotal API Integration v8.4.0
Intégration réelle avec l'API VirusTotal.

Endpoints supportés :
- /api/v3/files/{hash} → Analyse de hash
- /api/v3/domains/{domain} → Analyse de domaine
- /api/v3/urls/{url} → Analyse d'URL
- /api/v3/ip_addresses/{ip} → Analyse d'IP
"""
from __future__ import annotations

import json
import time
import hashlib
from typing import Any, Dict, List, Optional
from dataclasses import dataclass, field
from enum import Enum


class VTThreatLevel(Enum):
    CLEAN = "clean"
    SUSPICIOUS = "suspicious"
    MALICIOUS = "malicious"
    UNKNOWN = "unknown"


@dataclass
class VTReport:
    """Rapport VirusTotal."""
    query: str
    query_type: str
    found: bool
    malicious: int = 0
    suspicious: int = 0
    undetected: int = 0
    total: int = 0
    threat_level: VTThreatLevel = VTThreatLevel.UNKNOWN
    permalink: str = ""
    tags: List[str] = field(default_factory=list)
    last_analysis_date: str = ""
    error: str = ""


class VirusTotalClient:
    """Client pour l'API VirusTotal."""

    BASE_URL = "https://www.virustotal.com/api/v3"

    def __init__(self, api_key: str):
        self.api_key = api_key
        self.headers = {
            "x-apikey": api_key,
            "Accept": "application/json",
        }

    def _make_request(self, endpoint: str) -> Optional[Dict]:
        """Fait une requête à l'API VirusTotal."""
        try:
            import requests
            url = f"{self.BASE_URL}/{endpoint}"
            response = requests.get(url, headers=self.headers, timeout=30)
            if response.status_code == 200:
                return response.json()
            elif response.status_code == 404:
                return None
            else:
                return {"error": f"HTTP {response.status_code}"}
        except Exception as exc:
            return {"error": str(exc)}

    def analyze_hash(self, file_hash: str) -> VTReport:
        """Analyse un hash de fichier."""
        result = self._make_request(f"files/{file_hash}")

        if result is None:
            return VTReport(
                query=file_hash,
                query_type="hash",
                found=False,
            )

        if "error" in result:
            return VTReport(
                query=file_hash,
                query_type="hash",
                found=False,
                error=result["error"],
            )

        data = result.get("data", {})
        attributes = data.get("attributes", {})
        stats = attributes.get("last_analysis_stats", {})

        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        undetected = stats.get("undetected", 0)
        total = malicious + suspicious + undetected

        # Détermine le niveau de menace
        if malicious > 0:
            threat_level = VTThreatLevel.MALICIOUS
        elif suspicious > 0:
            threat_level = VTThreatLevel.SUSPICIOUS
        elif total > 0:
            threat_level = VTThreatLevel.CLEAN
        else:
            threat_level = VTThreatLevel.UNKNOWN

        return VTReport(
            query=file_hash,
            query_type="hash",
            found=True,
            malicious=malicious,
            suspicious=suspicious,
            undetected=undetected,
            total=total,
            threat_level=threat_level,
            permalink=f"https://www.virustotal.com/gui/file/{file_hash}",
            tags=attributes.get("tags", []),
            last_analysis_date=attributes.get("last_analysis_date", ""),
        )

    def analyze_domain(self, domain: str) -> VTReport:
        """Analyse un domaine."""
        result = self._make_request(f"domains/{domain}")

        if result is None:
            return VTReport(query=domain, query_type="domain", found=False)

        if "error" in result:
            return VTReport(query=domain, query_type="domain", found=False, error=result["error"])

        data = result.get("data", {})
        attributes = data.get("attributes", {})
        stats = attributes.get("last_analysis_stats", {})

        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        undetected = stats.get("undetected", 0)
        total = malicious + suspicious + undetected

        if malicious > 0:
            threat_level = VTThreatLevel.MALICIOUS
        elif suspicious > 0:
            threat_level = VTThreatLevel.SUSPICIOUS
        elif total > 0:
            threat_level = VTThreatLevel.CLEAN
        else:
            threat_level = VTThreatLevel.UNKNOWN

        return VTReport(
            query=domain,
            query_type="domain",
            found=True,
            malicious=malicious,
            suspicious=suspicious,
            undetected=undetected,
            total=total,
            threat_level=threat_level,
            permalink=f"https://www.virustotal.com/gui/domain/{domain}",
            tags=attributes.get("tags", []),
        )

    def analyze_ip(self, ip: str) -> VTReport:
        """Analyse une adresse IP."""
        result = self._make_request(f"ip_addresses/{ip}")

        if result is None:
            return VTReport(query=ip, query_type="ip", found=False)

        if "error" in result:
            return VTReport(query=ip, query_type="ip", found=False, error=result["error"])

        data = result.get("data", {})
        attributes = data.get("attributes", {})
        stats = attributes.get("last_analysis_stats", {})

        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        undetected = stats.get("undetected", 0)
        total = malicious + suspicious + undetected

        if malicious > 0:
            threat_level = VTThreatLevel.MALICIOUS
        elif suspicious > 0:
            threat_level = VTThreatLevel.SUSPICIOUS
        elif total > 0:
            threat_level = VTThreatLevel.CLEAN
        else:
            threat_level = VTThreatLevel.UNKNOWN

        return VTReport(
            query=ip,
            query_type="ip",
            found=True,
            malicious=malicious,
            suspicious=suspicious,
            undetected=undetected,
            total=total,
            threat_level=threat_level,
            permalink=f"https://www.virustotal.com/gui/ip-address/{ip}",
            tags=attributes.get("tags", []),
        )

    def analyze_url(self, url: str) -> VTReport:
        """Analyse une URL."""
        # VirusTotal utilise un ID base64 pour les URLs
        url_id = hashlib.sha256(url.encode()).hexdigest()
        result = self._make_request(f"urls/{url_id}")

        if result is None:
            return VTReport(query=url, query_type="url", found=False)

        if "error" in result:
            return VTReport(query=url, query_type="url", found=False, error=result["error"])

        data = result.get("data", {})
        attributes = data.get("attributes", {})
        stats = attributes.get("last_analysis_stats", {})

        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        undetected = stats.get("undetected", 0)
        total = malicious + suspicious + undetected

        if malicious > 0:
            threat_level = VTThreatLevel.MALICIOUS
        elif suspicious > 0:
            threat_level = VTThreatLevel.SUSPICIOUS
        elif total > 0:
            threat_level = VTThreatLevel.CLEAN
        else:
            threat_level = VTThreatLevel.UNKNOWN

        return VTReport(
            query=url,
            query_type="url",
            found=True,
            malicious=malicious,
            suspicious=suspicious,
            undetected=undetected,
            total=total,
            threat_level=threat_level,
            permalink=f"https://www.virustotal.com/gui/url/{url_id}",
            tags=attributes.get("tags", []),
        )

    def to_dict(self, report: VTReport) -> Dict[str, Any]:
        """Exporte le rapport en dictionnaire."""
        return {
            "query": report.query,
            "type": report.query_type,
            "found": report.found,
            "malicious": report.malicious,
            "suspicious": report.suspicious,
            "undetected": report.undetected,
            "total": report.total,
            "threat_level": report.threat_level.value,
            "permalink": report.permalink,
            "tags": report.tags,
            "error": report.error,
        }
