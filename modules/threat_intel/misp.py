"""MISP Integration v8.5.0
Intégration réelle avec MISP (Malware Information Sharing Platform).

Fonctionnalités :
- Recherche d'IOC dans MISP
- Publication d'IOC vers MISP
- Synchronisation des events
- Support des tags MISP
"""
from __future__ import annotations

import json
import time
from typing import Any, Dict, List, Optional
from dataclasses import dataclass, field
from enum import Enum


class MISPThreatLevel(Enum):
    LOW = "1"      # Low
    MEDIUM = "2"   # Medium
    HIGH = "3"     # High
    CRITICAL = "4" # Critical


@dataclass
class MISPEvent:
    """Événement MISP."""
    event_id: str
    title: str
    threat_level: MISPThreatLevel
    iocs: List[Dict] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
    published: bool = False
    date: str = ""


class MISPClient:
    """Client pour l'API MISP."""

    def __init__(self, url: str, api_key: str, verify_ssl: bool = True):
        self.url = url.rstrip("/")
        self.api_key = api_key
        self.verify_ssl = verify_ssl
        self.headers = {
            "Authorization": api_key,
            "Accept": "application/json",
            "Content-Type": "application/json",
        }

    def _make_request(self, method: str, endpoint: str, data: Dict = None) -> Optional[Dict]:
        """Fait une requête à l'API MISP."""
        try:
            import requests
            url = f"{self.url}{endpoint}"
            if method == "GET":
                response = requests.get(url, headers=self.headers, verify=self.verify_ssl, timeout=30)
            elif method == "POST":
                response = requests.post(url, json=data, headers=self.headers, verify=self.verify_ssl, timeout=30)
            else:
                return None

            if response.status_code in (200, 201):
                return response.json()
            return None
        except Exception:
            return None

    def search_ioc(self, value: str) -> List[Dict]:
        """Recherche un IOC dans MISP."""
        result = self._make_request("POST", "/attributes/restSearch", {
            "value": value,
            "format": "json",
        })

        if not result:
            return []

        events = []
        for attr in result.get("response", {}).get("Attribute", []):
            events.append({
                "event_id": attr.get("event_id", ""),
                "type": attr.get("type", ""),
                "value": attr.get("value", ""),
                "category": attr.get("category", ""),
                "tags": [t.get("name", "") for t in attr.get("tags", [])],
                "timestamp": attr.get("timestamp", ""),
            })

        return events

    def search_by_tag(self, tag: str) -> List[Dict]:
        """Recherche par tag MISP."""
        result = self._make_request("POST", "/events/restSearch", {
            "tag": tag,
            "format": "json",
        })

        if not result:
            return []

        events = []
        for event in result.get("response", []):
            events.append({
                "event_id": event.get("id", ""),
                "title": event.get("info", ""),
                "threat_level": event.get("threat_level_id", ""),
                "date": event.get("date", ""),
                "tags": [t.get("name", "") for t in event.get("Tag", [])],
            })

        return events

    def add_ioc(self, ioc_type: str, value: str, category: str = "Network activity",
                tags: List[str] = None, comment: str = "") -> Optional[Dict]:
        """Ajoute un IOC à MISP."""
        event_data = {
            "Event": {
                "info": f"r3con IOC: {value}",
                "threat_level_id": MISPThreatLevel.MEDIUM.value,
                "analysis": "0",
                "distribution": "0",
                "Attribute": [
                    {
                        "type": ioc_type,
                        "category": category,
                        "value": value,
                        "comment": comment,
                        "tags": tags or [],
                    }
                ],
            }
        }

        return self._make_request("POST", "/events/add", event_data)

    def get_event(self, event_id: str) -> Optional[MISPEvent]:
        """Récupère un événement MISP."""
        result = self._make_request("GET", f"/events/view/{event_id}")

        if not result:
            return None

        event = result.get("Event", {})
        attributes = result.get("Attribute", [])

        iocs = []
        for attr in attributes:
            iocs.append({
                "type": attr.get("type", ""),
                "value": attr.get("value", ""),
                "category": attr.get("category", ""),
            })

        return MISPEvent(
            event_id=event.get("id", ""),
            title=event.get("info", ""),
            threat_level=MISPThreatLevel(event.get("threat_level_id", "2")),
            iocs=iocs,
            tags=[t.get("name", "") for t in event.get("Tag", [])],
            published=event.get("published", False),
            date=event.get("date", ""),
        )

    def sync_findings(self, findings: List[Dict]) -> Dict[str, Any]:
        """Synchronise les findings r3con vers MISP."""
        synced = 0
        errors = []

        for finding in findings:
            # Détermine le type d'IOC
            ioc_type = self._finding_to_ioc_type(finding)
            if not ioc_type:
                continue

            value = finding.get("target_hash", finding.get("file", ""))
            if not value:
                continue

            result = self.add_ioc(
                ioc_type=ioc_type,
                value=value,
                category="Artifacts dropped",
                tags=["r3con", finding.get("type", "unknown")],
                comment=finding.get("description", ""),
            )

            if result:
                synced += 1
            else:
                errors.append(f"Failed to sync: {value}")

        return {
            "synced": synced,
            "errors": errors,
            "total": len(findings),
        }

    def _finding_to_ioc_type(self, finding: Dict) -> Optional[str]:
        """Convertit un finding r3con en type d'IOC MISP."""
        finding_type = finding.get("type", "").lower()

        if "hash" in finding_type or finding.get("target_hash"):
            return "sha256"
        elif "ip" in finding_type:
            return "ip-dst"
        elif "domain" in finding_type:
            return "domain"
        elif "url" in finding_type:
            return "url"
        elif "email" in finding_type:
            return "email"
        else:
            return None

    def get_server_status(self) -> Dict[str, Any]:
        """Vérifie la connexion au serveur MISP."""
        result = self._make_request("GET", "/servers/getVersion")
        if result:
            return {
                "connected": True,
                "version": result.get("version", "unknown"),
            }
        return {
            "connected": False,
            "version": None,
        }
