"""Threat Intelligence Module v8.0.0
Feed de threat intelligence intégré pour enrichir les findings.

Sources :
- MITRE ATT&CK
- CVE/NVD
- Feed locaux (YARA, IOC)
- VirusTotal (optionnel)
"""
from __future__ import annotations

import json
import hashlib
from pathlib import Path
from typing import Any, Dict, List, Optional


class ThreatIntelFeed:
    """Feed de threat intelligence local et distant."""

    def __init__(self, cache_dir: Optional[str] = None):
        self.cache_dir = Path(cache_dir) if cache_dir else Path(__file__).resolve().parent / "cache"
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self._mitre_data: Optional[Dict] = None
        self._cve_cache: Dict[str, Dict] = {}

    def lookup_hash(self, file_hash: str) -> Dict[str, Any]:
        """Recherche un hash dans le feed local."""
        result = {"hash": file_hash, "known_malware": False, "sources": []}

        # Vérification locale
        local_db = self.cache_dir / "malware_hashes.json"
        if local_db.is_file():
            try:
                data = json.loads(local_db.read_text(encoding="utf-8"))
                if file_hash in data:
                    result["known_malware"] = True
                    result["sources"].append("local_db")
                    result["details"] = data[file_hash]
            except (json.JSONDecodeError, OSError):
                pass

        return result

    def lookup_cve(self, cve_id: str) -> Dict[str, Any]:
        """Recherche une CVE dans le cache local."""
        if cve_id in self._cve_cache:
            return self._cve_cache[cve_id]

        result = {"cve_id": cve_id, "found": False}

        # Vérification locale
        cve_db = self.cache_dir / "cve_db.json"
        if cve_db.is_file():
            try:
                data = json.loads(cve_db.read_text(encoding="utf-8"))
                if cve_id in data:
                    result.update(data[cve_id])
                    result["found"] = True
            except (json.JSONDecodeError, OSError):
                pass

        self._cve_cache[cve_id] = result
        return result

    def map_to_mitre(self, technique_id: str) -> Dict[str, Any]:
        """Mappe une technique MITRE ATT&CK."""
        if not self._mitre_data:
            self._load_mitre()

        techniques = self._mitre_data.get("techniques", {}) if self._mitre_data else {}
        return techniques.get(technique_id, {"id": technique_id, "found": False})

    def _load_mitre(self) -> None:
        """Charge les données MITRE ATT&CK locales."""
        mitre_file = self.cache_dir / "mitre_attack.json"
        if mitre_file.is_file():
            try:
                self._mitre_data = json.loads(mitre_file.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, OSError):
                self._mitre_data = {"techniques": {}}
        else:
            self._mitre_data = {"techniques": {}}

    def enrich_finding(self, finding: Dict) -> Dict:
        """Enrichit un finding avec la threat intel."""
        enriched = dict(finding)

        # Enrichissement CVE
        cwe = finding.get("cwe", "")
        if cwe and cwe.startswith("CWE-"):
            cve_result = self.lookup_cve(cwe)
            if cve_result.get("found"):
                enriched["threat_intel"] = {"cve": cve_result}

        # Enrichissement hash
        target_hash = finding.get("target_hash", "")
        if target_hash:
            hash_result = self.lookup_hash(target_hash)
            if hash_result.get("known_malware"):
                enriched.setdefault("threat_intel", {})["hash"] = hash_result

        return enriched

    def get_feed_status(self) -> Dict[str, Any]:
        """Retourne le statut du feed de threat intel."""
        return {
            "cache_dir": str(self.cache_dir),
            "mitre_loaded": self._mitre_data is not None,
            "cve_cache_size": len(self._cve_cache),
            "local_db_present": (self.cache_dir / "malware_hashes.json").is_file(),
        }
