"""SARIF Export v8.4.0
Export des findings en format SARIF (Static Analysis Results Interchange Format).

Supporte :
- SARIF 2.1.0 (standard GitHub Code Scanning)
- Export JIRA (format compatible)
- Export DefectDojo
"""
from __future__ import annotations

import json
import hashlib
from typing import Any, Dict, List, Optional
from datetime import datetime, timezone
from pathlib import Path


class SARIFExporter:
    """Exporteur SARIF 2.1.0."""

    SARIF_VERSION = "2.1.0"
    SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

    def __init__(self, tool_name: str = "r3con", tool_version: str = "8.4.0"):
        self.tool_name = tool_name
        self.tool_version = tool_version

    def export(self, findings: List[Dict], target: str = "") -> Dict[str, Any]:
        """Exporte les findings en SARIF 2.1.0."""
        runs = []

        # Construction du run
        run = {
            "tool": {
                "driver": {
                    "name": self.tool_name,
                    "version": self.tool_version,
                    "informationUri": "https://github.com/r3con/r3con",
                    "rules": self._build_rules(findings),
                }
            },
            "results": self._build_results(findings),
            "invocations": [
                {
                    "executionSuccessful": True,
                    "endTimeUtc": datetime.now(timezone.utc).isoformat(),
                }
            ],
        }

        # Ajoute les artefacts (fichiers analysés)
        if target:
            run["artifacts"] = [
                {
                    "location": {"uri": target},
                    "length": Path(target).stat().st_size if Path(target).is_file() else 0,
                }
            ]

        runs.append(run)

        return {
            "$schema": self.SARIF_SCHEMA,
            "version": self.SARIF_VERSION,
            "runs": runs,
        }

    def _build_rules(self, findings: List[Dict]) -> List[Dict]:
        """Construit les règles SARIF à partir des findings."""
        rules = {}
        for f in findings:
            rule_id = f.get("cwe", f.get("type", "unknown"))
            if rule_id not in rules:
                rules[rule_id] = {
                    "id": rule_id,
                    "name": f.get("type", "unknown"),
                    "shortDescription": {"text": f.get("description", "")[:100]},
                    "fullDescription": {"text": f.get("description", "")},
                    "defaultConfiguration": {
                        "level": self._severity_to_level(f.get("severity", "info")),
                    },
                }

        return list(rules.values())

    def _build_results(self, findings: List[Dict]) -> List[Dict]:
        """Construit les résultats SARIF."""
        results = []
        for f in findings:
            result = {
                "ruleId": f.get("cwe", f.get("type", "unknown")),
                "level": self._severity_to_level(f.get("severity", "info")),
                "message": {"text": f.get("description", "")},
                "locations": self._build_locations(f),
            }

            # Ajoute les propriétés supplémentaires
            properties = {}
            if f.get("exploitability"):
                properties["exploitability"] = f["exploitability"]
            if f.get("confidence"):
                properties["confidence"] = f["confidence"]
            if properties:
                result["properties"] = properties

            results.append(result)

        return results

    def _build_locations(self, finding: Dict) -> List[Dict]:
        """Construit les localisations SARIF."""
        locations = []

        location = finding.get("location", {})
        if isinstance(location, dict):
            file_path = location.get("file", finding.get("file", ""))
            line = location.get("line", finding.get("line", 0))

            if file_path:
                physical_location = {
                    "artifactLocation": {"uri": file_path},
                }
                if line:
                    physical_location["region"] = {"startLine": line}

                locations.append({"physicalLocation": physical_location})
        elif finding.get("file"):
            physical_location = {
                "artifactLocation": {"uri": finding["file"]},
            }
            if finding.get("line"):
                physical_location["region"] = {"startLine": finding["line"]}
            locations.append({"physicalLocation": physical_location})

        return locations

    def _severity_to_level(self, severity: str) -> str:
        """Convertit la sévérité en niveau SARIF."""
        mapping = {
            "critical": "error",
            "high": "error",
            "medium": "warning",
            "low": "note",
            "info": "note",
        }
        return mapping.get(severity.lower(), "note")

    def to_json(self, findings: List[Dict], target: str = "") -> str:
        """Exporte en JSON SARIF."""
        return json.dumps(self.export(findings, target), indent=2, ensure_ascii=False)

    def save(self, findings: List[Dict], output_path: str, target: str = "") -> None:
        """Sauvegarde le rapport SARIF."""
        Path(output_path).write_text(self.to_json(findings, target), encoding="utf-8")


class JIRAExporter:
    """Exporteur JIRA."""

    def __init__(self, jira_url: str = "", username: str = "", api_token: str = ""):
        self.jira_url = jira_url
        self.username = username
        self.api_token = api_token

    def export(self, findings: List[Dict], project: str = "SEC") -> List[Dict]:
        """Exporte les findings en format JIRA."""
        issues = []
        for f in findings:
            issue = {
                "fields": {
                    "project": {"key": project},
                    "summary": f.get("description", "")[:255],
                    "description": self._build_description(f),
                    "issuetype": {"name": "Bug"},
                    "priority": self._severity_to_priority(f.get("severity", "low")),
                    "labels": ["r3con", "security", f.get("type", "unknown")],
                }
            }
            issues.append(issue)
        return issues

    def _build_description(self, finding: Dict) -> str:
        """Construit la description JIRA."""
        parts = []
        parts.append(f"*Type:* {finding.get('type', 'unknown')}")
        parts.append(f"*Severity:* {finding.get('severity', 'unknown')}")
        parts.append(f"*CWE:* {finding.get('cwe', 'N/A')}")
        parts.append(f"*File:* {finding.get('file', 'N/A')}")
        parts.append(f"*Line:* {finding.get('line', 'N/A')}")
        parts.append("")
        parts.append(f"*Description:* {finding.get('description', '')}")
        parts.append("")
        if finding.get("recommendation"):
            parts.append(f"*Recommendation:* {finding['recommendation']}")
        return "\n".join(parts)

    def _severity_to_priority(self, severity: str) -> Dict:
        """Convertit la sévérité en priorité JIRA."""
        mapping = {
            "critical": {"name": "Highest"},
            "high": {"name": "High"},
            "medium": {"name": "Medium"},
            "low": {"name": "Low"},
            "info": {"name": "Lowest"},
        }
        return mapping.get(severity.lower(), {"name": "Medium"})

    def create_issues(self, findings: List[Dict], project: str = "SEC") -> Dict[str, Any]:
        """Crée les issues JIRA via l'API."""
        if not self.jira_url or not self.username or not self.api_token:
            return {"error": "JIRA not configured", "issues": []}

        try:
            import requests

            issues = self.export(findings, project)
            created = []

            for issue in issues:
                response = requests.post(
                    f"{self.jira_url}/rest/api/2/issue",
                    json=issue,
                    auth=(self.username, self.api_token),
                    headers={"Content-Type": "application/json"},
                    timeout=30,
                )
                if response.status_code == 201:
                    created.append(response.json())

            return {"created": len(createdpleted), "issues": created}
        except Exception as exc:
            return {"error": str(exc), "issues": []}
