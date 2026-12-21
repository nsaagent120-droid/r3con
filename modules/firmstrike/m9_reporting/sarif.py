"""SARIF 2.1.0 export (M9, Phase 2).

Native, dependency-free SARIF generation (documented in docs/licenses.md:
no external SARIF SDK needed — the format is plain JSON, and a permissive
core must not pull unnecessary dependencies).
"""

from __future__ import annotations

import uuid
from typing import Any

from modules.firmstrike.core.findings import FindingDraft

_LEVEL_BY_SEVERITY = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}

SARIF_SCHEMA = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"
)


def _rule_id(finding: FindingDraft) -> str:
    cwe = finding.cwe.replace("CWE-", "") if finding.cwe else "0"
    return f"FS-{finding.kind}/CWE-{cwe}"


def build_sarif(
    findings: list[FindingDraft],
    *,
    firmware: str,
    tool_name: str = "firmstrike",
    tool_version: str = "0.1.1",
) -> dict[str, Any]:
    """Build a SARIF 2.1.0 dict from findings."""
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for finding in findings:
        rule_id = _rule_id(finding)
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "shortDescription": {"text": finding.title},
                "fullDescription": {"text": finding.description or finding.title},
                "defaultConfiguration": {"level": _LEVEL_BY_SEVERITY.get(finding.severity, "note")},
                "properties": {
                    "severity": finding.severity,
                    "cwe": finding.cwe,
                    "module": finding.module,
                    "kind": finding.kind,
                },
            }
        results.append(
            {
                "ruleId": rule_id,
                "level": _LEVEL_BY_SEVERITY.get(finding.severity, "note"),
                "message": {"text": f"{finding.title} — {finding.description}"[:2000]},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifact": {"location": {"uri": finding.evidence_path or firmware}},
                            "region": {"startLine": 1},
                        }
                    }
                ],
                "partialFingerprints": {"fsId": f"{finding.kind}:{finding.title}"[:128]},
            }
        )
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": tool_name,
                        "version": tool_version,
                        "informationUri": "https://github.com/nsaagent120-droid/FIRMWARELAB",
                        "rules": list(rules.values()),
                    }
                },
                "artifacts": [{"location": {"uri": firmware}}],
                "results": results,
            }
        ],
    }


def validate_sarif(payload: object) -> list[str]:
    """Structural validation of a SARIF document (returns error list)."""
    errors: list[str] = []
    if not isinstance(payload, dict):
        return ["SARIF document must be an object"]
    if payload.get("version") != "2.1.0":
        errors.append("missing or wrong 'version' (expected 2.1.0)")
    if "$schema" not in payload:
        errors.append("missing '$schema'")
    runs = payload.get("runs")
    if not isinstance(runs, list) or not runs:
        errors.append("'runs' must be a non-empty array")
        return errors
    for index, run in enumerate(runs):
        if not isinstance(run, dict):
            errors.append(f"runs[{index}] must be an object")
            continue
        driver = run.get("tool", {}).get("driver", {})
        if not driver.get("name"):
            errors.append(f"runs[{index}].tool.driver.name missing")
        results = run.get("results")
        if not isinstance(results, list):
            errors.append(f"runs[{index}].results must be an array")
            continue
        for r_index, result in enumerate(results):
            if not isinstance(result, dict) or "ruleId" not in result or "message" not in result:
                errors.append(f"runs[{index}].results[{r_index}] missing ruleId/message")
    return errors


def new_run_id() -> str:
    """Return a stable random run id (for report correlation)."""
    return str(uuid.uuid4())
