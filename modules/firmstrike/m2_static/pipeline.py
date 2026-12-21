"""M2 pipeline — triage → extract → secrets → checksec → index (Phase 2).

Runs the full static analysis chain over one firmware image and returns
:class:`FindingDraft` objects ready to be persisted by the orchestrator.
Every step degrades honestly when an external tool is missing.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from modules.firmstrike.core.findings import FindingDraft
from modules.firmstrike.core.tools import ToolsWrapper
from modules.firmstrike.m2_static import (
    baremetal,
    checksec,
    cve_scan,
    extract,
    file_index,
    secrets,
    triage,
)

# Hardening smells found in strings / config files (offline detectors).
_HARDENING_RULES: list[tuple[re.Pattern[str], str, str, str, str]] = [
    # regex, title, kind, severity, cwe
    (
        re.compile(r"\btelnetd\b"),
        "Telnet service enabled",
        "exposed_service",
        "high",
        "CWE-284",
    ),
    (
        re.compile(r"(?i)allow[_-]?anonymous\s+true"),
        "MQTT anonymous access allowed",
        "weak_config",
        "high",
        "CWE-306",
    ),
    (
        re.compile(r"(?i)PermitRootLogin\s+yes"),
        "SSH root login permitted",
        "weak_config",
        "medium",
        "CWE-269",
    ),
    (
        re.compile(r"(?i)ftp\s+enable|vsftpd"),
        "FTP service present",
        "exposed_service",
        "medium",
        "CWE-284",
    ),
    (
        re.compile(r"(?i)debug\s*=\s*true|DEBUG_MODE\s*=\s*1"),
        "Debug mode enabled in production image",
        "weak_config",
        "low",
        "CWE-489",
    ),
]


@dataclass
class ScanArtifacts:
    """All intermediate results of one M2 run."""

    triage: triage.TriageReport
    extraction: extract.ExtractionResult
    secret_hits: list[secrets.SecretHit] = field(default_factory=list)
    protections: list[checksec.Protections] = field(default_factory=list)
    components: cve_scan.CveScanResult = field(default_factory=cve_scan.CveScanResult)
    index: file_index.FileIndex = field(default_factory=file_index.FileIndex)
    baremetal_info: baremetal.BaremetalInfo | None = None
    findings: list[FindingDraft] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def _hardening_findings(haystack: str, source: str) -> list[FindingDraft]:
    findings: list[FindingDraft] = []
    for pattern, title, kind, severity, cwe in _HARDENING_RULES:
        if pattern.search(haystack):
            findings.append(
                FindingDraft(
                    title=title,
                    kind=kind,
                    severity=severity,
                    module="m2",
                    description=f"Pattern detected in {source}",
                    cwe=cwe,
                    details={"source": source, "pattern": pattern.pattern},
                )
            )
    return findings


def _protection_findings(prot: checksec.Protections) -> list[FindingDraft]:
    findings: list[FindingDraft] = []
    if prot.method == "unavailable":
        return findings
    missing = [
        name
        for name, value in (("canary", prot.canary), ("nx", prot.nx), ("pie", prot.pie))
        if value is False
    ]
    if missing:
        findings.append(
            FindingDraft(
                title=f"Binary protections missing: {', '.join(missing).upper()}",
                kind="weak_binary_protection",
                severity="medium" if "nx" in missing else "low",
                module="m2",
                description=(f"{prot.path} lacks {', '.join(missing)} (method: {prot.method})"),
                cwe="CWE-693",
                details=prot.as_dict(),
                evidence_path=prot.path,
            )
        )
    return findings


def run_m2(
    firmware: Path,
    work_dir: Path,
    *,
    wrapper: ToolsWrapper | None = None,
) -> ScanArtifacts:
    """Execute the complete static pipeline for ``firmware``."""
    work_dir.mkdir(parents=True, exist_ok=True)
    artifacts = ScanArtifacts(
        triage=triage.triage(firmware),
        extraction=extract.ExtractionResult(),
    )

    # 1. Extraction
    out_dir = work_dir / "extracted"
    artifacts.extraction = extract.extract(firmware, out_dir, wrapper=wrapper)

    # 2. Secrets — on the raw image + every extracted file
    artifacts.secret_hits = secrets.scan(firmware, wrapper=wrapper)
    if artifacts.extraction.files:
        for extracted in artifacts.extraction.files:
            path = Path(extracted.path)
            if path.is_file() and path.stat().st_size <= 2_000_000:
                artifacts.secret_hits.extend(secrets.scan(path, wrapper=wrapper, enrich=False))
    # dedupe
    dedup: dict[tuple[str, str], secrets.SecretHit] = {}
    for hit in artifacts.secret_hits:
        dedup.setdefault((hit.secret_id, hit.source), hit)
    artifacts.secret_hits = list(dedup.values())

    for hit in artifacts.secret_hits:
        artifacts.findings.append(
            FindingDraft(
                title=f"Hardcoded secret: {hit.pattern}",
                kind="secret",
                severity=hit.severity,
                module="m2",
                description=f"Pattern {hit.pattern} matched (value redacted)",
                cwe=hit.cwe,
                secret_id=hit.secret_id,
                details={"preview": hit.line, "source": hit.source},
                evidence_path=hit.source,
            )
        )

    # 3. Hardening smells over strings + extracted text files
    haystack = "\n".join(artifacts.triage.strings)
    artifacts.findings.extend(_hardening_findings(haystack, artifacts.triage.path))
    for extracted in artifacts.extraction.files:
        path = Path(extracted.path)
        if path.is_file() and path.suffix in {".conf", ".cfg", ".txt", ".ini", ".json", ""}:
            try:
                text = path.read_text(errors="replace")[:200_000]
            except OSError:
                continue
            artifacts.findings.extend(_hardening_findings(text, str(path)))

    # 4. Binary protections for every ELF found
    elf_candidates: list[Path] = []
    for candidate_path in (firmware, *(Path(e.path) for e in artifacts.extraction.files)):
        if not candidate_path.is_file():
            continue
        try:
            head = candidate_path.read_bytes()[:5]
        except OSError:
            continue
        # magic + EI_CLASS byte must identify a real 32/64-bit ELF
        if head[:4] == b"\x7fELF" and head[4:5] in (b"\x01", b"\x02"):
            elf_candidates.append(candidate_path)
    for candidate in elf_candidates:
        try:
            prot = checksec.checksec(candidate, wrapper=wrapper)
        except Exception as exc:  # a broken ELF must not kill the scan
            artifacts.notes.append(f"checksec {candidate}: {exc}")
            continue
        artifacts.protections.append(prot)
        artifacts.findings.extend(_protection_findings(prot))

    # 5. Component inventory + CVEs
    search_root = out_dir if out_dir.is_dir() else firmware.parent
    artifacts.components = cve_scan.scan(search_root, wrapper=wrapper)

    # 6. File index
    offsets = {
        extracted.path: extracted.offset
        for extracted in artifacts.extraction.files
        if extracted.kind != "manual"
    }
    artifacts.index = file_index.build_index(
        out_dir if out_dir.is_dir() else firmware.parent, offsets=offsets
    )

    # 7. Bare-metal detection
    artifacts.baremetal_info = baremetal.detect(firmware)
    if artifacts.baremetal_info.family:
        artifacts.findings.append(
            FindingDraft(
                title=f"Bare-metal target detected: {artifacts.baremetal_info.family}",
                kind="baremetal",
                severity="info",
                module="m2",
                description="; ".join(artifacts.baremetal_info.hints),
                details={"family": artifacts.baremetal_info.family},
            )
        )

    # 7b. Dedup: the same secret/rule seen from the archive and from an
    #     extracted copy is ONE finding (evidence keeps the first source).
    deduped: list[FindingDraft] = []
    seen_keys: set[tuple[str, str]] = set()
    for finding in artifacts.findings:
        if finding.kind == "secret":
            key = ("secret", finding.secret_id or finding.title)
        elif finding.kind == "weak_binary_protection":
            key = ("prot", f"{finding.title}|{finding.evidence_path}")
        else:
            key = ("rule", finding.title)
        if key in seen_keys:
            continue
        seen_keys.add(key)
        deduped.append(finding)
    artifacts.findings = deduped

    # 8. Component inventory as an informational finding (update status unknown
    #    without a CVE tool — never claims "vulnerable" without proof)
    if artifacts.components.components:
        top = ", ".join(f"{c.name} {c.version}" for c in artifacts.components.components[:8])
        artifacts.findings.append(
            FindingDraft(
                title=f"Component inventory ({len(artifacts.components.components)} entries)",
                kind="component_inventory",
                severity="info",
                module="m2",
                description=(
                    f"{top} — CVE status: {artifacts.components.status} "
                    f"(method: {artifacts.components.method})"
                ),
                details={
                    "components": [
                        {"name": c.name, "version": c.version, "source": c.source}
                        for c in artifacts.components.components
                    ]
                },
            )
        )

    return artifacts
