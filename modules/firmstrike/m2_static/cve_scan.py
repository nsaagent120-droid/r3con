"""Component inventory + CVE scan (M2, Phase 2).

Offline-first: extracts component/version pairs from the extracted rootfs
(``/etc/os-release``, version files, well-known binaries). CVE enrichment
runs through ``syft``/``grype``/``cve-bin-tool`` when installed (SUB only);
without them the result honestly reports ``components_only``.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from modules.firmstrike.core.tools import ToolsWrapper

_VERSIONED_BINARIES = re.compile(
    r"\b(busybox|openssl|dropbear|uhttpd|dnsmasq|lighttpd|nginx|apache|telnetd)"
    r"[/ ]v?(\d+\.\d+(?:\.\d+)*(?:-[A-Za-z0-9.]+)?)\b",
    re.IGNORECASE,
)

_KNOWN_COMPONENT_FILES = (
    "etc/os-release",
    "etc/openwrt_release",
    "etc/issue",
    "etc/busybox.conf",
    "usr/lib/os-release",
)


@dataclass(frozen=True)
class Component:
    """One inventory entry (name + version + where it was seen)."""

    name: str
    version: str
    source: str

    def key(self) -> tuple[str, str]:
        """Dedup key."""
        return (self.name.lower(), self.version)


@dataclass(frozen=True)
class CveRecord:
    """One CVE matched against a component."""

    cve_id: str
    component: str
    severity: str
    description: str = ""


@dataclass
class CveScanResult:
    """Inventory + vulnerability state (honest about tool availability)."""

    components: list[Component] = field(default_factory=list)
    cves: list[CveRecord] = field(default_factory=list)
    method: str = "offline-inventory"
    status: str = "components_only"


def _parse_os_release(text: str, source: str) -> list[Component]:
    fields: dict[str, str] = {}
    for line in text.splitlines():
        if "=" in line and not line.strip().startswith("#"):
            key, _, value = line.partition("=")
            fields[key.strip()] = value.strip().strip('"').strip("'")
    components: list[Component] = []
    name = fields.get("NAME") or fields.get("DISTRIB_ID")
    version = fields.get("VERSION_ID") or fields.get("DISTRIB_RELEASE")
    if name and version:
        components.append(
            Component(name=name.lower().replace(" ", "-"), version=version, source=source)
        )
    openwrt = fields.get("DISTRIB_DESCRIPTION")
    if openwrt:
        match = re.search(r"(\d+\.\d+(?:\.\d+)*)", openwrt)
        if match:
            components.append(Component(name="openwrt", version=match.group(1), source=source))
    return components


def extract_components(root: Path, *, max_files: int = 3000) -> list[Component]:
    """Walk an extracted rootfs and collect component/version pairs.

    Handles both a plain rootfs root and the pipeline layout where
    archives land in ``<root>/extracted/<archive>/…`` (nested roots).
    """
    components: dict[tuple[str, str], Component] = {}
    scanned = 0
    bases: list[Path] = [root]
    # layout A: <root>/extracted/<archive>/etc/…   (pipeline work dir)
    # layout B: <root>/<archive>/etc/…             (search root = extracted/)
    for candidate in (root / "extracted", root):
        if candidate.is_dir():
            bases.extend(sorted(child for child in candidate.iterdir() if child.is_dir()))
    # de-duplicate while preserving order
    bases = list(dict.fromkeys(bases))
    for base in bases:
        for rel in _KNOWN_COMPONENT_FILES:
            path = base / rel
            if path.is_file():
                for comp in _parse_os_release(path.read_text(errors="replace"), rel):
                    components.setdefault(comp.key(), comp)
    for path in sorted(root.rglob("*")):
        if not path.is_file() or scanned >= max_files:
            continue
        scanned += 1
        try:
            data = path.read_bytes()[:1_000_000]
        except OSError:
            continue
        text = data.decode("latin-1")
        for match in _VERSIONED_BINARIES.finditer(text):
            comp = Component(
                name=match.group(1).lower(),
                version=match.group(2),
                source=str(path.relative_to(root)) if path.is_relative_to(root) else str(path),
            )
            components.setdefault(comp.key(), comp)
    return sorted(components.values(), key=lambda c: (c.name, c.version))


def parse_grype_json(payload: object) -> list[CveRecord]:
    """Parse grype JSON output into :class:`CveRecord` list."""
    records: list[CveRecord] = []
    if not isinstance(payload, dict):
        return records
    matches = payload.get("matches")
    for item in matches if isinstance(matches, list) else []:
        vuln = item.get("vulnerability", {}) if isinstance(item, dict) else {}
        artifact = item.get("artifact", {}) if isinstance(item, dict) else {}
        severity = str(vuln.get("severity", "unknown")).lower()
        if severity not in {"critical", "high", "medium", "low"}:
            severity = "medium"
        records.append(
            CveRecord(
                cve_id=str(vuln.get("id", "UNKNOWN")),
                component=str(artifact.get("name", "unknown")),
                severity=severity,
                description=str(vuln.get("description", ""))[:400],
            )
        )
    return records


def parse_syft_packages(payload: object) -> list[Component]:
    """Parse syft SPDX/SBOM-ish JSON artifacts into components."""
    components: list[Component] = []
    if not isinstance(payload, dict):
        return components
    for pkg in payload.get("artifacts", []) if isinstance(payload.get("artifacts"), list) else []:
        if not isinstance(pkg, dict):
            continue
        name = pkg.get("name")
        version = pkg.get("version")
        if name and version:
            components.append(
                Component(name=str(name), version=str(version), source=str(pkg.get("type", "sbom")))
            )
    return components


def scan(root: Path, *, wrapper: ToolsWrapper | None = None) -> CveScanResult:
    """Inventory components; enrich with grype/syft/cve-bin-tool if installed."""
    components = extract_components(root)
    result = CveScanResult(components=components)

    if wrapper is not None and wrapper.is_available("grype"):
        import tempfile

        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
            out = Path(tmp.name)
        try:
            wrapper.run(
                "grype",
                ["dir:" + str(root), "-o", "json", "--file", str(out)],
                timeout=900,
            )
            payload = json.loads(out.read_text(encoding="utf-8") or "{}")
            result.cves = parse_grype_json(payload)
            result.method = "grype"
            result.status = "cve_scanned"
        except Exception:
            result.status = "components_only"
        finally:
            out.unlink(missing_ok=True)
        return result

    if wrapper is not None and wrapper.is_available("cve-bin-tool"):
        completed = wrapper.run("cve-bin-tool", [".", "--format", "json"], timeout=900, check=False)
        try:
            payload = json.loads(completed.stdout.decode("utf-8", errors="replace") or "{}")
            results = payload.get("results") if isinstance(payload, dict) else None
            for match in results if isinstance(results, list) else []:
                cve = match.get("cve_number")
                if cve:
                    result.cves.append(
                        CveRecord(
                            cve_id=str(cve),
                            component=str(match.get("component", "unknown")),
                            severity="medium",
                        )
                    )
            if result.cves:
                result.method = "cve-bin-tool"
                result.status = "cve_scanned"
        except json.JSONDecodeError:
            pass
    return result
