"""Firmware OSS licence-compliance report (M9, Phase 2).

Scans the extracted tree for licence texts (LICENSE/COPYING/NOTICE) and
pairs them with the component inventory — the commercial argument for
customers who must prove GPL/AGPL obligations on their firmware.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from modules.firmstrike.m2_static.cve_scan import Component

_LICENSE_FILENAMES = re.compile(
    r"^(LICENSE|LICENCE|COPYING|NOTICE|COPYRIGHT)(\..*)?$", re.IGNORECASE
)

_SPDX_HINTS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"GNU GENERAL PUBLIC LICENSE\s+Version 3", re.I), "GPL-3.0-only"),
    (re.compile(r"GNU GENERAL PUBLIC LICENSE\s+Version 2", re.I), "GPL-2.0-only"),
    (re.compile(r"GNU LESSER GENERAL PUBLIC LICENSE\s+Version 3", re.I), "LGPL-3.0-only"),
    (re.compile(r"GNU LESSER GENERAL PUBLIC LICENSE\s+Version 2\.1", re.I), "LGPL-2.1-only"),
    (re.compile(r"Apache License\s+Version 2\.0", re.I), "Apache-2.0"),
    (re.compile(r"MIT License|Permission is hereby granted, free of charge", re.I), "MIT"),
    (re.compile(r"Redistribution and use in source and binary forms", re.I), "BSD-3-Clause"),
    (re.compile(r"Mozilla Public License v\. 2\.0", re.I), "MPL-2.0"),
    (re.compile(r"Eclipse Public License\s+- v 2\.0", re.I), "EPL-2.0"),
]


@dataclass(frozen=True)
class LicenseHit:
    """One licence text found in the firmware."""

    path: str
    spdx: str
    matched_by: str


@dataclass
class LicenseReport:
    """Licence-compliance view of an extracted firmware."""

    hits: list[LicenseHit] = field(default_factory=list)
    components: list[Component] = field(default_factory=list)
    unknown_license_files: list[str] = field(default_factory=list)

    @property
    def copyleft_hits(self) -> list[LicenseHit]:
        """Licences that impose source-distribution obligations."""
        return [
            h
            for h in self.hits
            if any(tag in h.spdx for tag in ("GPL", "LGPL", "AGPL", "MPL", "EPL"))
        ]


def scan_licenses(root: Path, *, components: list[Component] | None = None) -> LicenseReport:
    """Find licence files under ``root`` and classify their SPDX id."""
    report = LicenseReport(components=list(components or []))
    if not root.is_dir():
        return report
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        name = path.name
        if _LICENSE_FILENAMES.match(name):
            try:
                text = path.read_text(errors="replace")[:200_000]
            except OSError:
                report.unknown_license_files.append(str(path))
                continue
            detected = "UNKNOWN"
            matched_by = "filename"
            for pattern, spdx in _SPDX_HINTS:
                if pattern.search(text):
                    detected = spdx
                    matched_by = "text"
                    break
            report.hits.append(LicenseHit(path=str(path), spdx=detected, matched_by=matched_by))
    return report
