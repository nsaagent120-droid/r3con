"""M13 release gates — Phase 9.

Security regression gating for CI (Feature 2) and OTA release deltas
(Feature 3): findings are compared across releases by *stable content
keys* (scan-session ids change, identities do not).
"""

from modules.firmstrike.m13_release.delta import (
    ReleaseDelta,
    build_delta,
    render_markdown,
)
from modules.firmstrike.m13_release.regress import (
    FindingRecord,
    RegressionGate,
    compare_finding_sets,
    findings_from_scan,
    load_baseline,
    save_baseline,
    stable_key,
)

__all__ = [
    "FindingRecord",
    "RegressionGate",
    "ReleaseDelta",
    "build_delta",
    "compare_finding_sets",
    "findings_from_scan",
    "load_baseline",
    "render_markdown",
    "save_baseline",
    "stable_key",
]
