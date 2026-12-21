"""HTML report generation (M9, Phase 2).

Stdlib-only templating with ``html.escape`` (documented in
docs/licenses.md: no template-engine dependency in the core). PDF export
uses weasyprint when installed (SUB), otherwise the HTML is the deliverable.
"""

from __future__ import annotations

import contextlib
import html
import json
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from modules.firmstrike.core.findings import FindingDraft
from modules.firmstrike.m9_reporting.etsi_mapper import ComplianceMatrix

_CSS = """
:root { --bg:#0f1419; --card:#1a2332; --fg:#e6edf3; --muted:#8b98a5;
        --critical:#ff5c5c; --high:#ff9f43; --medium:#f6e05e; --low:#5bc0eb;
        --info:#8b98a5; --pass:#3fb950; --fail:#ff5c5c; --na:#8b98a5; }
* { box-sizing:border-box; }
body { font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;
       background:var(--bg); color:var(--fg); margin:0; padding:2rem; }
h1,h2,h3 { font-weight:600; }
h1 { border-bottom:2px solid #30363d; padding-bottom:.5rem; }
h2 { margin-top:2.5rem; color:#c9d1d9; }
.card { background:var(--card); border-radius:8px; padding:1.25rem; margin:1rem 0; }
table { width:100%; border-collapse:collapse; font-size:.92rem; }
th,td { text-align:left; padding:.55rem .75rem; border-bottom:1px solid #30363d; }
th { color:var(--muted); text-transform:uppercase; font-size:.75rem; letter-spacing:.06em; }
.badge { display:inline-block; padding:.15rem .55rem; border-radius:999px;
         font-size:.75rem; font-weight:700; text-transform:uppercase; }
.critical { background:var(--critical); color:#fff; }
.high { background:var(--high); color:#1a1a1a; }
.medium { background:var(--medium); color:#1a1a1a; }
.low { background:var(--low); color:#1a1a1a; }
.info { background:var(--info); color:#1a1a1a; }
.pass { color:var(--pass); font-weight:700; }
.fail { color:var(--fail); font-weight:700; }
.na { color:var(--na); }
.muted { color:var(--muted); }
code,pre { font-family:ui-monospace,Menlo,Consolas,monospace; font-size:.85rem; }
pre { background:#0d1117; padding:.75rem; border-radius:6px; overflow-x:auto; }
footer { margin-top:3rem; color:var(--muted); font-size:.8rem;
         border-top:1px solid #30363d; padding-top:1rem; }
"""


@dataclass
class ReportContext:
    """Everything the template needs to render one scan report."""

    firmware: str
    scan_id: str
    generated_at: str
    profile: str
    findings: list[FindingDraft]
    matrix: ComplianceMatrix
    methodology: list[str] = field(default_factory=list)
    evidence: list[dict[str, str]] = field(default_factory=list)
    scope_note: str = "local static analysis (no network actions)"
    triage_summary: dict[str, Any] | None = None


def _esc(value: object) -> str:
    return html.escape(str(value), quote=True)


def _severity_counts(findings: list[FindingDraft]) -> dict[str, int]:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    return counts


def render_html(context: ReportContext) -> str:
    """Render the full HTML report."""
    counts = _severity_counts(context.findings)
    parts: list[str] = [
        "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>",
        f"<title>FIRMSTRIKE report — {_esc(context.firmware)}</title>",
        f"<style>{_CSS}</style></head><body>",
        "<h1>FIRMSTRIKE Security Report</h1>",
        "<div class='card'>",
        f"<p><strong>Firmware:</strong> <code>{_esc(context.firmware)}</code><br>",
        f"<strong>Scan ID:</strong> <code>{_esc(context.scan_id)}</code><br>",
        f"<strong>Profile:</strong> {_esc(context.profile)}<br>",
        f"<strong>Generated:</strong> {_esc(context.generated_at)}<br>",
        f"<strong>Scope:</strong> {_esc(context.scope_note)}</p></div>",
        "<h2>1. Executive summary</h2><div class='card'>",
        f"<p>{len(context.findings)} finding(s): "
        f"<span class='badge critical'>{counts['critical']} critical</span> "
        f"<span class='badge high'>{counts['high']} high</span> "
        f"<span class='badge medium'>{counts['medium']} medium</span> "
        f"<span class='badge low'>{counts['low']} low</span> "
        f"<span class='badge info'>{counts['info']} info</span></p>",
    ]
    if context.triage_summary:
        triage_bits = " · ".join(f"{_esc(k)}: {_esc(v)}" for k, v in context.triage_summary.items())
        parts.append(f"<p class='muted'>{triage_bits}</p>")
    parts.append("</div>")

    parts.append("<h2>2. Findings by severity</h2>")
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    for finding in sorted(context.findings, key=lambda f: order.get(f.severity, 9)):
        parts.append(
            "<div class='card'>"
            f"<span class='badge {_esc(finding.severity)}'>{_esc(finding.severity)}</span> "
            f"<strong>{_esc(finding.title)}</strong> "
            f"<span class='muted'>({_esc(finding.module)} · {_esc(finding.kind)}"
            f"{' · ' + _esc(finding.cwe) if finding.cwe else ''})</span>"
            f"<p>{_esc(finding.description)}</p>"
        )
        if finding.secret_id:
            parts.append(
                f"<p class='muted'>secret_id: <code>&lt;REDACTED:"
                f"{_esc(finding.secret_id)}&gt;</code></p>"
            )
        if finding.details:
            parts.append(f"<pre>{_esc(json.dumps(finding.details, default=str))}</pre>")
        parts.append("</div>")

    parts.append("<h2>3. ETSI EN 303 645 compliance matrix</h2><div class='card'>")
    parts.append("<table><tr><th>Provision</th><th>Title</th><th>Status</th><th>Findings</th></tr>")
    for row in context.matrix.as_rows():
        status = str(row["status"])
        findings_cell = "; ".join(str(f) for f in row["findings"]) or "—"
        parts.append(
            f"<tr><td><code>{_esc(row['provision'])}</code></td>"
            f"<td>{_esc(row['title'])}</td>"
            f"<td class='{_esc(status)}'>{_esc(status.upper())}</td>"
            f"<td>{_esc(findings_cell)}</td></tr>"
        )
    parts.append("</table></div>")

    parts.append("<h2>4. Methodology</h2><div class='card'><ul>")
    for step in context.methodology:
        parts.append(f"<li>{_esc(step)}</li>")
    parts.append("</ul></div>")

    parts.append("<h2>5. Evidence</h2><div class='card'>")
    if context.evidence:
        parts.append("<table><tr><th>Item</th><th>SHA-256</th></tr>")
        for item in context.evidence:
            parts.append(
                f"<tr><td>{_esc(item.get('name', ''))}</td>"
                f"<td><code>{_esc(item.get('sha256', ''))}</code></td></tr>"
            )
        parts.append("</table>")
    else:
        parts.append("<p class='muted'>No evidence registered.</p>")
    parts.append("</div>")

    parts.append(
        "<footer>FIRMSTRIKE — white-hat firmware security platform. "
        "Generated offline; AI not used unless explicitly enabled.</footer>"
    )
    parts.append("</body></html>")
    return "".join(parts)


def write_report(context: ReportContext, out_dir: Path) -> Path:
    """Write ``report.html`` (and ``report.pdf`` when weasyprint exists)."""
    out_dir.mkdir(parents=True, exist_ok=True)
    html_path = out_dir / "report.html"
    html_path.write_text(render_html(context), encoding="utf-8")
    if shutil.which("weasyprint") is not None:
        # PDF is best-effort; HTML is the guaranteed deliverable.
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            subprocess.run(  # fixed argv list, no shell
                ["weasyprint", str(html_path), str(out_dir / "report.pdf")],
                check=False,
                capture_output=True,
                timeout=300,
            )
    return html_path
