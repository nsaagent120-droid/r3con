"""Lightweight flow tracing without a disassembler (M3, Phase 3).

Without Ghidra/radare2 the honest fallback is *symbol flow*: parse the
ELF symbol/dynamic tables (via lief when present, else skip) and report
defined ↔ undefined relationships as edges. This is explicitly labelled
``symbol-flow`` — never presented as a real call graph.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from modules.firmstrike.m3_reverse.ghidra_headless import GhidraResult


@dataclass
class FlowEdge:
    """One directed relationship (caller-ish → callee-ish)."""

    src: str
    dst: str
    kind: str  # "imports" | "calls"

    def as_dict(self) -> dict[str, str]:
        """JSON-friendly view."""
        return {"src": self.src, "dst": self.dst, "kind": self.kind}


@dataclass
class FlowTrace:
    """Nodes + edges of the traced flow (method is always stated)."""

    path: str
    method: str = "unavailable"  # "symbol-flow" | "ghidra" | "unavailable"
    nodes: list[str] = field(default_factory=list)
    edges: list[FlowEdge] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, object]:
        """JSON-friendly view."""
        return {
            "path": self.path,
            "method": self.method,
            "nodes": list(self.nodes),
            "edges": [edge.as_dict() for edge in self.edges],
            "notes": list(self.notes),
        }


def _symbol_flow(path: Path) -> FlowTrace | None:
    """Build import → binary edges from the ELF symbol tables (lief)."""
    try:
        import lief
    except ImportError:  # pragma: no cover - optional extra
        return None
    try:
        parsed: object = lief.parse(str(path))
    except Exception:
        return None
    if not isinstance(parsed, lief.ELF.Binary):
        return None

    defined = sorted({str(s.name) for s in parsed.symbols if str(s.name)})
    imported = sorted({str(s.name) for s in parsed.imported_symbols if str(s.name)})
    # strip ELF symbol-version suffixes like "memcpy@@GLIBC_2.2.5"
    imported = [name.split("@")[0] for name in imported]
    imported = sorted(set(imported))

    nodes = sorted(set(defined) | set(imported))
    edges = [FlowEdge(src="<imports>", dst=name, kind="imports") for name in imported[:500]]
    return FlowTrace(
        path=str(path),
        method="symbol-flow",
        nodes=nodes[:2000],
        edges=edges,
        notes=[
            "symbol-flow only: real call graph requires Ghidra/radare2 "
            "(not installed — see notes from run_headless)"
        ],
    )


def trace(path: Path, *, ghidra: GhidraResult | None = None) -> FlowTrace:
    """Trace flow for ``path``: Ghidra result when available, else symbols.

    When neither engine produced data the result is ``method=unavailable``
    with an explicit note — callers must not render it as an analysis.
    """
    if ghidra is not None and ghidra.available and ghidra.functions:
        nodes = sorted(set(ghidra.functions) | set(ghidra.imports))
        edges = [
            FlowEdge(src="<imports>", dst=name, kind="imports")
            for name in sorted(set(ghidra.imports))
        ]
        return FlowTrace(
            path=str(path),
            method="ghidra",
            nodes=nodes,
            edges=edges,
            notes=["derived from Ghidra headless export"],
        )

    flow = _symbol_flow(path)
    if flow is not None:
        if ghidra is not None and not ghidra.available:
            flow.notes.extend(ghidra.notes)
        return flow

    return FlowTrace(
        path=str(path),
        method="unavailable",
        notes=["no symbol data and no disassembler available — flow not traced"],
    )
