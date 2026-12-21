"""Exploit chain assembly (M12).

Links findings into a prerequisite-ordered chain: leaks feed bypasses,
bypasses feed execution steps. The builder reports honestly when the
chain is incomplete (a missing precondition is never hand-waved).
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

# kind -> (stage id prefix, requires the output of these stage prefixes)
_ORDER: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("secret", ()),
    ("weak_config", ()),
    ("exposed_service", ()),
    ("vuln", ()),
    ("auth_bypass", ("secret",)),
    ("rce", ("auth_bypass",)),
)

_RANK: dict[str, int] = {
    "secret": 10,
    "weak_config": 20,
    "exposed_service": 30,
    "vuln": 40,
    "auth_bypass": 60,
    "rce": 80,
}


@dataclass(frozen=True)
class ChainStep:
    """One link in the exploit chain."""

    finding_id: str
    kind: str
    rank: int
    requires: tuple[str, ...]  # kinds this step depends on
    satisfied: bool  # all required kinds present earlier in the chain

    def as_dict(self) -> dict[str, object]:
        """JSON view."""
        return {
            "finding_id": self.finding_id,
            "kind": self.kind,
            "rank": self.rank,
            "requires": list(self.requires),
            "satisfied": self.satisfied,
        }


@dataclass(frozen=True)
class ExploitChain:
    """An ordered chain with honest completeness reporting."""

    steps: tuple[ChainStep, ...]

    @property
    def complete(self) -> bool:
        """True when every step's prerequisites appear earlier."""
        return bool(self.steps) and all(step.satisfied for step in self.steps)

    @property
    def blockers(self) -> tuple[str, ...]:
        """Finding ids whose prerequisites are missing."""
        return tuple(step.finding_id for step in self.steps if not step.satisfied)

    def as_dict(self) -> dict[str, object]:
        """JSON view (report contract)."""
        return {
            "steps": [step.as_dict() for step in self.steps],
            "complete": self.complete,
            "blockers": list(self.blockers),
            "length": len(self.steps),
        }

    def save(self, path: Path) -> Path:
        """Persist the chain as JSON."""
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.as_dict(), indent=2) + "\n", encoding="utf-8")
        return path


def _requires_for(kind: str) -> tuple[str, ...]:
    for candidate, requires in _ORDER:
        if candidate == kind:
            return requires
    return ()


def _rank_for(kind: str) -> int:
    return _RANK.get(kind, 50)


def build_chain(findings: list[tuple[str, str]] | tuple[tuple[str, str], ...]) -> ExploitChain:
    """Order ``(finding_id, kind)`` pairs into a prerequisite chain.

    Steps sort by rank (leaks → config → service → vuln → bypass → rce);
    a step is ``satisfied`` only when every required kind already appears
    among the *earlier* steps — missing preconditions surface as blockers.
    """
    ordered = sorted(findings, key=lambda pair: (_rank_for(pair[1]), pair[0]))
    seen_kinds: set[str] = set()
    steps: list[ChainStep] = []
    for finding_id, kind in ordered:
        requires = _requires_for(kind)
        satisfied = all(req in seen_kinds for req in requires)
        steps.append(
            ChainStep(
                finding_id=finding_id,
                kind=kind,
                rank=_rank_for(kind),
                requires=requires,
                satisfied=satisfied,
            )
        )
        seen_kinds.add(kind)
    return ExploitChain(steps=tuple(steps))
