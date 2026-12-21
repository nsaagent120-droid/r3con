"""M12 attack planning — Phase 7.

Scope-gated attack *planning* (never execution): stage planners, exploit
chain assembly, inert proof payloads and test-window timing. Everything
here runs offline and is policy-gated on the signed scope.
"""

from modules.firmstrike.m12_attack_planning import (
    chain,
    payload,
    planner,
    timing,
)
from modules.firmstrike.m12_attack_planning.chain import ExploitChain, build_chain
from modules.firmstrike.m12_attack_planning.planner import AttackPlan, Stage, plan_attack
from modules.firmstrike.m12_attack_planning.timing import TimingWindow, next_window

__all__ = [
    "AttackPlan",
    "ExploitChain",
    "Stage",
    "TimingWindow",
    "build_chain",
    "chain",
    "next_window",
    "payload",
    "plan_attack",
    "planner",
    "timing",
]
