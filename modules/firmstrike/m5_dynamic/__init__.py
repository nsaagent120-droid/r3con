"""M5 — dynamic analysis & fuzzing.

Phase 13: ``fuzz.build_fuzz_plan`` produces a seed/target campaign plan
with an honest afl-fuzz availability gate — planning only.
"""

from modules.firmstrike.m5_dynamic.fuzz import build_fuzz_plan

__all__ = ["build_fuzz_plan"]
