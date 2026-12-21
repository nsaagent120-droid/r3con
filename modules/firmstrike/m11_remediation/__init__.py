"""M11 remediation — Phase 6.

Strategy selection, candidate patch generators (config, crypto, OTA,
binary, key-rotation), sandbox build verification, regression checks and
rollback plans with integrity-verified backups.
"""

from modules.firmstrike.m11_remediation import (
    binary_patch,
    config_fix,
    crypto_migration,
    ota_checklist,
    regression_runner,
    rollback_plan,
    sandbox_build,
    strategy_selector,
)
from modules.firmstrike.m11_remediation.strategy_selector import (
    RemediationStrategy,
    select_strategy,
)

__all__ = [
    "RemediationStrategy",
    "binary_patch",
    "config_fix",
    "crypto_migration",
    "ota_checklist",
    "regression_runner",
    "rollback_plan",
    "sandbox_build",
    "select_strategy",
    "strategy_selector",
]
