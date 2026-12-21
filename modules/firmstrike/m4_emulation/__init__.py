"""M4 — emulation (qemu): readiness assessment before any run.

Phase 13: ``readiness.assess`` maps ELF → required qemu-user binary and
gates honestly (``ready`` / ``blocked`` / ``unsupported``).
"""

from modules.firmstrike.m4_emulation.readiness import QEMU_USER, assess, decide

__all__ = ["QEMU_USER", "assess", "decide"]
