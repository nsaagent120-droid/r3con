"""M1 — hardware & logical acquisition: flashrom, UART, SCPI, OTA MITM.

Phase 13 adds the offline half: image intake, hashing, double-read
verification and chain-of-custody records (``intake.py``).
"""

from modules.firmstrike.m1_acquisition.intake import (
    classify_image,
    compare_reads,
    hash_image,
    intake_record,
    save_record,
)

__all__ = ["classify_image", "compare_reads", "hash_image", "intake_record", "save_record"]
