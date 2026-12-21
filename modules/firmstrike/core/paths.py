"""Emplacements disque du module FIRMSTRIKE (intégré à r3con).

Tout vit sous ``R3CON_FIRMSTRIKE_HOME`` (défaut ``~/.r3con/firmstrike``) afin
que r3con n'écrive jamais hors de son propre répertoire. ``FIRMSTRIKE_HOME``
reste accepté pour compatibilité avec l'amont.
"""

from __future__ import annotations

import os
from pathlib import Path


def firmstrike_home() -> Path:
    """Return the FIRMSTRIKE home directory (not created by this function)."""
    override = os.environ.get("R3CON_FIRMSTRIKE_HOME") or os.environ.get("FIRMSTRIKE_HOME")
    if override:
        return Path(override).expanduser()
    return Path.home() / ".r3con" / "firmstrike"


def audit_log_path() -> Path:
    """Journal d'audit chaîné (JSONL), un seul fichier append-only."""
    override = os.environ.get("R3CON_FIRMSTRIKE_AUDIT")
    if override:
        return Path(override).expanduser()
    return firmstrike_home() / "audit.jsonl"


def evidence_dir() -> Path:
    """Return the local evidence store directory."""
    return firmstrike_home() / "evidence"


def evidence_index_path() -> Path:
    """Index JSON des preuves (id, sha256, taille, nom d'origine)."""
    return firmstrike_home() / "evidence" / "index.json"
