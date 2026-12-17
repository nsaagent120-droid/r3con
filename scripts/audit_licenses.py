#!/usr/bin/env python3
"""Audit de licences — r3con Community/Pro (et Enterprise).

Refuse toute dépendance à copyleft fort (GPL/AGPL) ou faible (LGPL) dans le
paquet distribué. À brancher en CI avant publication.

Usage :
    pip-licenses --format=json > sbom/licenses.json
    python scripts/audit_licenses.py sbom/licenses.json

Sortie : code 0 si conforme, 1 si violation (CI bloquante).
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

FORBIDDEN = re.compile(r"\b(A?GPL|LGPL|GNU\s+General\s+Public|GNU\s+Lesser)\b", re.I)
ALLOWED_ALWAYS = {"r3con-enterprise"}


def normalize(license_text: str) -> str:
    return (license_text or "").strip()


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: audit_licenses.py <licenses.json>")
        return 2
    path = Path(sys.argv[1])
    if not path.exists():
        print(f"[audit] fichier introuvable : {path}")
        return 2
    try:
        packages = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        print(f"[audit] JSON invalide : {exc}")
        return 2

    violations = []
    for package in packages:
        name = package.get("Name", "?")
        license_text = normalize(package.get("License", ""))
        if name in ALLOWED_ALWAYS:
            continue
        if FORBIDDEN.search(license_text):
            violations.append((name, license_text))

    if violations:
        print("[audit] ÉCHEC : dépendances copyleft détectées :")
        for name, license_text in violations:
            print(f"  - {name}: {license_text}")
        print("[audit] Le paquet Enterprise ne peut pas être publié.")
        return 1

    print(f"[audit] OK : {len(packages)} paquet(s), aucun copyleft détecté.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
