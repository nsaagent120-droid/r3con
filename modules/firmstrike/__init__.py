"""FIRMSTRIKE — analyse offensive, validation d'exploit et remédiation.

Code amont : https://github.com/nsaagent120-droid/FIRMWARELAB (Apache-2.0),
v0.14.0, vendu dans r3con comme sous-système (voir ``docs/FIRMSTRIKE.md``).

Modules embarqués (v0.14.0) :

- ``m1_acquisition`` — intake, provenance et périmètre des images ;
- ``m2_static``   — triage, extraction, secrets, checksec, CVE, SBOM, scope ;
- ``m3_reverse``  — architecture, motifs crypto, endpoints, flow, cwe_checker ;
- ``m4_emulation``— préparation d'émulation QEMU (readiness, fail-closed) ;
- ``m5_dynamic``  — planification de fuzzing (sans exécution réseau) ;
- ``m6_crypto``   — classification de conteneurs, XOR/DVAR, matériel de clé, diff flash ;
- ``m7_network``  — collecte de surface réseau documentaire ;
- ``m8_exploit``  — triage d'exploitabilité (décision, pas d'action) ;
- ``m9_reporting``— ETSI/IEC 62443, licences, SARIF, STIX, avis, rapport HTML ;
- ``m10_validation`` — PoC filigranés, validateur policy-gated, crash, kill switch, jetons signés ;
- ``m11_remediation`` — correctifs candidats, vérif build, rollback ;
- ``m12_attack_planning`` — chaîne d'exploitation, plan par étapes, threat model STRIDE ;
- ``m13_release`` — graphe de cycle de vie, porte de régression CI, delta OTA.

Cœur embarqué : ``tokens`` (jetons signés ``fs2.``), ``two_person`` (règle des
deux personnes), ``lifecycle`` (graphe des constats), ``attestation``
(attestation honnête des outils), ``plugins``/``plugin_host`` (registre de
plugins licence-safe avec isolation des plugins copyleft).

Non embarqué volontairement : ``core.db``/``core.orchestrator`` (SQLAlchemy) et
``aial`` (routeur LLM) — remplacés respectivement par le journal JSONL de
``core.audit`` et par ``core.ai_engine`` de r3con.
"""

from __future__ import annotations

__version__ = "0.14.0+r3con"

__all__ = ["__version__"]
