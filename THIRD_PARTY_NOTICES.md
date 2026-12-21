# Third-party notices

r3con est distribué sous licence MIT (voir `LICENSE`). Certains composants
intégrés proviennent de projets tiers et conservent leur licence d'origine.

## FIRMSTRIKE

- **Projet** : FIRMSTRIKE (`nsaagent120-droid/FIRMWARELAB`)
- **Version intégrée** : 0.14.0
- **Licence** : Apache License 2.0
- **Emplacement** : `modules/firmstrike/`
- **Texte de licence** : `modules/firmstrike/LICENSE`
- **Utilisation** : sous-système d'analyse firmware (triage, secrets, SBOM,
  crypto, reporting, PoC inertes, planification), pont
  `modules/integration/firmstrike_bridge.py`, CLI `r3con firmstrike`.

Le code FIRMSTRIKE a été adapté à r3con (imports, stockage, journal d'audit).
Les fichiers de licence et d'attribution doivent être conservés lors de toute
redistribution.

## Dépendances Python

Les dépendances déclarées dans `pyproject.toml` (click, rich, requests et
extras optionnels) conservent leurs licences respectives. L'audit de
distribution peut être lancé avec :

```bash
python scripts/audit_licenses.py dist/sbom/licenses.json
```
