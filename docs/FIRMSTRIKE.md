# FIRMSTRIKE — sous-système d'analyse offensive intégré à r3con

> Provenance : [`nsaagent120-droid/FIRMWARELAB`](https://github.com/nsaagent120-droid/FIRMWARELAB)
> (projet **FIRMSTRIKE**, `v0.14.0`, licence **Apache-2.0**).
> Code vendu dans `modules/firmstrike/`, adapté à r3con (imports, stockage,
> journal d'audit) et utilisé par la CLI `r3con firmstrike` ainsi que par
> `r3con report salomon-audit --deep`.

## 1. Ce qui est intégré

| Module vendu | Rôle | Utilisé par r3con pour |
| --- | --- | --- |
| `m1_acquisition` | intake, provenance et périmètre des images | cadrage fail-closed des scans |
| `m2_static` | triage, extraction, secrets, checksec, CVE, SBOM, scope | analyse d'image et de racine, secrets, SBOM |
| `m3_reverse` | architecture, motifs crypto, endpoints, flow, cwe_checker | crypto faible, endpoints, indices de reverse |
| `m4_emulation` | préparation d'émulation QEMU (readiness, fail-closed) | plan d'émulation sans exécution |
| `m5_dynamic` | planification de fuzzing (sans exécution réseau) | plan de fuzzing |
| `m6_crypto` | conteneurs, XOR/DVAR, matériel de clé, diff flash | détection de clés et de conteneurs |
| `m7_network` | collecte de surface réseau documentaire | inventaire de surface sans trafic |
| `m8_exploit` | triage d'exploitabilité (décision, pas d'action) | triage des constats |
| `m9_reporting` | ETSI EN 303 645, IEC 62443, licences, SARIF, STIX, avis | conformité, exports, licences copyleft |
| `m10_validation` | PoC filigranés, validateur policy-gated, crash, kill switch, jetons signés | pack PoC inertes |
| `m11_remediation` | stratégies de correctif, checklist OTA, rollback | plan de remédiation (sans exécution) |
| `m12_attack_planning` | chaîne d'exploitation + plan par étapes, threat model STRIDE | offre `intrusion`/`reverse` (planification seule) |
| `m13_release` | cycle de vie, porte de régression CI, delta OTA | comparaison de versions |
| `core.tokens` | jetons de confirmation signés `fs2.` (HMAC, TTL, usage unique) | confirmation d'actions sensibles |
| `core.two_person` | règle des deux personnes (2 approbateurs distincts, fail-closed) | écritures flash |
| `core.lifecycle` | graphe de cycle de vie des constats | suivi détecté → corrigé → vérifié |
| `core.attestation` | attestation honnête de la disponibilité des outils | transparence des limites |
| `core.plugins` / `core.plugin_host` | registre de plugins licence-safe (copyleft isolé en sous-processus) | extension contrôlée |

**Non embarqué volontairement :**

- `core.db` / `core.orchestrator` (SQLAlchemy, Alembic) — r3con n'a pas ces
  dépendances ; le journal d'audit est un **JSONL append-only** et le magasin
  de preuves un **index JSON** (voir §4) ;
- `aial` (routeur LLM multi-fournisseurs) — r3con possède déjà
  `core/ai_engine.py` ; importer un second routeur aurait dupliqué la
  politique IA et les budgets ;
- les tests amont et les migrations Alembic.

## 2. Adaptation r3con

| Amont | r3con |
| --- | --- |
| imports `firmstrike.*` | `modules.firmstrike.*` |
| `firmstrike.tools.yaml` à la racine | `modules/firmstrike/data/firmstrike.tools.yaml` |
| `FIRMSTRIKE_HOME` | `R3CON_FIRMSTRIKE_HOME` (défaut `~/.r3con/firmstrike`) |
| audit en base SQLAlchemy | `~/.r3con/firmstrike/audit.jsonl` (SHA-256 chaîné + GPG) |
| evidence en base | `~/.r3con/firmstrike/evidence/` + `index.json` |
| CLI Typer | groupe Click `r3con firmstrike` |

Variables d'environnement acceptées :

- `R3CON_FIRMSTRIKE_HOME` (racine des données) ;
- `R3CON_FIRMSTRIKE_AUDIT` (chemin du journal d'audit) ;
- `R3CON_FIRMSTRIKE_TOOLS_YAML` (registre d'outils) ;
- `R3CON_FIRMSTRIKE_POLICY` / `R3CON_FIRMSTRIKE_SCOPE` (politique et périmètre).

## 3. Utilisation

```bash
# Provenance et périmètre de l'intégration
r3con firmstrike about

# Analyse directe d'une image (hors ligne)
r3con firmstrike scan firmware.bin
r3con firmstrike scan firmware.bin --extract /tmp/fw-extract --json-output

# Analyse d'une racine déjà extraite (mode principal après unblob)
r3con firmstrike root /tmp/fw-extract

# Chaîne d'exploitation + plan par étapes (aucune exécution)
r3con firmstrike plan rapport.json

# Remédiation + checklist OTA
r3con firmstrike remediate rapport.json --output out/

# PoC inertes filigranés
r3con firmstrike poc rapport.json --output out/poc

# Exports STIX 2.1 / SARIF 2.1.0
r3con firmstrike export rapport.json --format stix --output bundle.json
r3con firmstrike export rapport.json --format sarif --output results.sarif

# Conformité ETSI EN 303 645 / IEC 62443
r3con firmstrike compliance rapport.json

# Périmètre signé (fail-closed) : code de sortie 3 si refus
r3con firmstrike policy --action network.scan --target 192.0.2.10

# Journal d'audit chaîné : code de sortie 4 si chaîne cassée
r3con firmstrike audit
```

Dans `r3con report salomon-audit … --deep`, FIRMSTRIKE est appelé
automatiquement sur la racine extraite (`scan_root`, borné à 2000 fichiers) :

- les constats secrets / crypto / clés / licences sont fusionnés aux constats
  r3con (valeur jamais recopiée, empreinte SHA-256 tronquée seulement) ;
- le rapport §4 affiche une ligne « Analyse FIRMSTRIKE » ;
- pour les offres `intrusion` et `reverse`, un tableau « Chaîne
  d'exploitation planifiée » et un tableau « Plan par étapes » sont ajoutés,
  avec la mention explicite qu'**aucune action n'est exécutée**.

## 4. Journal d'audit et preuves

- `AuditLogger` écrit une ligne JSON par action : `hash = SHA-256(champs +
  hash précédent)`, signature détachée GPG du hash. `verify()` rejoue la
  chaîne et revérifie chaque signature ; toute modification, suppression ou
  signature forgée est détectée. `sign=False` conserve la chaîne sans GPG et
  l'indique honnêtement.
- `EvidenceStore` copie les preuves sous `<home>/evidence/<scan_id>/`, avec
  SHA-256 recalculé à chaque lecture (`get` lève `EvidenceIntegrityError` si
  le fichier a été altéré).

## 5. Périmètre et limites

- **Tout est hors ligne** : aucune commande de ce groupe n'ouvre de socket ;
  `m12_attack_planning` ne fait que produire des étapes, jamais exécutées.
- Le `PolicyEngine` est **fail-closed** : sans `authorized.yaml` signé GPG et
  non expiré, toute action dépendante du périmètre est refusée (`DENY`).
  Les exemples fournis (`modules/firmstrike/data/*.example`) ne sont pas des
  autorisations.
- Aucun outil n'est installé ni téléchargé : les binaires absents
  (Ghidra, QEMU, Grype…) dégradent en repli interne, et le rapport indique
  « non exécuté » au lieu de simuler un résultat.
- Les PoC générés sont **inertes et filigranés** (sonde bénigne, pas
  d'exploit armé) ; ils ne constituent pas une validation d'exploitabilité.
- La chaîne d'exploitation est **théorique** : un maillon « manquant »
  interdit de conclure à une compromission.

## 6. Tests

```bash
.venv/bin/python -m pytest tests/test_firmstrike_integration.py -q
```

La suite couvre le mapping des constats, la chaîne et le plan, les exports
STIX/SARIF, les matrices ETSI/IEC, la remédiation, les PoC filigranés,
l'absence de fuite de secrets dans `scan_image`/`scan_root`, le journal
d'audit (détection d'altération), la politique fail-closed et le rendu du
rapport SALOMON.
