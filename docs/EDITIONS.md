# Éditions r3con — Community/Pro (publique) et Enterprise (commerciale)

> **Modèle retenu** : option A — open-core à deux dépôts.
> Décision actée : le cœur public est le socle unique ; l'édition Enterprise
> est un **paquet séparé** qui s'y greffe via l'API d'extension publique
> (`docs/EXTENSION_API.md`). Aucun fork divergent.

---

## 1. Vue d'ensemble

| | **r3con Community/Pro** | **r3con-enterprise** |
|---|---|---|
| **Dépôt** | `r3con` — public | `r3con-enterprise` — privé |
| **Licence** | Apache-2.0 *(voir §6 — migration depuis MIT)* | Commerciale propriétaire (contrat de licence signé) |
| **Prix** | Gratuit, open source | Payant (par siège / flotte) |
| **Public** | Chercheurs, CTF, bug bounty, curieux | SOC, entreprises, cabinets d'audit |
| **Installation** | `pip install r3con` | `pip install r3con r3con-enterprise` + fichier de licence signé |
| **Dépendance** | aucune | dépend du cœur public (version min. fixée) |
| **Clé de licence** | aucune | Ed25519, validation hors-ligne |

**Règle cardinale** : aucun code Enterprise n'existe dans le dépôt public —
pas de fichier mort, pas de `if license:` contournable, pas de feature
bridée. Le build public est *dépourvu* de fonctionnalités Enterprise, pas
*bridé*. Les fonctions payantes ne peuvent donc pas être « déverrouillées »
en patchant le binaire public.

> **Variante locale « Unifiée » (hors distribution)** : pour un usage
> strictement personnel, un bundle local peut assembler les deux éditions
> et les chiffrer (AES-256-GCM + scrypt) avec authentification par mot de
> passe. Il n'est jamais publié ni distribué et vit dans un dépôt local
> séparé (`r3con-unified/`).

---

## 2. Matrice des capacités

### Inclus dans Community/Pro (public)

- 47 capacités d'analyse : binaire (checksec, ROP, gadgets), firmware
  (binwalk, Trivy/Grype/cve-bin-tool hors-ligne), APK (jadx/apktool),
  réseau passif (tshark/zeek), secrets, SAST source.
- Profils d'analyse (quick/deep/full/binary/firmware/apk/network/…).
- Workspaces fédérés, cache, agent autonome OODA, fuzzing lab local.
- API REST locale (`core/api.py`) + dashboard.
- API d'extension publique v1.0 (`core/extensions.py`).
- Intégration FIRMSTRIKE v0.14.0 (`modules/firmstrike/`) et installeur
  d'outils (`scripts/install_all_tools.sh`) : présents dans le dépôt de
  développement, publiés avec la prochaine release.

### Ajouté par Enterprise (privé)

| Domaine | Capacité Enterprise |
|---|---|
| **Identité** | SSO (OIDC/SAML), RBAC multi-rôles, API keys par équipe |
| **Fleet** | Flotte de sondes : déploiement, inventaire, télémétrie agrégée |
| **Conformité** | Exports SOC 2 / ISO 27001 / ANSSI, politiques de rétention, résidence des données |
| **Audit central** | Journalisation centralisée, horodatage signé, rapports multi-clients, tampons d'audit |
| **Intégrations SI** | Splunk, Sentinel, Jira/ServiceNow, webhooks signés |
| **Air-gapped** | Mise à jour de bases CVE signées, installation hors-ligne complète |
| **Support** | SLA, support prioritaire, correctifs de sécurité privés |

> Les capacités Enterprise sont **interdites de dépôt public**. Un besoin
> d'« autorisation » côté public ne peut jamais impliquer de la logique
> commerciale — seulement des points d'extension.

---

## 3. Politique de marque et de nommage

- `r3con` (sans suffixe) désigne **toujours** l'édition publique.
- `r3con Enterprise` / `r3con-enterprise` désignent le produit commercial.
- Le CLI reste `r3con` dans les deux cas ; les commandes Enterprise sont
  ajoutées par l'extension (elles apparaissent sous `r3con enterprise …`).
- Le banner public ne mentionne pas l'édition commerciale.
- Le nom de domaine, le logo et le dépôt public appartiennent au projet ;
  aucune tierce partie ne peut vendre « r3con Enterprise » sans contrat.

---

## 4. Règles de séparation (check-list de revue)

Avant toute fusion dans le dépôt public, vérifier :

1. ✅ Le diff ne contient **aucune** référence à la licence commerciale,
   à un client, à un contrat ou au paquet `r3con_enterprise`.
2. ✅ Aucun symbole `LicenseGate`, `billing`, `customer`, `entitlement`
   dans le code public.
3. ✅ Les points d'ancrage Enterprise passent **exclusivement** par
   `core/extensions.py` (hooks du contrat v1.0).
4. ✅ Toute dépendance ajoutée au public est compatible Apache-2.0
   (aucun copyleft fort : pas de GPL/AGPL dans les dépendances *directes*).
5. ✅ Les tests publics n'activent jamais une extension Enterprise.
6. ✅ La doc publique (`docs/`) ne documente pas de fonctionnalité payante.

Côté dépôt privé, vérifier :

1. ✅ Le paquet ne **duplique** pas de code du cœur — il en dépend
   (`r3con>=8.17`).
2. ✅ Chaque release Enterprise énumère la version exacte du cœur public
   qu'elle encapsule.
3. ✅ L'audit de licences (`pip-licenses`) est exécuté à chaque release :
   **aucun copyleft** dans le paquet distribué (voir §7).

---

## 5. Livraison et builds

| | Community/Pro | Enterprise |
|---|---|---|
| **CI** | `ci-community.yml` : tests, lint, build sdist/wheel public | `ci-enterprise.yml` : tests (avec cœur public épinglé), audit licences, build wheel privé |
| **Publication** | PyPI public + GitHub Releases | Distribution privée (wheel signé, dépôt privé) |
| **Versionnement** | SemVer public (`8.17.0`) | SemVer privé (`1.0.0+ent`), grille de compatibilité cœur ↔ enterprise |
| **SBOM** | `syft` + `pip-licenses` publiés avec chaque release | SBOM signé joint au contrat client |

Grille de compatibilité (à maintenir dans le CHANGELOG Enterprise) :

| Cœur public | Enterprise |
|---|---|
| 8.17.x | 1.0.x |

---

## 6. Licences

### 6.1 Cœur public : Apache-2.0

Le projet a historiquement été publié sous **MIT** (`LICENSE`, `pyproject.toml`).
La décision retenue pour l'édition publique est **Apache-2.0**, pour trois raisons :

1. **Clause de brevets explicite** (§3) : chaque contributeur accorde une
   licence de brevets — protection essentielle pour un produit de sécurité
   utilisé en entreprise.
2. **Marque préservée** (§6) : le nom et le logo ne sont pas concédés —
   cohérent avec la marque « r3con Enterprise » commerciale.
3. **Compatibilité open-core** : l'ajout de modules propriétaires par-dessus
   est propre et documenté.

Migration MIT → Apache-2.0 :

- ⚠️ Nécessite l'accord de **tous** les contributeurs existants
  (relicensing). Si le projet n'a qu'un auteur ou que tous les
  contributeurs ont signé un CLA/DCO, la bascule est immédiate.
- Concrètement : remplacer `LICENSE`, mettre à jour
  `license = {text = "Apache-2.0"}` dans `pyproject.toml`, ajuster les
  classifiers, ajouter les en-têtes Apache aux fichiers sources si
  souhaité (recommandé pour un produit commercial dérivé).
- À faire valider juridiquement avant publication commerciale.

### 6.2 Enterprise : commerciale propriétaire

- Texte de licence à faire rédiger/valider par un professionnel du droit.
- Mécanisme technique : licence **Ed25519 signée**, vérifiée hors-ligne
  (voir squelette `r3con-enterprise`). La clé publique est embarquée ; la
  clé privée de signature ne quitte jamais la machine d'émission.
- Modèle recommandé : licence par client (nom, siège, fonctionnalités,
  date d'expiration, grôle de compatibilité cœur), pas de « phone home »
  obligatoire — la validation est locale ; le télémétrique est opt-in.

### 6.3 Dépendances

- Cœur public : dépendances directes sous BSD/MIT/Apache uniquement.
- Enterprise : **audit bloquant** à chaque release — tout paquet GPL/AGPL
  (et tout outil copyleft *bundlé* dans l'installeur commercial) est exclu.

---

## 7. Audit de licences

À chaque release (les deux éditions) :

```bash
pip-licenses --format=json --with-authors --with-urls > sbom/licenses.json
syft dir:. -o cyclonedx-json > sbom/sbom.cdx.json
# Enterprise : échec si une dépendance est copyleft
grep -Ei '"license": "(AGPL|GPL|LGPL)' sbom/licenses.json && exit 1
```

Résultat joint à la release : SBOM (CycloneDX) + tableau des licences
(`pip-licenses`). Le paquet Enterprise ne peut pas être publié si l'audit
échoue (règle bloquante dans `ci-enterprise.yml`).

---

## 8. Feuille de route de séparation

| Étape | État |
|---|---|
| 1. API d'extension publique v1.0 (`core/extensions.py`) | ✅ fait (8.17.0) |
| 2. CLI `r3con extensions` + tests (24) | ✅ fait |
| 3. Ce document (`docs/EDITIONS.md`) | ✅ fait |
| 4. Doc contrat (`docs/EXTENSION_API.md`) | ✅ fait |
| 5. Squelette `r3con-enterprise` (dépôt privé séparé) | ✅ créé (35 tests verts) |
| 6. Licence signée Ed25519 + `LicenseGate` (Enterprise) | ✅ créé (18 tests licence) |
| 7. CI séparées + audit licences bloquant | ✅ workflow `ci-enterprise.yml` + `scripts/audit_licenses.py` prêts (à activer à l'hébergement) |
| 8. Dépôt public avec historique curaté (pas le WIP actuel) | ⏳ à créer — **jamais** un push du working tree WIP |
| 9. Rotation des tokens GitHub exposés | ⏳ **action utilisateur urgente** |
| 10. Validation juridique des deux licences | ⏳ action utilisateur |
