# API d'extension r3con — Contrat public v1.0

> **Statut** : contrat stable, versionné sémantiquement.
> **S'applique à** : r3con Community/Pro ≥ 8.17.0 et tout paquet tiers (dont `r3con-enterprise`).

L'API d'extension est le **seul** point d'accroche garanti entre le cœur public
r3con et des paquets externes. Elle permet d'ajouter des commandes CLI, des
capacités et des enrichissements d'analyse **sans modifier le cœur** — c'est le
mécanisme sur lequel repose l'édition Enterprise (voir `docs/EDITIONS.md`).

---

## 1. Principes

| Principe | Garantie |
|---|---|
| **Stabilité** | `EXTENSION_API_VERSION` suit SemVer. Une extension déclarant une version majeure différente est refusée au chargement, jamais importée à moitié. |
| **Isolation** | Un hook qui lève une exception est journalisé puis ignoré. Une extension défectueuse ne peut **jamais** faire échouer une analyse du cœur. |
| **Additivité** | Les hooks évoluent par ajout. Le retrait d'un hook passe par un cycle de dépréciation documenté ici. |
| **Zéro réseau** | L'hôte ne fait aucun appel réseau pour charger une extension. |
| **Opt-out** | `R3CON_NO_EXTENSIONS=1` désactive tout chargement (utile en CI ou en environnement sensible). |

---

## 2. Découverte des extensions

Deux mécanismes, dans cet ordre :

1. **Entry points Python** (recommandé pour un paquet installé) :
   ```toml
   # pyproject.toml du paquet extension
   [project.entry-points."r3con.extensions"]
   my-ext = "my_ext:EXTENSION"
   ```
2. **Variable d'environnement** (développement / paquet non installé) :
   ```bash
   export R3CON_EXTENSIONS="my_ext,my_other_ext"   # modules importables
   ```
   Chaque module doit exposer un symbole `EXTENSION` (ou être lui-même un objet extension).

---

## 3. Écrire une extension

```python
# my_ext/__init__.py
import click
from core.extensions import Extension, ExtensionManifest, ExtensionContext, HookRegistry


class MyExt(Extension):
    manifest = ExtensionManifest(
        name="my-ext",
        version="1.0.0",
        api_version="1.0",        # doit rester compatible majeure avec le cœur
        edition="community",        # community | pro | enterprise
        description="Démo d'extension",
        capabilities=[{"name": "my-ext.thing", "edition": "community"}],
        license="Apache-2.0",
    )

    def register(self, hooks: HookRegistry, context: ExtensionContext) -> None:
        # 1. Ajouter une commande CLI
        @click.command("my-hello")
        def my_hello():
            click.echo(f"hello from my-ext (r3con {context.core_version})")

        hooks.on("cli.register", lambda group: group.add_command(my_hello))

        # 2. Enrichir les findings d'une analyse
        hooks.on("findings.enrich", self._enrich)

    def _enrich(self, findings):
        for f in findings:
            f.setdefault("tags", []).append("my-ext")
        return findings


EXTENSION = MyExt()
```

Installation puis utilisation :

```bash
pip install my-ext            # déclare l'entry point r3con.extensions
r3con extensions list         # doit afficher my-ext 1.0.0
r3con my-hello
```

---

## 4. Manifeste

`ExtensionManifest` (dataclass figée) :

| Champ | Type | Rôle |
|---|---|---|
| `name` | `str` | Identifiant alphanumérique (+ `-`/`_`). Uniques par paquet. |
| `version` | `str` | Version du paquet extension. |
| `api_version` | `str` | Version du **contrat** visé. Majeure incompatible ⇒ refus. |
| `edition` | `str` | `community` \| `pro` \| `enterprise` — métadonnée déclarative. |
| `capabilities` | `list[dict]` | Capacités exposées (affichées par `r3con extensions list`). |
| `license` | `str` | Licence du paquet (audit de conformité). |
| `description`, `homepage` | `str` | Métadonnées d'affichage. |

Règles de validation (bloquantes) :

- nom invalide (vide ou non alphanumérique) ;
- `api_version` de majeure différente de celle du cœur ;
- `edition` hors de `{community, pro, enterprise}`.

Un refus est **toujours** signalé dans `r3con extensions list` (section Échecs),
jamais silencieux.

---

## 5. Hooks disponibles (v1.0)

| Hook | Signature | Effet |
|---|---|---|
| `cli.register` | `fn(root_group: click.Group) -> None` | Ajoute des commandes au groupe racine. Appelé une fois au démarrage. |
| `capabilities.list` | `fn(declared: list[dict]) -> list[dict]` | Ajoute des capacités déclaratives. |
| `analysis.before` | `fn(context: dict) -> dict \| None` | Prépare/valide un contexte d'analyse. |
| `analysis.after` | `fn(result: dict) -> dict \| None` | Post-traite le résultat d'une analyse. |
| `findings.enrich` | `fn(findings: list[dict]) -> list[dict] \| None` | Enrichit/déduit des findings. |
| `report.render` | `fn(context: dict) -> dict \| None` | Ajoute des sections de rapport. |

Sémantique d'émission :

- callbacks triés par `priority` (défaut `100`, plus petit = plus tôt) ;
- la **dernière valeur non nulle** renvoyée devient la nouvelle charge utile ;
- une exception dans un callback ⇒ journal + skip, l'analyse continue ;
- émission d'un hook inconnu ⇒ `ValueError` à l'enregistrement (jamais à l'émission).

Points d'émission actuels dans le cœur :

| Hook | Émis depuis |
|---|---|
| `cli.register` | `cli/main.py` au démarrage |
| `analysis.after`, `findings.enrich` | `core/api.py` (serveur REST, job terminé) |

> Les autres hooks sont émis par l'orchestrateur au fil des intégrations ;
> tout nouveau point d'émission est documenté ici même sans changer de
> version majeure (comportement additif).

---

## 6. Diagnostic et introspection

```bash
r3con extensions list          # extensions chargées + échecs
r3con extensions list --json   # sortie machine (API, hooks, contexte)
r3con extensions hooks         # hooks du contrat et nombre d'abonnés
r3con extensions doctor        # version d'API, groupe d'entry points, erreurs
```

API Python :

```python
from core.extensions import load_extensions, emit, active_host, capabilities

host = load_extensions()               # hôte autonome (CLI déjà chargée)
emit("findings.enrich", findings)      # no-op si aucune extension
active_host().status()                  # état complet
capabilities()                         # capacités déclarées
```

Variables d'environnement :

| Variable | Effet |
|---|---|
| `R3CON_EXTENSIONS` | Liste (séparée par virgules) de modules à charger. |
| `R3CON_NO_EXTENSIONS` | `1`/`true`/`yes` ⇒ aucun chargement. |
| `R3CON_EDITION` | Édition annoncée dans le contexte (`community` par défaut). |
| `R3CON_DATA_DIR` | Répertoire de données passé aux extensions. |

---

## 7. Journal des versions du contrat

| Version | Changements |
|---|---|
| **1.0** | Contrat initial : manifeste, `HookRegistry`, `ExtensionHost`, 6 hooks, découverte entry points + `R3CON_EXTENSIONS`, CLI `r3con extensions`. |

### Dépréciations

Aucune. Un hook retiré reste accepté (no-op) pendant une version majeure
complète, avec avertissement dans `r3con extensions doctor`.
