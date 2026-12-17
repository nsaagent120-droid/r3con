# r3con 8.17.0 — Security Research Toolkit

> Outil modulaire de recherche en sécurité pour l'audit de code, les binaires, les APK, les firmwares, les réseaux, les malwares, les conteneurs et les rapports.

## Nouveautés v8.0.0

| Fonctionnalité | Description |
|----------------|-------------|
| **Cross-Domain Correlator** | Corrélation automatique des findings entre domaines avec détection de chaînes d'attaque |
| **ML Risk Scorer** | Score de risque prédictif (0-100) avec priorité de remédiation |
| **AI Finding Analyzer** | Classification automatique + PoC + remédiation intelligente |
| **Smart RAG v2** | Recherche sémantique avec embeddings TF-IDF |
| **Autonomous Agent** | Objectif → plan → exécution → rapport automatique |
| **AI Fuzz Target Analyzer** | Analyse code/ASM → identification targets de fuzzing + corpus intelligent |
| **Taint Analyzer** | Suivi source → sink pour détecter les flux de données dangereux |
| **Symbolic Engine** | Exécution symbolique avec z3 pour prouver l'inatteignabilité des chemins |
| **Call Graph** | Graphe d'appels + analyse interprocedural + complexité cyclomatique |
| **Threat Intel Feed** | Feed IOC avec support VirusTotal, MISP, hash lookup + enrichissement automatique |
| **Attack Graph** | Visualisation des chaînes d'attaque en graphe HTML/SVG interactif |
| **Alert System** | Notifications Slack/Teams/Discord/Email avec filtrage par sévérité |
| **GitHub Action** | Workflow CI/CD natif avec upload SARIF + détection de critiques |
| **AFL++ Integration** | Lancement AFL++ avec corpus intelligent + monitoring temps réel |
| **VirusTotal API** | Analyse réelle de hash, domaines, IPs, URLs via API VirusTotal |
| **SARIF Export** | Export SARIF 2.1.0 (GitHub Code Scanning) + JIRA |
| **Scheduled Scans** | Scans périodiques automatiques (horaire, quotidien, hebdomadaire) |
| **MISP Integration** | API MISP réelle (recherche IOC, publication, synchronisation) |
| **Plugin Exemple** | Plugin tiers fonctionnel démontrant le système de marketplace |
| **ML Scorer** | Score de risque ML avec probabilité d'exploitation + ranking intelligent |
| **Dashboard Temps Réel** | WebSocket + actualisation live des findings et statistiques |
| **Coverage Fuzzer** | Fuzzing coverage-guided avec guidance IA + AFL++ |
| **Taint Multi-Fichier** | Analyse de taint cross-fichier + flux inter-fichiers |
| **Symbolic Z3** | Preuves formelles avec Z3 (buffer overflow, NULL, integer) |
| **REST API** | API REST pour intégration CI/CD (`/api/v1/scan`, `/api/v1/report`) |
| **Web Dashboard** | Interface web temps réel (`make dashboard`) |
| **Threat Intelligence** | Feed MITRE ATT&CK, CVE/NVD, lookup de hash |
| **Plugin Marketplace** | Système de plugins tiers avec gestion des dépendances |

## Démarrage rapide

```bash
# Installation
pip install -e ".[full]"

# Clés API optionnelles (VirusTotal, MISP, webhooks) — sans elles,
# r3con reste 100% fonctionnel en local, les lookups distants sont désactivés
export R3CON_VT_API_KEY="votre-cle-virustotal"
export R3CON_MISP_URL="https://misp.example.com"
export R3CON_MISP_KEY="votre-cle-misp"
export R3CON_SLACK_WEBHOOK="https://hooks.slack.com/..."
export R3CON_TEAMS_WEBHOOK="https://..."
export R3CON_DISCORD_WEBHOOK="https://..."

# Vérifier ce qui est configuré
r3con tools doctor

# Lancer une analyse
r3con scan /path/to/target --profile auto

# Démarrer le dashboard web
make dashboard

# Démarrer l'API REST
make api
```

## API REST

| Endpoint | Méthode | Description |
|----------|---------|-------------|
| `/api/v1/scan` | POST | Lance une analyse |
| `/api/v1/status` | GET | Liste des jobs |
| `/api/v1/report/:id` | GET | Récupère un rapport |
| `/api/v1/findings/:id` | GET | Liste les findings |
| `/api/v1/health` | GET | Santé du service |

[![Python 3.9–3.13](https://img.shields.io/badge/python-3.9%E2%80%933.13-blue.svg)](https://www.python.org/)
[![Tests](https://img.shields.io/badge/tests-121%20passed%2C%203%20skipped-brightgreen.svg)](tests/)
[![License MIT](https://img.shields.io/badge/license-MIT-yellow.svg)](LICENSE)

## Statut de la release

La version **7.4.0** est la version stable courante. Elle ajoute la console interactive colorée `r3con>`, les jobs d’outils externes dans des workspaces bornés, la commande `runtime`, la documentation opérationnelle par domaine et les tests de stabilité associés.

La version **7.3.0** ajoute le contrat de finding v2.1 (localisation, exploitabilité,
références CWE/CVE/ATT&CK, corroboration multi-outils), la détection unifiée des cibles,
le plan d'analyse explicable avec reprise et cache versionné, l'analyse différentielle
(binaires, APK, firmwares, rapports — JSON/Markdown/SARIF), le module `supply-chain`
(manifestes/lockfiles, SBOM CycloneDX et SPDX, politique locale offline), un runner
dynamique isolé (réseau coupé par défaut, limites de ressources, mode simulation),
le triage de fuzzing exporté en findings et les commandes `explain`/`summarize`/`ask`.
La release **7.4.0** est la version stable courante ; elle prolonge la base 7.3.0 avec une exécution externe bornée et une console interactive colorée. Elle fournit une base offline-first, des dépendances optionnelles par domaine, une CLI Click/Rich, des contrats de résultats normalisés et des tests de non-régression. Les résultats sont des indications d’analyse et doivent être vérifiés par un analyste qualifié. L’outil ne remplace pas une revue manuelle, un bac à sable isolé ou un avis professionnel.

## Capacités principales

| Domaine | Fonctionnalités | Dépendances optionnelles courantes |
|---|---|---|
| Code source | Audit C/C++, Python, Java, Go, Rust, JavaScript et PHP ; mémoire, injection, secrets, crypto, concurrence | tree-sitter, tree-sitter-c |
| Binaires | Parsing ELF/PE/Mach-O, imports, exports, protections, strings, entropie, désassemblage | capstone, lief, radare2/rizin |
| APK | Manifest, permissions, URLs, secrets, DEX et bibliothèques natives | outils Android externes selon le cas |
| Firmware | Entropie, strings, extraction et indicateurs de backdoor | binwalk |
| Malware | Analyse PE/ELF, IOC, comportement, anti-analyse, unpacking et classification | yara-python, capa, outils externes |
| Réseau | PCAP, flux, DNS, HTTP, TLS, menaces, beaconing et capture live | scapy, tshark, tcpdump |
| Web | Analyse SAST et intégration Nuclei | nuclei |
| Cloud/containers | Dockerfile, Compose, Kubernetes, Terraform, images tar et secrets | outils externes selon le cas |
| IA/RAG | Analyse locale, RAG, agent et fournisseurs IA optionnels | openai, together ou serveur local |
| Reporting | Markdown, HTML, PDF fallback, SARIF, JIRA, DefectDojo, MITRE | jinja2, markdown, weasyprint |
| Exploitation contrôlée | ROP, primitives heap et modèles de PoC | capstone, outils de reverse |

## Installation recommandée

```bash
git clone https://github.com/nsaagent120-droid/r3con.git
cd r3con
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e .
```

Pour une installation automatisée des dépendances système, de l’environnement Python, des extras `full,dev` et des répertoires locaux, utilisez :

```bash
bash scripts/install_full.sh --yes
```

Ajoutez `--docker` pour installer et activer Docker lorsque le gestionnaire de paquets le permet. Le script signale les outils lourds ou spécifiques à la distribution qui restent à installer séparément.

L’installation minimale fournit la CLI et les fallbacks locaux. Pour les fonctionnalités supplémentaires, installez un profil ciblé :

```bash
python -m pip install -e '.[binary]'
python -m pip install -e '.[reporting]'
python -m pip install -e '.[web]'
python -m pip install -e '.[ast,symbolic]'
python -m pip install -e '.[full]'
python -m pip install -e '.[dev]'
```

Vérification :

```bash
r3con --version
r3con --help
python -m pytest -q
```

## Démarrage rapide

```bash
# Audit de code source
r3con audit file ./src/vulnerable.c --report

# Analyse récursive
r3con audit dir ./src --recursive --report

# Binaire
r3con disasm file ./program --arch auto
r3con disasm strings ./program --min-len 6

# APK et firmware
r3con apk analyze ./application.apk --report
r3con firmware analyze ./firmware.bin --report

# PCAP et malware
r3con network analyze ./capture.pcap
r3con malware analyze ./sample --profile full

# Vérifier les outils disponibles
r3con tools status

# v7.3 : plan explicable, supply chain, différentiel, explication citée
r3con scan ./program --profile auto --explain-plan
r3con supply-chain scan ./project --sbom cyclonedx --dependencies --secrets --report supply-chain.json
r3con compare ./old.apk ./new.apk --format md --output diff.md
r3con explain FINDING_ID --report report.json
r3con ask report.json "Quels risques sont corroborés par plusieurs outils ?"
```

Toutes les fonctions v7.4 sont offline-first : aucun fichier, secret ou donnée n'est
envoyé vers un service distant par défaut.

Pour les commandes exactes et les options de chaque groupe, consulter le [guide utilisateur 7.4 complet](docs/USER_GUIDE_v7.4.md). Pour les concepts et les limites d’exécution, consulter le [modèle de fonctionnement 7.4](docs/OPERATING_MODEL_v7.4.md). Pour l’architecture interne et les contrats de données, consulter le [manuel technique](docs/MANUEL_TECHNIQUE_v7.2.md).

## Principes d’utilisation sûre

Analysez uniquement des cibles que vous êtes autorisé à examiner. Utilisez un environnement isolé pour les exécutables non fiables. N’activez les captures réseau live, les intégrations distantes, les fournisseurs IA ou les fonctions d’exploitation que dans un cadre approuvé. Les clés API doivent être fournies par variables d’environnement et ne doivent jamais être ajoutées au dépôt.

Les résultats distinguent sévérité, confiance, provenance et statut de revue. Un finding de type heuristique, CVE ou YARA ne constitue pas automatiquement une preuve d’exploitabilité. Les fallbacks sont signalés lorsque l’outil spécialisé n’est pas installé.

## Configuration et données locales

Les fichiers de configuration principaux sont `config.yaml` et `config.pro.yaml`. Le stockage local par défaut se trouve sous `~/.r3con/`, notamment pour la base SQLite, les rapports, le cache et les sessions. Les variables `R3CON_*` peuvent remplacer les valeurs de configuration. Utilisez `r3con config --help` pour voir les commandes disponibles.

## Développement et release

```bash
make test
make lint
python -m compileall -q .
python -m build
python -m twine check dist/*
```

La CI GitHub exécute la compilation, les tests, Ruff, Pyflakes, Bandit et la construction du paquet. Les outils externes comme radare2/rizin sont testés séparément lorsqu’ils sont disponibles.

## Documentation

| Document | Contenu |
|---|---|
| [Guide utilisateur 7.4](docs/USER_GUIDE_v7.4.md) | Installation, commandes, workflows et dépannage par domaine |
| [Manuel utilisateur complet FR](docs/MANUEL_UTILISATEUR_COMPLET_FR_v7.4.md) | Manuel détaillé d’utilisation de tous les domaines et fonctions |
| [Modèle de fonctionnement 7.4](docs/OPERATING_MODEL_v7.4.md) | Concepts, états, limites et architecture d’exécution |
| [Manuel technique](docs/MANUEL_TECHNIQUE_v7.2.md) | Architecture, modules, configuration et intégrations |
| [Guide de release stable](docs/STABLE_RELEASE.md) | Critères de stabilité, validation et exploitation en production |
| [Sécurité](SECURITY_AUDIT.md) | Limites et recommandations de sécurité |
| [Éditions](docs/EDITIONS.md) | Séparation Community/Pro (public) ↔ Enterprise (commercial) |
| [API d'extension](docs/EXTENSION_API.md) | Contrat public v1.0 : hooks, manifeste, découverte |
| [Journal des changements](CHANGELOG.md) | Historique des versions |

## Éditions

- **Community/Pro** (ce dépôt) : gratuite et ouverte, pour la recherche et les CTF.
- **Enterprise** (dépôt privé séparé) : SSO/RBAC, flotte de sondes, audit
  central, conformité et support, greffée via l'API d'extension publique.
  Aucun code Enterprise n'est présent ici. Voir [docs/EDITIONS.md](docs/EDITIONS.md).

## Licence

Ce projet est distribué sous licence MIT. Voir [LICENSE](LICENSE).
La migration vers Apache-2.0 pour l'édition publique est décrite et
planifiée dans [docs/EDITIONS.md](docs/EDITIONS.md) §6 (accord de tous les
contributeurs requis).

[1]: https://github.com/nsaagent120-droid/r3con "Dépôt officiel r3con"
[2]: https://click.palletsprojects.com/ "Documentation Click"
[3]: https://docs.pytest.org/ "Documentation pytest"
