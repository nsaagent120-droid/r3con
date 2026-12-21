# Changelog r3con

## 8.17.0 — Réseau, API d'extension publique et FIRMSTRIKE

- **API d'extension publique v1.0** (`core/extensions.py`) : manifeste validé, hooks `cli.register`, `capabilities.list`, `analysis.before/after`, `findings.enrich`, `report.render`, découverte par entry points `r3con.extensions` ou `R3CON_EXTENSIONS`, commande `r3con extensions list/hooks/doctor`, opt-out `R3CON_NO_EXTENSIONS=1`.
- **FIRMSTRIKE v0.14.0** (`modules/firmstrike/`, Apache-2.0) : analyse firmware offensive, triage, secrets, SBOM, crypto, reporting ETSI/IEC 62443, PoC inertes et planification — CLI `r3con firmstrike`, pont `modules/integration/firmstrike_bridge.py`.
- **RAG offline** (`modules/ai/rag_engine.py`, `rag_engine_v2.py`) : synthèse déterministe des findings, sans appel réseau ni clé API.
- **Dashboard v2 restauré** (`modules/web/dashboard_v2.py`) et imports CLI durcis.
- **Distribution** : `scripts/build_release.sh` (Community/Enterprise), `scripts/audit_licenses.py` (blocage GPL/AGPL/LGPL), docs `EDITIONS.md` / `EXTENSION_API.md`, workflow de release GitHub.
- **Réseau** : beaconing temporel réel + carving de fichiers.

- **Timestamps PCAP préservés** (`protocol_analyzer.py`) : `_read_pcap`/`_read_pcapng` retournent `(ts, trame)` au lieu de jeter `sec/usec` — prérequis à toute analyse temporelle (nanosecondes supportées).
- **Beaconing C2 temporel réel** (`_detect_temporal_beacons`) : coefficient de variation (CoV = std/moyenne) des intervalles inter-arrivée, regroupement par `(src, dst, dport)` — un beacon ouvre une nouvelle connexion (sport différent) à chaque callback. CoV < 0.15 sur ≥ 5 intervalles = beacon hautement suspect. Un transfert régulier a un CoV élevé : plus de faux positif.
- **Carving de fichiers** (`_carve_files`) : extraction depuis les flux TCP reassemblés par magic bytes (PNG/JPEG/GIF/PDF/ZIP/GZ/XZ/7z/RAR/ELF/PE/Mach-O/SQLite/WASM/ICO/OGG...), sha256, taille, offset, déduplication par (flux, type).
- **flow_analyzer.py** : `_detect_beaconing` priorise la régularité temporelle (CoV) quand les timestamps sont fournis, repli packets/bytes sinon.
- **CLI** : `beacons` et `carved_files` dans le résultat JSON de `network analyze`/`threat`/`flow`.
- **Tests** : `tests/test_network_beacon_carve.py` (10 tests : beacon régulier détecté, rafales non flaggées, carving PNG, timestamps roundtrip, repli flow_analyzer).

## 8.16.0 — Analyse dynamique renforcée (heap corruption + garde fonctions + calltrace)

### Analyse statique + parseur binaire (rappel des améliorations du cycle)
- **static_analyzer.py** : patterns enrichis (`vsprintf`, `strcpy(argv[...])`, `system(argv[...])`, `getenv` injecté, `memcpy` × sizeof, patterns sûrs identifiés).
- **binary_parser.py** : protections PE (ASLR/DEP/CFG/SEH via DataDirectory), sections enrichies (entropie de Shannon, flags exécutable/inscriptible), strings UTF-16LE + mode `both`.

### Nouvelles capacités dynamiques (`modules/dynamic/gdb_analyzer.py`)
- **Heap corruption réelle** (`analyze_heap`) : détection des marqueurs glibc/pwndbg (`double free or corruption`, `invalid next size`, `corrupted size vs. prev_size`, `corrupted tcache`, ...) ; livraison d'input stdin/args pour déclencher la corruption ; `corruption_detected` + `corruption_markers` dans le résultat.
- **Garde fonctions dangereuses** (`guard_dangerous_functions`, CLI `dynamic guard`) : breakpoints conditionnels `commands` sur jusqu'à 30 fonctions (system/gets/strcpy/execve...) — logge args (RDI/RSI/RDX sur x64, EAX/EBX/ECX sur x86) + caller via `bt 3`, puis continue ; noms invalides rejetés.
- **Tracé d'appels** (`trace_calls`, CLI `dynamic calltrace`) : stepi + log registres (rdi/rsi/rax) par instruction, extraction des `call` dans le flux.
- **Bitnesse sans exécution** (`_binary_is_64bit`) : ELFCLASS depuis l'en-tête brut — choix des registres d'args correct sur ELF32/64.
- **CLI** : `dynamic heap --input/--arg/--timeout`, `dynamic guard`, `dynamic calltrace`.
- **Tests** : `tests/test_dynamic_guards.py` (15 tests unit mockés).

## 8.15.0 — Limites des binaires repoussées (vérifié sur 6 binaires)

- **Faux positif format-string éliminé** (`static_analyzer.py`) : position réelle du format (`fprintf(stream, fmt)`, `sprintf(dst, fmt)`) — `hardened.c` passe de 1 à **0 finding**.
- **Taint interprocédural** (`taint_analyzer.py`) : arguments taintés → paramètres, point fixe 5 tours — `system(buf)` après `strcpy` détecté.
- **Taint gardé** : `memcpy(dst, src, len_validé)` marque la destination gardée, sévérité dégradée — `hardened.c` : 3 flux tous gardés/medium.
- **Z3 conditions composées** (`symbolic_z3.py`) : `if (!input || len == 0 || len >= 64)` inversé en bornes — `handle()` hardened **proven**, vuln/partial **disproven** avec témoins.
- **Test AFL++ résilient** : polling jusqu'au premier crash (supporte load 19).
- **Banc de test** : 3 sources × 2 niveaux de durcissement compilés et analysés (canary+PIE détectés sur `_full`).

## 8.14.0 — Clavier + scroll tmux réparés (vérifié en vrai tmux)

- **Prompt readline-safe** (`interactive.py`, `interactive_pro.py`) : séquences ANSI enveloppées `\001...\002` — flèches gauche/droite, retour arrière et rappel historique vérifiés dans un vrai tmux (`abcdef` → `abdef`, historique rappelé).
- **tmux scrollable** (`workspace.py`) : `mouse on` + `history-limit 50000` appliqués à la session ; chemin `r3con` résolu absolu ; quoting `shlex` des cibles avec espaces.
- **Corrigé au passage** : helpers coincés sous les décorateurs click (transformés en commandes fantômes).
- **Tests** : `tests/test_terminal.py` (12 tests).

## 8.13.0 — Terminal pro (readline, prompt, tmux)

- **interactive-pro** : historique flèches + complétion tab + persistance (readline partagé), prompt ANSI (fini le markup brut), sauvegarde historique à la sortie.
- **Code mort supprimé** : `workspace_command` orphelin (jamais enregistré) ; la vraie commande est `workspace tmux`.
- **tmux** : quoting `shlex` des chemins avec espaces ; aide documentant `workspace tmux`.
- **Tests** : `tests/test_terminal.py` (9 tests : prompt, readline, couverture 45 commandes, dispatch, tmux, aide sans leurres).

## 8.12.0 — Zéro leurre + performance

### Corrections vérifiées (`tests/test_concrete_fixes.py`)
- **Taint** (`taint_analyzer.py`, `taint_multi.py`) : propagation via copies (`strcpy(buf, input)` contamine `buf`), multi-appels par ligne, retours cross-fichier.
- **ML Scorer** : paramètre `domain` sur `predict`/`rank`/`extract`.
- **Correlator** : `to_dict(auto_correlate=True)` par défaut.
- **Symbolic** : `if` même ligne détecté ; garde-fous `if (size < N)` reconnus (Z3 réel ensuite en 8.10.0).
- **Dépendances** : `requests` ajouté (VT/MISP/webhooks fonctionnels).
- **Mode interactif** : dispatch dynamique sur les 45 commandes + aide réécrite (12 syntaxes corrigées).

### Performance
- **ToolManager.inspect()** : cache partagé TTL 300s + sondes de version parallélisées (24s → 6s premier passage, 0s ensuite).

## 8.11.0 — Monde réel (clés API + dataset + fuzzing long)

- **Config Threat Intel** (`core/threat_config.py`) : clés VT/MISP/webhooks via env (`R3CON_VT_API_KEY`, `R3CON_MISP_URL/KEY`, `R3CON_*_WEBHOOK`) ou `threat_intel.*` en config ; statut visible dans `r3con tools doctor`. Il ne manque que TES clés.
- **Dataset supervision faible** (`core/ml_dataset.py`) : `build_from_source_dir()` scanne du vrai code → findings → labels enseignant ; `dataset_stats()` ; entraînement validé sur code réel.
- **Fuzzing long** : run AFL++ fond sur parser instrumenté — 409k execs, 63% coverage, crash SIGSEGV classé `buffer_overflow` par l'IA.
- **Tests** : `tests/test_real_world.py` (config + dataset), 299 tests collectés.

## 8.10.0 — Niveau pointe (limites repoussées)

### Limites repoussées, preuves à l'appui

- **Vraies preuves Z3** (`core/symbolic_z3.py`) : `prove_buffer_overflow` construit un vrai solveur (capacité du buffer + garde-fous parsés en contraintes) — `unsat` = prouvé, `sat` = contre-exemple concret (`src_len=11713 > 64`).
- **ML réellement entraîné** (`core/ml_scorer.py`) : `generate_dataset()` + descente de gradient batch + `evaluate()` (MAE 4.54 → 3.45, loss 33.4 → 17.3) + persistance du modèle.
- **Intégrations live testées** (`tests/test_live_integrations.py`) : serveurs mock locaux — VirusTotal (malicious/not-found), MISP (statut, recherche, event), webhooks Slack/Teams/Discord réellement appelés.
- **Vrai run AFL++** (`tests/test_pointe.py`) : binaire instrumenté compilé avec `afl-cc`, fuzzé ~75s → crashs SIGSEGV trouvés → `coverage_fuzzer` les lit et l'IA les classe `buffer_overflow`.
- **Coverage AFL++ 4.x** (`core/coverage_fuzzer.py`) : parse `saved_crashes`/`corpus_count` + signal extrait du nom de fichier (`sig:11` → SIGSEGV) + classification IA du crash.
- **Dépendance `requests`** ajoutée (VirusTotal/MISP/webhooks fonctionnels).

## 8.9.0 — Zéro leurre (corrections de fond)

### Corrections vérifiées par tests (`tests/test_concrete_fixes.py`)

- **Taint mono-fichier** (`core/taint_analyzer.py`) : propagation via sémantique de copie (`strcpy(buf, input)` contamine `buf`), analyse multi-appels par ligne, assignations détectées n'importe où dans la ligne. `system(buf)` après `strcpy` est désormais flaggé.
- **Taint multi-fichier** (`core/taint_multi.py`) : suivi des valeurs de retour cross-fichier (`x = get_input()` contamine `x`), détection multi-appels par ligne.
- **ML Scorer** (`core/ml_scorer.py`) : `predict()`/`rank_findings()`/`extract_features()` acceptent `domain` — la criticité du domaine n'est plus ignorée.
- **Correlator** (`core/cross_domain_correlator.py`) : `to_dict(auto_correlate=True)` — plus de résultat vide silencieux.
- **Symbolic Engine** (`core/symbolic_engine.py`) : conditions `if` sur la même ligne que l'appel détectées.
- **Symbolic Z3** (`core/symbolic_z3.py`) : garde-fous `if (size < N)` reconnus comme preuves.
- **Dépendances** : `requests` ajouté à `pyproject.toml`/`requirements.txt` (VirusTotal, MISP, webhooks fonctionnels dans le venv).
- **Mode interactif** : dispatch dynamique sur les 45 vraies commandes (fini le panneau IA pour `decompile`, `agent`, `ml`...) + aide réécrite avec les syntaxes réelles.

## 8.8.0 — Améliorations avancées

### Nouvelles fonctionnalités

- **Coverage Fuzzer** (`core/coverage_fuzzer.py`) : fuzzing coverage-guided avec guidance IA, génération de corpus initial et analyse de crashs.
- **Taint Multi-Fichier** (`core/taint_multi.py`) : analyse de taint cross-fichier avec détection de flux inter-fichiers et support multi-langage.
- **Symbolic Z3** (`core/symbolic_z3.py`) : preuves formelles avec Z3 pour buffer overflow, NULL dereference et integer overflow.
- **273 tests** (13 nouveaux tests pour les améliorations).

## 8.7.0 — ML Scoring + Dashboard temps réel

### Nouvelles fonctionnalités

- **ML Scorer** (`core/ml_scorer.py`) : moteur de scoring de risque basé sur régression logistique avec probabilité d'exploitation, ranking intelligent et support d'entraînement.
- **Dashboard Temps Réel** (`dashboard/realtime.py`) : WebSocket pour actualisation live des findings, statistiques en direct et alertes instantanées.
- **260 tests** (10 nouveaux tests pour ML Scoring + Dashboard temps réel).

## 8.6.0 — Scheduler + MISP + Plugin

### Nouvelles fonctionnalités

- **Scheduled Scans** (`core/scheduler.py`) : planification de scans périodiques (horaire, quotidien, hebdomadaire, mensuel) avec gestion des erreurs, retry et persistance.
- **MISP Integration** (`modules/threat_intel/misp.py`) : intégration réelle avec l'API MISP pour recherche d'IOC, publication, synchronisation des findings et gestion des tags.
- **Plugin Exemple** (`plugins/example_plugin/`) : plugin tiers fonctionnel démontrant le système de marketplace avec analyse de patterns dangereux.
- **250 tests** (17 nouveaux tests pour Scheduler + MISP).

## 8.5.0 — Intégrations externes

### Nouvelles fonctionnalités

- **AFL++ Integration** (`core/afl_integration.py`) : lancement AFL++ avec corpus intelligent, monitoring temps réel, analyse de crashs avec IA et statistiques de coverage.
- **VirusTotal API** (`modules/threat_intel/virustotal.py`) : intégration réelle de l'API VirusTotal pour analyse de hash, domaines, IPs et URLs avec classification de menace.
- **SARIF Export** (`core/sarif_export.py`) : export SARIF 2.1.0 (compatible GitHub Code Scanning) + export JIRA avec création d'issues via API.
- **233 tests** (15 nouveaux tests pour les intégrations externes).

## 8.4.0 — CI/CD + Alertes

### Nouvelles fonctionnalités

- **Alert System** (`core/alerts.py`) : notifications automatiques Slack, Teams, Discord et Email avec filtrage par sévérité, templates personnalisables et envoi groupé de findings.
- **GitHub Action** (`.github/workflows/r3con-scan.yml`) : workflow CI/CD natif avec scan automatique, upload SARIF, SBOM CycloneDX et blocage sur findings critiques.
- **217 tests** (5 nouveaux tests pour le système d'alertes).

## 8.3.0 — Threat Intel + Attack Graph

### Nouvelles fonctionnalités

- **Threat Intel Feed** (`modules/threat_intel/feed.py`) : feed IOC avec classification automatique (IP, domain, URL, hash, CVE), recherche locale persistante, enrichissement automatique des findings et support VirusTotal/MISP (clés API optionnelles).
- **Attack Graph** (`core/attack_graph.py`) : visualisation des chaînes d'attaque en graphe HTML/SVG interactif avec nœuds colorés par sévérité, statistiques et export JSON/HTML.
- **212 tests** (18 nouveaux tests pour Threat Intel + Attack Graph).

## 8.2.0 — Analyse statique avancée

### Nouvelles fonctionnalités

- **Taint Analyzer** (`core/taint_analyzer.py`) : suivi de source → sink pour détecter les flux de données dangereux (gets → strcpy, recv → system, etc.).
- **Symbolic Engine** (`core/symbolic_engine.py`) : exécution symbolique avec z3 pour prouver l'inatteignabilité des chemins conditionnels.
- **Call Graph** (`core/call_graph.py`) : graphe d'appels avec analyse interprocedural, complexité cyclomatique, détection de récursion et code mort.
- **194 tests** (15 nouveaux tests pour l'analyse statique avancée).

## 8.1.0 — IA + Fuzzing intelligent

### Nouvelles fonctionnalités

- **AI Fuzz Target Analyzer** (`core/ai_fuzz_analyzer.py`) : analyse IA du code source et ASM pour identifier les targets de fuzzing, générer des corpus intelligents et sélectionner les stratégies de mutation adaptées.
- **179 tests** (24 nouveaux tests pour IA + Fuzzing).

### Corrections

- Aucune correction bloquante — toutes les fonctionnalités précédentes sont préservées.

## 8.0.0 — Version finale : outil de pointe

### Nouvelles fonctionnalités majeures

- **Cross-Domain Correlator** (`core/cross_domain_correlator.py`) : corrélation automatique des findings entre domaines (source, binaire, APK, firmware, réseau) avec détection de chaînes d'attaque et scores de confiance.
- **ML Risk Scorer** (`core/risk_scorer.py`) : moteur de scoring de risque prédictif (0-100) avec priorité de remédiation, prédiction d'exploitabilité et recommandations automatiques.
- **AI Finding Analyzer** (`core/ai_finding_analyzer.py`) : classification automatique des vulnérabilités, génération de PoC, recommandations de remédiation et analyse de root cause.
- **Smart RAG v2** (`modules/ai/smart_rag.py`) : recherche sémantique avec embeddings TF-IDF, similarité cosinus et contexte enrichi automatiquement.
- **Autonomous Agent** (`core/autonomous_agent.py`) : agent autonome objectif → plan → exécution → rapport avec classification d'intention et dispatch intelligent.
- **AI Fuzz Target Analyzer** (`core/ai_fuzz_analyzer.py`) : analyse IA du code source et ASM pour identifier les targets de fuzzing, générer des corpus intelligents et sélectionner les stratégies de mutation adaptées.
- **REST API** (`core/api.py`) : API REST pour intégration CI/CD avec endpoints `/api/v1/scan`, `/api/v1/status`, `/api/v1/report`, `/api/v1/findings`, `/api/v1/health`.
- **Web Dashboard** (`dashboard/app.py`) : interface web temps réel avec visualisation des findings, corrélations cross-domain, scores de risque et historique des scans.
- **Threat Intelligence** (`modules/threat_intel/`) : feed de threat intelligence intégré avec support MITRE ATT&CK, CVE/NVD, lookup de hash et enrichissement automatique des findings.
- **Plugin Marketplace** (`plugins/marketplace.py`) : système de marketplace pour plugins tiers avec gestion des dépendances, isolation et API de découverte.

### Corrections héritées de 7.4.1

- `modules/integration/tool_manager.py` : `binwalk` exclu du subprocess de version + `start_new_session` + `os.killpg()` + `rizin`/`rz` comme alias de `r2`.
- `modules/integration/reverse_adapters.py` : `GhidraAdapter` utilise `shutil.which` en premier.
- `modules/orchestration/unified.py` : `r2` ajouté à `core_only` + `ghidra` ajouté au plan quand activé.
- `tests/test_all.py` : correction de l'instanciation `APKAnalyzer.__new__`.
- `tests/test_r2_default.py` : assertions corrigées + timeout augmenté.
- `requirements.txt` : contraintes alignées sur `pyproject.toml`.

### Architecture cible

```
r3con/
├── core/
│   ├── cross_domain_correlator.py  # Corrélations cross-domain
│   ├── risk_scorer.py              # Scoring ML
│   ├── api.py                      # API REST
│   └── ...
├── dashboard/
│   └── app.py                      # Interface web
├── modules/
│   ├── threat_intel/               # Threat intelligence
│   └── ...
├── plugins/
│   └── marketplace.py              # Marketplace plugins
└── tests/
    └── test_advanced_features.py   # Tests nouveaux modules
```

## 7.4.1 — Correctifs de robustesse et de compatibilité

### Corrections

- `modules/integration/tool_manager.py` : `binwalk` ajouté à la liste des outils qui évitent le subprocess de vérification de version (le processus `binwalk --help` pouvait bloquer indéfiniment). Utilisation de `start_new_session=True` + `os.killpg()` pour garantir la terminaison des processus enfants en cas de timeout.
- `modules/integration/reverse_adapters.py` : `GhidraAdapter` utilise désormais `shutil.which("analyzeHeadless")` en premier (comme `R2Adapter`), supprimant la dépendance aux chemins codés en dur qui rendaient le test de patch inefficace.
- `modules/orchestration/unified.py` : ajout de `r2` à `core_only` (plan non-chîné) et ajout conditionnel de `ghidra` au plan quand `external_tools.enabled.ghidra` est True.
- `modules/integration/tool_manager.py` : `rizin` et `rz` ajoutés comme alias pour `r2` (recherche d'exécutables).
- `tests/test_all.py` : correction de l'instanciation `APKAnalyzer.__new__` (ajout de `manifest_raw=b""`).
- `tests/test_r2_default.py` : correction des assertions (`"r2"` au lieu de `"radare2"`) et augmentation du timeout.

### Dépendances

- `requirements.txt` : mise à jour de l'en-tête de version (4.3.0 → 7.4.0) et des contraintes de version (click <9.0.0, rich <15.0.0).

## 7.4.0 — Workspaces d'exécution et console interactive stabilisée

- Ajout de `modules/integration/execution_workspace.py` pour exécuter des outils externes dans des répertoires privés, avec argv sans shell implicite, limites de durée/sortie/processus, environnement réduit, arrêt de groupe et isolation réseau stricte par défaut.
- Ajout de `r3con runtime run` et `r3con runtime parse` pour les exécutions contrôlées depuis la CLI.
- Amélioration de la console interactive : prompt coloré `r3con>`, commandes `run`, `jobs` et `stop`, historique conservé et nettoyage des jobs à la sortie.
- Correction d’un doublon `binwalk` dans l’inventaire des intégrations externes.
- Tests dédiés ajoutés pour l’absence de shell implicite, les timeouts, l’environnement autorisé et la déduplication de l’inventaire.

## 7.3.0 — Contrat v2.1, orchestration explicable, supply chain et analyse différentielle (publiée le 2026-09-10)

### Corrections bloquantes

- `modules/dynamic/gdb_cli.py` : les expressions f-string contenant des antislash étaient invalides sur Python 3.9–3.11 (erreur de syntaxe, `compileall` en échec). Réécriture compatible ; le dépôt compile de nouveau intégralement sur 3.9+.
- `modules/fuzzing/` était sans `__init__.py` : le paquet (adaptateurs) n'était pas embarqué dans les roues. Corrigé.
- La détection de type de cible existait en trois copies divergentes (`unified`, `power`, `analyze`) ; elle est unifiée dans `core/target_types.py` et les incohérences (ZIP non-APK traité APK, pcapng non reconnu, Mach-O fat ignoré) sont corrigées. **Comportement volontairement aligné** : un fichier à signature ELF mais en-tête invalide est désormais traité comme suspect firmware par `scan` comme par l'orchestrateur (auparavant divergents).

### Contrat de résultat v2.1 (`core/result_schema.py`, rétro-compatible)

- Nouveaux champs : `location` (fichier/fonction/ligne/offset/adresse), `exploitability` normalisé (unknown/theoretical/possible/likely/confirmed), `references` validées (CWE/CVE/ATT&CK ; les identifiants malformés sont rejetés, pas propagés), `corroboration` structurée `{tools, count}`, `fallback` explicite.
- Normalisation élargie des sévérités et statuts historiques ; clés plates anciennes (`file`, `line`, `cwe`…) absorbées automatiquement.
- Déduplication multi-outils améliorée : union des références et localisations, fusion de la corroboration, neutralisation du marquage fallback dès qu'un outil réel confirme ; format v2.0 (`provenance.corroborating_tools` en chaîne) conservé.
- Résumé de risque 0–100 incluant exploitabilité et corroboration ; classification en cinq classes explicites : observation, hypothèse, confirmé, faux positif, fallback (`finding_kind`).

### Orchestrateur

- Plan d'analyse **explicable** : `scan --explain-plan` affiche pourquoi chaque tâche est là, l'outil requis, sa disponibilité, le repli interne et le conseil d'installation. `--plan-only`/`--dry-run` affiche le plan sans exécuter.
- **Pré-vérification des outils** : les tâches dont l'outil externe est absent et sans repli sont marquées `unsupported/tool_unavailable` AVANT exécution et n'empêchent plus un statut global `ok`.
- **Reprise après interruption** : chaque run écrit des artifacts par tâche + `state.json` ; `scan --resume <répertoire>` réutilise les tâches terminées (`resumed: true`).
- **Cache versionné** (`core/cache.TaskCache`) : clé = hash cible + tâche + profil + empreinte de configuration + empreinte des versions d'outils + version du schéma. Activé dans l'orchestrateur ; le drapeau `--no-cache` et la clé `analysis.cache_enabled` du legacy sont désormais réellement câblés.
- Robustesse : une tâche qui lève une exception, expire ou reçoit une sortie invalide produit un résultat d'erreur isolé ; l'orchestrateur ne casse plus jamais ; cible illisible (permission refusée) → `error/permission_denied` structuré.
- Métadonnées de rapport (`report_meta`) : version r3con, versions des outils, hash cible, profil, date, durée, fallbacks utilisés, limites appliquées, reprise.

### Nouvelles commandes

- `r3con scan TARGET --profile auto --explain-plan|--plan-only|--resume DIR|--offline|--fail-on {critical,high,medium}` (formats existants préservés).
- `r3con tools doctor --json-output` : versions + bibliothèques optionnelles (sortie texte d'origine conservée).
- `r3con reports compare OLD NEW` : ajoute la détection des findings **modifiés**, la tendance de risque, `--format md|sarif`.
- `r3con compare OLD NEW --kind auto|binary|apk|firmware|source|report` : analyse différentielle de cibles (protections, fonctions, permissions Android, strings, secrets, findings) avec exports JSON/Markdown/SARIF, via `modules/diff/`.
- `r3con supply-chain scan ./project --sbom {cyclonedx,spdx,both} --dependencies --secrets --report F --sbom-output F --policy F --fail-on …` : `modules/supply_chain/` (Python, npm, Maven/Gradle, Go, Rust, Docker, Kubernetes, Terraform ; lockfiles et transitifs ; SBOM CycloneDX 1.5 et SPDX 2.3 déterministes ; politique offline à amorces intégrées extensible par fichier local).
- `r3con dynamic sandbox TARGET …` : runner local isolé (`modules/dynamic/sandboxed_runner.py`) — par défaut **plan sans exécution** ; `--execute` requis pour lancer ; réseau coupé via `unshare -n` (refus explicite si non isolationnable et `--lenient-network` absent), tmp privé 0700, RLIMIT CPU/AS/NPROC/FSIZE, timeout mural avec arbre tué, capture stdout/stderr/fichiers/signaux, crashs convertis en findings, profil syscalls optionnel via strace.
- `r3con explain FINDING_ID --report R [--ai]`, `r3con summarize R`, `r3con ask R "question"` : explications et corrélations calculées localement, chaque réponse cite les preuves du rapport et liste les incertitudes ; `--ai` n'ajoute qu'un commentaire étiqueté non probant (jamais une preuve).
- `r3con fuzzing plan CAMPAGNE --timeout-ms --memory-mb --max-runtime --resume` : commande de fuzzing planifiée avec limites (aucune exécution) ; `r3con fuzzing export-findings CAMPAGNE` : clustering des crashs par signature, minimisation non destructive (dossier `.min`), stats et export vers le contrat Finding (statut observation, exploitabilité unknown).

### Durcissement reporting et CI

- SARIF : la version du driver suit la version réelle de r3con (fini le numéro codé en dur) ; le bloc `metadata` (hash cible, profil, fallbacks, durées) est publié dans les propriétés du run ; `location`/`references` du contrat v2.1 compris.
- Markdown : sections « Métadonnées d'audit » et « Qualité » (statut, exploitabilité, fallback, corroboration) ; localisation via `location` en repli des clés plates.
- `examples/github-actions/r3con-scan.yml` : gabarit CI sans exfiltration (SBOM seul téléversé par défaut).

### Compatibilité et dépréciations

- Aucune commande supprimée. Les payloads JSON existants gardent leurs clés (ajouts uniquement) ; `schema_version` des résultats passe de 2.0 à 2.1.
- Les alias historiques (`type`, `provenance.corroborating_tools`, `finding["file"]/["line"]/["cwe"]`) restent acceptés à la lecture comme à l'écriture.
- `--offline` et `--fail-on` sont des ajouts optionnels ; sans eux, comportement CLI strictement identique.
- `--offline` pose le kill-switch global `R3CON_OFFLINE=1` : les lookup distants (VirusTotal,
  MalwareBazaar, NVD) renvoient `skipped/offline_mode` sans émettre la moindre requête —
  même l'envoi d'un hash est bloqué ; l'analyse locale et heuristique continue.

### Tests

- Suite portée de 33 à 121 tests (3 ignorés conditionnels) : contrat v2.1, détection de cibles (fixtures minimales ELF/PE/Mach-O/PCAP/APK/ZIP/conteneur/TAR/firmware), plan explicable, pré-vérification, cache versionné, reprise, robustesse ( Permissions refusées, cible vide/corrompue, taille excessive, tâche explosive), diff de rapports et de cibles, supply chain (7 écosystèmes + politique + SBOM + dégradation propre), sandbox (plan vs exécution, crash, timeout, rlimits, iso réseau stricte), triage fuzzing, commandes explain/summarize/ask/fail-on.

# Changelog r3con

## 5.0.0 — Stabilisation du contrat et des plugins

### Ajouts

- Ajout d’un contrat `Finding` v2.0 canonique avec identifiant stable, cible, outil, confiance, statut, evidence, timestamp et provenance.
- Ajout de normalisation, déduplication et corrélation des observations issues de plusieurs outils.
- Enregistrement des adaptateurs Radare2/Rizin, Ghidra, Binwalk et GDB dans le registre de plugins.
- Ajout d’une CI GitHub Actions exécutant compilation, Pytest, Pyflakes et Bandit.
- Ajout de `ROADMAP.md` pour geler le périmètre de stabilisation.

### Correctifs et optimisations

- Correction des six avertissements Pyflakes existants.
- Empreinte MD5 explicitement limitée à la compatibilité et marquée non cryptographique.
- Validation des colonnes autorisées dans les mises à jour SQL.
- Conservation de la compatibilité avec l’alias historique `finding["type"]`.
- Déduplication effectuée en une passe avec corroboration indépendante et confiance bornée.

### Vérification

- 15 tests réussis, 1 test ignoré dans l’environnement local.
- Compilation Python complète réussie.

### Durcissement final

- Ajout de tests pour les outils absents, les timeouts, les adaptateurs reverse indisponibles et les fichiers dépassant la limite configurée.
- La suite finale compte 20 tests réussis et 1 test ignoré dans l’environnement local.
- La couverture mesurée sur `core`, `modules.audit` et `modules.integration` est de 32 % ; aucun seuil artificiel de 100 % n’est imposé aux modules dépendant d’outils externes.
- Les alertes Bandit de haute sévérité sont nulles. Les alertes moyennes restantes sont documentées comme revue de sécurité non bloquante pour les appels réseau contrôlés, les sous-processus optionnels et les chemins temporaires.
