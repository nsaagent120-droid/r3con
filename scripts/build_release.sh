#!/usr/bin/env bash
# build_release.sh — packaging séparé r3con Community/Pro ↔ Enterprise.
#
# Ne pousse RIEN : produit des artefacts locaux dans dist/.
#
# Usage :
#   ./scripts/build_release.sh --edition community
#   ./scripts/build_release.sh --edition enterprise --enterprise-dir ~/Desktop/r3con-enterprise
#
# Options :
#   --edition community|enterprise   édition à construire (obligatoire)
#   --enterprise-dir DIR             dépôt privé (requis pour enterprise)
#   --skip-tests                     ne pas lancer pytest
#   --skip-audit                     ne pas lancer l'audit de licences
#   --dry-run                        affiche les actions sans exécuter
#   -h, --help                       cette aide
set -euo pipefail

EDITION=""
ENTERPRISE_DIR=""
SKIP_TESTS=0
SKIP_AUDIT=0
DRY_RUN=0

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

usage() {
    sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'
}

log()  { printf '[build] %s\n' "$*"; }
fail() { printf '[build] ERREUR : %s\n' "$*" >&2; exit 1; }
run()  {
    if [[ "$DRY_RUN" == "1" ]]; then
        printf '[dry-run] %s\n' "$*"
    else
        "$@"
    fi
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --edition)        EDITION="${2:-}"; shift 2 ;;
        --enterprise-dir) ENTERPRISE_DIR="${2:-}"; shift 2 ;;
        --skip-tests)     SKIP_TESTS=1; shift ;;
        --skip-audit)     SKIP_AUDIT=1; shift ;;
        --dry-run)        DRY_RUN=1; shift ;;
        -h|--help)        usage; exit 0 ;;
        *) fail "option inconnue : $1" ;;
    esac
done

[[ -n "$EDITION" ]] || { usage; fail "--edition est obligatoire"; }
[[ "$EDITION" == "community" || "$EDITION" == "enterprise" ]] \
    || fail "--edition doit valoir community ou enterprise"

PYTHON="${PYTHON:-$ROOT/.venv/bin/python}"
[[ -x "$PYTHON" ]] || PYTHON="$(command -v python3 || true)"
[[ -n "$PYTHON" ]] || fail "python3 introuvable"

# ── garde-fous de séparation ──────────────────────────────────────────
check_public_is_clean() {
    log "Vérification : aucun code Enterprise dans le cœur public…"
    local hits
    hits="$(grep -RInE 'LicenseGate|r3con_enterprise|ENT-[A-Z0-9]{4,}' \
        "$ROOT/core" "$ROOT/cli" "$ROOT/modules" "$ROOT/plugins" \
        --include='*.py' 2>/dev/null || true)"
    if [[ -n "$hits" ]]; then
        printf '%s\n' "$hits" >&2
        fail "code/référence Enterprise détecté dans le cœur public"
    fi
    log "OK : cœur public propre."
}

check_worktree() {
    if git -C "$ROOT" rev-parse --git-dir >/dev/null 2>&1; then
        if [[ -n "$(git -C "$ROOT" status --porcelain)" ]]; then
            log "ATTENTION : working tree non propre (WIP). Aucun commit/push ne sera fait."
        fi
    fi
}

run_tests() {
    [[ "$SKIP_TESTS" == "1" ]] && { log "Tests ignorés (--skip-tests)."; return; }
    log "Tests publics (lot extensions)…"
    run "$PYTHON" -m pytest "$ROOT/tests/test_extensions_api.py" -q
}

run_audit() {
    [[ "$SKIP_AUDIT" == "1" ]] && { log "Audit ignoré (--skip-audit)."; return; }
    log "Audit de licences…"
    local sbom="$ROOT/dist/sbom/licenses.json"
    run mkdir -p "$ROOT/dist/sbom"
    if "$PYTHON" -m pip show pip-licenses >/dev/null 2>&1; then
        run "$PYTHON" -m piplicenses --format=json > "$sbom"
        run "$PYTHON" "$ROOT/scripts/audit_licenses.py" "$sbom"
    else
        log "pip-licenses absent : audit sauté (installez-le pour un audit bloquant)."
    fi
}

# ── builds ────────────────────────────────────────────────────────────
build_community() {
    check_public_is_clean
    check_worktree
    run_tests
    run_audit
    log "Build sdist + wheel Community/Pro…"
    run "$PYTHON" -m build --outdir "$ROOT/dist/community"
    log "Artefacts : $ROOT/dist/community/"
}

build_enterprise() {
    [[ -n "$ENTERPRISE_DIR" ]] || fail "--enterprise-dir requis pour l'édition enterprise"
    [[ -d "$ENTERPRISE_DIR" ]] || fail "dépôt privé introuvable : $ENTERPRISE_DIR"
    check_public_is_clean
    log "Cœur public utilisé comme dépendance : $ROOT (version $(cat "$ROOT/core/__version__.py" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1))"
    log "Build du paquet privé…"
    run bash -c "cd '$ENTERPRISE_DIR' && '$PYTHON' -m build --outdir '$ROOT/dist/enterprise'"
    log "SBOM Enterprise : voir CI (ci-enterprise.yml) — audit bloquant avant publication."
    log "Artefacts : $ROOT/dist/enterprise/"
    log "Rappel : ne JAMAIS publier ces artefacts sur un index public."
}

case "$EDITION" in
    community)  build_community ;;
    enterprise) build_enterprise ;;
esac

log "Terminé."
