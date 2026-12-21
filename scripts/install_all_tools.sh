#!/usr/bin/env bash
# ============================================================================
#  r3con 8.17.0 — installation de tous les outils externes nécessaires
# ============================================================================
#  Par défaut : installation 100 % ESPACE UTILISATEUR (aucun sudo requis) :
#    - binaires dans ~/.local/bin        (grype, trivy, nuclei, osv-scanner,
#      capa, floss, ligolo-ng, syft, chisel/ffuf via Go si présent)
#    - virtualenvs dédiés dans ~/.local/venvs (semgrep, cve-bin-tool)
#    - extras Python dans le venv de r3con (unblob, ropper, checksec, angr,
#      qiling, frida-tools)
#
#  Options :
#    --system       Installer aussi les paquets système via apt (sudo requis)
#    --with-db      Télécharger les bases de vulnérabilités + templates Nuclei
#    --with-extra   Cloner les outils de labo (pwndbg, gef, FirmAE, Firmadyne,
#                   EMBA, firmwalker, Responder) dans ~/.local/share/r3con-tools
#    --no-python    Ne pas toucher au venv r3con ni aux venvs Python
#    --no-binaries  Ne pas télécharger les binaires GitHub
#    --yes          Mode non interactif pour apt
#    -h, --help     Afficher cette aide
#
#  Exemples :
#    bash scripts/install_all_tools.sh
#    bash scripts/install_all_tools.sh --system --with-db
#    bash scripts/install_all_tools.sh --with-extra --with-db
#
#  Sécurité : aucune clé ni token n'est écrit ; aucun `sudo` n'est appelé
#  sans l'option --system. Aucun paramètre `--force` n'est utilisé.
# ============================================================================
set -uo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN_DIR="${HOME}/.local/bin"
VENV_ROOT="${HOME}/.local/venvs"
SHARE_DIR="${HOME}/.local/share/r3con-tools"
R3CON_VENV="${PROJECT_ROOT}/.venv"

WITH_SYSTEM=0
WITH_DB=0
WITH_EXTRA=0
WITH_PYTHON=1
WITH_BINARIES=1
ASSUME_YES=0

# Versions épinglées (alignées sur l'installation validée de r3con 8.17.0)
GRYPE_V="${GRYPE_VERSION:-0.122.1}"
TRIVY_V="${TRIVY_VERSION:-0.77.0}"
NUCLEI_V="${NUCLEI_VERSION:-3.11.1}"
OSV_V="${OSV_VERSION:-2.8.0}"
CAPA_V="${CAPA_VERSION:-10.0.0}"
FLOSS_V="${FLOSS_VERSION:-3.2.0}"
LIGOLO_V="${LIGOLO_VERSION:-0.9.3}"
CHISEL_V="${CHISEL_VERSION:-v1.11.3}"

log()  { printf '\033[1;36m[r3con-tools]\033[0m %s\n' "$*"; }
ok()   { printf '  \033[1;32m[OK]\033[0m   %s\n' "$*"; }
warn() { printf '  \033[1;33m[WARN]\033[0m %s\n' "$*" >&2; }
err()  { printf '  \033[1;31m[ERR]\033[0m  %s\n' "$*" >&2; }
have() { command -v "$1" >/dev/null 2>&1; }

usage() { sed -n '2,29p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

while [ $# -gt 0 ]; do
    case "$1" in
        --system)       WITH_SYSTEM=1 ;;
        --with-db)      WITH_DB=1 ;;
        --with-extra)   WITH_EXTRA=1 ;;
        --no-python)    WITH_PYTHON=0 ;;
        --no-binaries)  WITH_BINARIES=0 ;;
        --yes)          ASSUME_YES=1 ;;
        -h|--help)      usage; exit 0 ;;
        *) err "Option inconnue: $1 (voir --help)"; exit 2 ;;
    esac
    shift
done

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/r3con-install.XXXXXX")"
trap 'rm -rf "${TMP_DIR}"' EXIT

mkdir -p "${BIN_DIR}" "${VENV_ROOT}"
case ":${PATH}:" in
    *":${BIN_DIR}:"*) ;;
    *) warn "${BIN_DIR} n'est pas dans le PATH — ajoutez : export PATH=\"\$HOME/.local/bin:\$PATH\"" ;;
esac

ARCH_RAW="$(uname -m 2>/dev/null || echo unknown)"
case "${ARCH_RAW}" in
    x86_64|amd64)  ARCH="amd64"; TRIVY_ARCH="64bit";  OSV_ARCH="amd64" ;;
    aarch64|arm64) ARCH="arm64"; TRIVY_ARCH="ARM64";  OSV_ARCH="arm64" ;;
    *)             ARCH="";     TRIVY_ARCH="";        OSV_ARCH="" ;;
esac

# ----------------------------------------------------------------------------
#  Utilitaires de téléchargement / installation
# ----------------------------------------------------------------------------
fetch() { # fetch <url> <dest>
    curl -fsSL --retry 3 --retry-delay 2 -m 600 -o "$2" "$1"
}

install_tar_bin() { # install_tar_bin <nom> <archive> <membre> [nom_installe]
    local name="$1" archive="$2" member="$3" target="${4:-$1}"
    local out="${BIN_DIR}/${target}"
    if have "${name}" && [ "${FORCE_REINSTALL:-0}" != "1" ]; then
        ok "${name} déjà présent ($(command -v "${name}"))"
        return 0
    fi
    local dir="${TMP_DIR}/tar-${target}"
    mkdir -p "${dir}"
    if tar -xzf "${archive}" -C "${dir}" "${member}" 2>/dev/null && [ -f "${dir}/${member}" ]; then
        install -m 0755 "${dir}/${member}" "${out}"
        ok "${name} -> ${out}"
    else
        warn "échec extraction ${member} depuis ${archive}"
    fi
}

install_zip_bin() { # install_zip_bin <nom> <archive> <membre> [nom_installe]
    local name="$1" archive="$2" member="$3" target="${4:-$1}"
    local out="${BIN_DIR}/${target}"
    if have "${name}" && [ "${FORCE_REINSTALL:-0}" != "1" ]; then
        ok "${name} déjà présent ($(command -v "${name}"))"
        return 0
    fi
    local dir="${TMP_DIR}/zip-${target}"
    mkdir -p "${dir}"
    if unzip -oq "${archive}" -d "${dir}" && [ -f "${dir}/${member}" ]; then
        install -m 0755 "${dir}/${member}" "${out}"
        ok "${name} -> ${out}"
    else
        warn "échec extraction ${member} depuis ${archive}"
    fi
}

pip_install_best_effort() { # pip_install_best_effort <pip> <étiquette> <paquets...>
    local pip="$1" label="$2"; shift 2
    if "${pip}" install -q "$@" >/dev/null 2>&1; then
        ok "pip ${label}: $*"
    else
        warn "pip ${label} a échoué pour: $* (réessayez à la main)"
    fi
}

# ----------------------------------------------------------------------------
#  1. Binaires externes (espace utilisateur)
# ----------------------------------------------------------------------------
install_binaries() {
    log "Binaires dans ${BIN_DIR} (arch=${ARCH:-inconnue})"
    if [ -z "${ARCH}" ]; then
        warn "Architecture ${ARCH_RAW} non gérée par les binaires précompilés — installez manuellement."
        return 0
    fi
    local d; d="${TMP_DIR}/dl"; mkdir -p "${d}"

    # --- Grype (CVE sur SBOM) ---
    if ! have grype; then
        fetch "https://github.com/anchore/grype/releases/download/v${GRYPE_V}/grype_${GRYPE_V}_linux_${ARCH}.tar.gz" "${d}/grype.tgz" \
            && install_tar_bin grype "${d}/grype.tgz" grype \
            || warn "téléchargement grype impossible"
    else ok "grype déjà présent ($(command -v grype))"; fi

    # --- Trivy (CVE fichiers système) ---
    if ! have trivy; then
        fetch "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_V}/trivy_${TRIVY_V}_Linux-${TRIVY_ARCH}.tar.gz" "${d}/trivy.tgz" \
            && install_tar_bin trivy "${d}/trivy.tgz" trivy \
            || warn "téléchargement trivy impossible"
    else ok "trivy déjà présent ($(command -v trivy))"; fi

    # --- Nuclei (scanner de vulnérabilités web) ---
    if ! have nuclei; then
        fetch "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_V}/nuclei_${NUCLEI_V}_linux_${ARCH}.zip" "${d}/nuclei.zip" \
            && install_zip_bin nuclei "${d}/nuclei.zip" nuclei \
            || warn "téléchargement nuclei impossible"
    else ok "nuclei déjà présent ($(command -v nuclei))"; fi

    # --- osv-scanner ---
    if ! have osv-scanner; then
        if fetch "https://github.com/google/osv-scanner/releases/download/v${OSV_V}/osv-scanner_linux_${OSV_ARCH}" "${d}/osv-scanner"; then
            install -m 0755 "${d}/osv-scanner" "${BIN_DIR}/osv-scanner" && ok "osv-scanner -> ${BIN_DIR}/osv-scanner"
        else
            warn "téléchargement osv-scanner impossible"
        fi
    else ok "osv-scanner déjà présent ($(command -v osv-scanner))"; fi

    # --- capa (règles embarquées par défaut) ---
    if ! have capa; then
        fetch "https://github.com/mandiant/capa/releases/download/v${CAPA_V}/capa-v${CAPA_V}-linux.zip" "${d}/capa.zip" \
            && install_zip_bin capa "${d}/capa.zip" capa \
            || warn "téléchargement capa impossible"
    else ok "capa déjà présent ($(command -v capa))"; fi

    # --- FLOSS (chaînes obfusquées) ---
    if ! have floss; then
        fetch "https://github.com/mandiant/flare-floss/releases/download/v${FLOSS_V}/floss-v${FLOSS_V}-linux.zip" "${d}/floss.zip" \
            && install_zip_bin floss "${d}/floss.zip" floss \
            || warn "téléchargement floss impossible"
    else ok "floss déjà présent ($(command -v floss))"; fi

    # --- ligolo-ng (proxy + agent) ---
    if ! have ligolo-ng; then
        fetch "https://github.com/nicocha30/ligolo-ng/releases/download/v${LIGOLO_V}/ligolo-ng_proxy_${LIGOLO_V}_linux_${ARCH}.tar.gz" "${d}/ligolo-proxy.tgz" \
            && install_tar_bin ligolo-ng "${d}/ligolo-proxy.tgz" proxy ligolo-ng \
            || warn "téléchargement ligolo-ng proxy impossible"
    else ok "ligolo-ng déjà présent ($(command -v ligolo-ng))"; fi
    if ! have ligolo-ng-agent; then
        fetch "https://github.com/nicocha30/ligolo-ng/releases/download/v${LIGOLO_V}/ligolo-ng_agent_${LIGOLO_V}_linux_${ARCH}.tar.gz" "${d}/ligolo-agent.tgz" \
            && install_tar_bin ligolo-ng-agent "${d}/ligolo-agent.tgz" agent ligolo-ng-agent \
            || warn "téléchargement ligolo-ng agent impossible"
    else ok "ligolo-ng-agent déjà présent ($(command -v ligolo-ng-agent))"; fi

    # --- Syft (SBOM) : installeur officiel Anchore si absent ---
    if ! have syft; then
        if curl -fsSL -m 300 https://raw.githubusercontent.com/anchore/syft/main/install.sh -o "${d}/syft-install.sh"; then
            sh "${d}/syft-install.sh" -b "${BIN_DIR}" >/dev/null 2>&1 \
                && ok "syft -> ${BIN_DIR}/syft" || warn "installation syft échouée"
        else
            warn "script d'installation syft inaccessible"
        fi
    else ok "syft déjà présent ($(command -v syft))"; fi

    # --- chisel / ffuf via Go si absents et Go présent ---
    if have go; then
        if ! have chisel; then
            GOBIN="${BIN_DIR}" go install "github.com/jpillora/chisel@${CHISEL_V}" >/dev/null 2>&1 \
                && ok "chisel -> ${BIN_DIR}/chisel" || warn "go install chisel échoué"
        else ok "chisel déjà présent ($(command -v chisel))"; fi
        if ! have ffuf; then
            GOBIN="${BIN_DIR}" go install github.com/ffuf/ffuf/v2@latest >/dev/null 2>&1 \
                && ok "ffuf -> ${BIN_DIR}/ffuf" || warn "go install ffuf échoué"
        else ok "ffuf déjà présent ($(command -v ffuf))"; fi
    else
        warn "Go absent : chisel/ffuf ne seront pas installés par ce script."
    fi
}

# ----------------------------------------------------------------------------
#  2. Python : venv r3con + venvs dédiés
# ----------------------------------------------------------------------------
install_python() {
    log "Environnements Python"
    if ! have python3; then warn "python3 absent — installez-le d'abord (ou --system)."; return 0; fi

    # Venv principal r3con
    if [ ! -x "${R3CON_VENV}/bin/python" ]; then
        python3 -m venv "${R3CON_VENV}" || { warn "création venv r3con impossible"; return 0; }
    fi
    "${R3CON_VENV}/bin/pip" install -q -U pip setuptools wheel >/dev/null 2>&1 || warn "pip upgrade r3con venv échoué"
    if "${R3CON_VENV}/bin/pip" install -q -e "${PROJECT_ROOT}[full]" >/dev/null 2>&1; then
        ok "r3con + extras [full] installés dans ${R3CON_VENV}"
    else
        warn "installation de r3con [full] échouée (le venv peut rester partiel)"
    fi
    pip_install_best_effort "${R3CON_VENV}/bin/pip" "unblob (firmware)" unblob
    pip_install_best_effort "${R3CON_VENV}/bin/pip" "ropper" ropper
    pip_install_best_effort "${R3CON_VENV}/bin/pip" "checksec" checksec
    pip_install_best_effort "${R3CON_VENV}/bin/pip" "angr" angr
    pip_install_best_effort "${R3CON_VENV}/bin/pip" "qiling" qiling
    pip_install_best_effort "${R3CON_VENV}/bin/pip" "frida-tools" frida-tools

    local entry
    for entry in "${R3CON_VENV}/bin/unblob" "${R3CON_VENV}/bin/ropper" "${R3CON_VENV}/bin/checksec" "${R3CON_VENV}/bin/r3con"; do
        [ -x "${entry}" ] && ln -sf "${entry}" "${BIN_DIR}/$(basename "${entry}")"
    done

    # Venvs isolés (pour ne pas polluer le venv r3con)
    python3 -m venv "${VENV_ROOT}/semgrep" >/dev/null 2>&1 || true
    pip_install_best_effort "${VENV_ROOT}/semgrep/bin/pip" "semgrep" semgrep
    [ -x "${VENV_ROOT}/semgrep/bin/semgrep" ] && ln -sf "${VENV_ROOT}/semgrep/bin/semgrep" "${BIN_DIR}/semgrep" && ok "semgrep -> ${BIN_DIR}/semgrep"

    python3 -m venv "${VENV_ROOT}/cve-bin-tool" >/dev/null 2>&1 || true
    pip_install_best_effort "${VENV_ROOT}/cve-bin-tool/bin/pip" "cve-bin-tool" cve-bin-tool
    [ -x "${VENV_ROOT}/cve-bin-tool/bin/cve-bin-tool" ] && ln -sf "${VENV_ROOT}/cve-bin-tool/bin/cve-bin-tool" "${BIN_DIR}/cve-bin-tool" && ok "cve-bin-tool -> ${BIN_DIR}/cve-bin-tool"

    # frida-tools en venv dédié (les roues peuvent être lourdes)
    python3 -m venv "${VENV_ROOT}/frida" >/dev/null 2>&1 || true
    pip_install_best_effort "${VENV_ROOT}/frida/bin/pip" "frida-tools" frida-tools
    local f
    for f in "${VENV_ROOT}/frida/bin"/frida*; do
        [ -x "${f}" ] && ln -sf "${f}" "${BIN_DIR}/$(basename "${f}")"
    done

    # one_gadget (Ruby) si gem présent
    if ! have one_gadget && have gem; then
        gem install --user-install one_gadget >/dev/null 2>&1 && ok "one_gadget installé" || warn "gem install one_gadget échoué"
    fi
}

# ----------------------------------------------------------------------------
#  3. Paquets système (option --system, sudo requis)
# ----------------------------------------------------------------------------
apt_install_one() { # apt_install_one <paquet>
    local pkg="$1"
    apt-cache show -qq "${pkg}" >/dev/null 2>&1 || { warn "paquet apt introuvable: ${pkg}"; return 0; }
    if [ "${ASSUME_YES}" -eq 1 ]; then
        DEBIAN_FRONTEND=noninteractive ${SUDO} apt-get install -y --no-install-recommends "${pkg}" >/dev/null 2>&1 \
            && ok "apt ${pkg}" || warn "échec apt ${pkg}"
    else
        ${SUDO} apt-get install -y --no-install-recommends "${pkg}" >/dev/null 2>&1 \
            && ok "apt ${pkg}" || warn "échec apt ${pkg}"
    fi
}

install_system() {
    log "Paquets système (--system)"
    if ! have apt-get; then
        warn "apt-get absent : passez par le gestionnaire de votre distribution."
        return 0
    fi
    if [ "$(id -u)" -eq 0 ]; then SUDO=""; elif have sudo; then SUDO="sudo"; else
        warn "sudo absent et pas root : paquets système ignorés."; return 0
    fi
    ${SUDO} apt-get update -qq || { warn "apt-get update a échoué"; return 0; }
    local pkgs=(
        # bases
        python3 python3-venv python3-dev python3-pip build-essential git curl wget
        unzip ca-certificates xz-utils bzip2 gzip lz4 zstd p7zip-full file binutils
        libmagic1 libpcap-dev patchelf
        # firmware
        binwalk squashfs-tools cabextract sasquatch
        # binaire / reverse / dynamic
        radare2 rizin gdb gdb-multiarch strace ltrace qemu-user qemu-user-static
        qemu-system-arm qemu-system-mips qemu-system-x86 valgrind
        # fuzzing
        afl++ honggfuzz radamsa
        # malwares / réseau / forensics
        yara clamav ssdeep tshark tcpdump wireshark bettercap nmap ffuf sqlmap hydra
        # APK
        jadx apktool dex2jar apksigner zipalign default-jre-headless
        # divers
        ruby zeek metasploit-framework netexec python3-impacket
    )
    local p
    for p in "${pkgs[@]}"; do
        have "${p}" && continue   # nom de commande identique au paquet
        apt_install_one "${p}"
    done
    # Ghidra n'est pas toujours packagé : rappel si absent
    have analyzeHeadless || have ghidra || warn "Ghidra/analyzeHeadless absent : installez Ghidra manuellement (ou via votre dépôt)."
}

# ----------------------------------------------------------------------------
#  4. Outils de labo (option --with-extra)
# ----------------------------------------------------------------------------
git_clone_optional() { # git_clone_optional <nom> <url> [sous-dossier]
    local name="$1" url="$2" sub="${3:-$1}"
    local dst="${SHARE_DIR}/${sub}"
    if [ -d "${dst}/.git" ]; then ok "${name} déjà cloné (${dst})"; return 0; fi
    mkdir -p "${SHARE_DIR}"
    if git clone --depth 1 -q "${url}" "${dst}" 2>/dev/null; then
        ok "${name} -> ${dst}"
    else
        warn "clone ${name} impossible (${url})"
    fi
}

install_extra() {
    log "Outils de labo (--with-extra) dans ${SHARE_DIR}"
    mkdir -p "${SHARE_DIR}"
    git_clone_optional pwndbg    https://github.com/pwndbg/pwndbg.git
    git_clone_optional gef       https://github.com/hugsy/gef.git
    git_clone_optional firmwalker https://github.com/craigz28/firmwalker.git
    git_clone_optional FirmAE    https://github.com/pr0v3rbs/FirmAE.git
    git_clone_optional Firmadyne https://github.com/firmadyne/firmadyne.git
    git_clone_optional EMBA      https://github.com/e-m-b-a/emba.git
    git_clone_optional Responder https://github.com/lgandx/Responder.git
    cat <<EOF
  Rappel : FirmAE/Firmadyne/QEMU nécessitent des droits et une configuration
  réseau dédiée ; ils ne sont volontairement ni activés ni lancés ici.
  pwndbg  : echo "source ${SHARE_DIR}/pwndbg/gdbinit.py" >> ~/.gdbinit
  gef     : echo "source ${SHARE_DIR}/gef/gef.py" >> ~/.gdbinit
  firmwalker : ${SHARE_DIR}/firmwalker/firmwalker.sh <racine_extraite>
  EMBA    : ${SHARE_DIR}/EMBA/emba.sh -f <firmware> -l <log_dir>
EOF
}

# ----------------------------------------------------------------------------
#  5. Bases de vulnérabilités (option --with-db)
# ----------------------------------------------------------------------------
init_dbs() {
    log "Bases de vulnérabilités (--with-db)"
    local g="${BIN_DIR}/grype" t="${BIN_DIR}/trivy" c="${BIN_DIR}/cve-bin-tool" n="${BIN_DIR}/nuclei"
    if [ -x "${g}" ]; then "${g}" db update && ok "base Grype à jour" || warn "grype db update échoué"; fi
    if [ -x "${t}" ]; then "${t}" image --download-db-only && ok "base Trivy à jour" || warn "trivy --download-db-only échoué"; fi
    if [ -x "${n}" ]; then "${n}" -update-templates >/dev/null 2>&1 && ok "templates Nuclei à jour" || warn "templates Nuclei: échec"; fi
    if [ -x "${c}" ]; then
        warn "cve-bin-tool --update now peut être long (miroirs NVD) — lancement..."
        "${c}" --update now || warn "base cve-bin-tool: échec (relancez plus tard)"
    fi
    cat <<'EOF'
  Emplacements : Grype ~/.cache/grype ; Trivy ~/.cache/trivy ;
  cve-bin-tool ~/.cache/cve-bin-tool ; Nuclei ~/.local/nuclei-templates.
  Sans réseau, les moteurs CVE se rabattent sur les données déjà en cache.
EOF
}

# ----------------------------------------------------------------------------
#  6. Vérification finale
# ----------------------------------------------------------------------------
verify() {
    printf '\n\033[1;35m=== Vérification des outils ===\033[0m\n'
    local tools=(
        r3con python3 r2 rizin ghidra analyzeHeadless gdb gdb-multiarch strace ltrace
        binwalk unblob sasquatch unsquashfs 7z cabextract
        syft grype trivy cve-bin-tool osv-scanner
        capa floss yara clamscan ssdeep
        nuclei semgrep ffuf sqlmap hydra nmap nxc impacket-GetNPUsers chisel ligolo-ng ligolo-ng-agent
        qemu-x86_64 qemu-arm valgrind afl-fuzz honggfuzz radamsa
        jadx apktool apksigner zipalign tshark tcpdump zeek frida one_gadget
        checksec ropper pwn
    )
    local missing=() t
    for t in "${tools[@]}"; do
        if have "${t}"; then
            printf '  \033[1;32m[OK]\033[0m      %-22s %s\n' "${t}" "$(command -v "${t}")"
        else
            printf '  \033[1;33m[absent]\033[0m  %-22s\n' "${t}"
            missing+=("${t}")
        fi
    done
    # Entrée r3con du venv
    if [ -x "${R3CON_VENV}/bin/r3con" ]; then
        ln -sf "${R3CON_VENV}/bin/r3con" "${BIN_DIR}/r3con"
        ok "r3con -> ${BIN_DIR}/r3con"
    fi
    printf '\n'
    if [ "${#missing[@]}" -eq 0 ]; then
        ok "Tous les outils de la liste sont présents."
    else
        log "Outils absents (${#missing[@]}): ${missing[*]}"
        cat <<'EOF'
  Options utiles :
    - bash scripts/install_all_tools.sh --system      # paquets apt (sudo)
    - bash scripts/install_all_tools.sh --with-extra  # pwndbg/gef/EMBA/FirmAE...
    - bash scripts/install_all_tools.sh --with-db     # bases CVE / templates Nuclei
  Certains outils lourds (ghidra selon distro, zeek, metasploit, one_gadget)
  peuvent nécessiter un dépôt ou une installation manuelle dédiée.
EOF
    fi
}

# ----------------------------------------------------------------------------
main() {
    log "Projet r3con : ${PROJECT_ROOT}"
    log "Cible : ${BIN_DIR} / ${VENV_ROOT} (utilisateur uniquement par défaut)"
    [ "${WITH_SYSTEM}" -eq 1 ]   && install_system
    [ "${WITH_BINARIES}" -eq 1 ] && install_binaries
    [ "${WITH_PYTHON}" -eq 1 ]   && install_python
    [ "${WITH_EXTRA}" -eq 1 ]    && install_extra
    [ "${WITH_DB}" -eq 1 ]       && init_dbs
    verify
    log "Terminé. Exportez PATH si besoin : export PATH=\"\$HOME/.local/bin:\$PATH\""
}

main "$@"
