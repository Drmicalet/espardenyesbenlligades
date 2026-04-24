#!/bin/bash
# ============================================================
# 39-build-push.sh
# Construir imatges i pujar a ghcr.io
# Ús: ./39-build-push.sh [xinoxano|espardenyes|all]
# ============================================================
set -euo pipefail

REGISTRY="ghcr.io"
ORG="drmicalet"
TOKEN="${GITHUB_TOKEN:-}"

# Colors
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'

log()  { echo -e "${GREEN}[+]${NC} $1"; }
warn() { echo -e "${YELLOW}[!]${NC} $1"; }
err()  { echo -e "${RED}[-]${NC} $1" >&2; exit 1; }

# ----------------------------------------------------------
# Login a ghcr.io
# ----------------------------------------------------------
login_ghcr() {
    if [[ -z "$TOKEN" ]]; then
        echo -n "Introdueix el GitHub Token (o exporta GITHUB_TOKEN): "
        read -rs TOKEN
        echo
    fi
    log "Login a ${REGISTRY}..."
    echo "$TOKEN" | podman login ${REGISTRY} -u ${ORG} --password-stdin || \
        err "No es pot fer login a ghcr.io. Revisa el token."
    log "Login correcte."
}

# ----------------------------------------------------------
# Construir xinoxano
# ----------------------------------------------------------
build_xinoxano() {
    local TAG="${REGISTRY}/${ORG}/xinoxano:latest"
    log "Construint xinoxano..."
    cd /casa/v1-mlai/containers/xinoxano 2>/dev/null || {
        mkdir -p /casa/v1-mlai/containers/xinoxano
        # Descarregar Containerfile
        log "Descarregant Containerfile.xinoxano..."
        curl -sL https://paste.rs/hUfcM -o /casa/v1-mlai/containers/xinoxano/Containerfile
    }
    cd /casa/v1-mlai/containers/xinoxano
    [[ ! -f Containerfile ]] && curl -sL https://paste.rs/hUfcM -o Containerfile
    podman build -t "${TAG}" -t "${REGISTRY}/${ORG}/xinoxano:v1.0" . || \
        err "Error construint xinoxano"
    log "xinoxano construït: ${TAG}"
}

# ----------------------------------------------------------
# Construir espardenyesbenlligades
# ----------------------------------------------------------
build_espardenyes() {
    local TAG="${REGISTRY}/${ORG}/espardenyesbenlligades:latest"
    log "Construint espardenyesbenlligades v19..."
    
    local BDIR="/casa/v1-mlai/containers/espardenyesbenlligades"
    mkdir -p "${BDIR}"
    cd "${BDIR}"
    
    # Descarregar Containerfile si no existeix
    [[ ! -f Containerfile ]] && {
        log "Descarregant Containerfile.espardenyes..."
        curl -sL https://paste.rs/Y8RFQ -o Containerfile
    }
    
    # Verificar fitxers necessaris
    local MISSING=0
    for f in fail2ban-jail.local entrypoint-seguridad.sh pentest-cron.sh mlai-ens-auditoria.sh; do
        if [[ ! -f "$f" ]]; then
            warn "Falta: $f — cal copiar-lo al directori de build"
            MISSING=1
        fi
    done
    
    if [[ $MISSING -eq 1 ]]; then
        warn "Cal copiar els fitxers de context abans de construir."
        warn "Busca'ls a /casa/v1-mlai/g01/ o al zip 8espardenyesbenlligades.zip"
        return 1
    fi
    
    podman build -t "${TAG}" -t "${REGISTRY}/${ORG}/espardenyesbenlligades:v19.0" . || \
        err "Error construint espardenyesbenlligades"
    log "espardenyesbenlligades v19 construït: ${TAG}"
}

# ----------------------------------------------------------
# Push a ghcr.io
# ----------------------------------------------------------
push_image() {
    local IMG="$1"
    log "Pujant ${IMG}..."
    podman push "${IMG}" || err "Error pujant ${IMG}"
    log "${IMG} pujat correctament."
}

# ----------------------------------------------------------
# Main
# ----------------------------------------------------------
TARGET="${1:-all}"

case "$TARGET" in
    xinoxano)
        login_ghcr
        build_xinoxano
        push_image "${REGISTRY}/${ORG}/xinoxano:latest"
        push_image "${REGISTRY}/${ORG}/xinoxano:v1.0"
        ;;
    espardenyes)
        login_ghcr
        build_espardenyes
        push_image "${REGISTRY}/${ORG}/espardenyesbenlligades:latest"
        push_image "${REGISTRY}/${ORG}/espardenyesbenlligades:v19.0"
        ;;
    all)
        login_ghcr
        log "=== FASE 1: xinoxano (base) ==="
        build_xinoxano
        push_image "${REGISTRY}/${ORG}/xinoxano:latest"
        push_image "${REGISTRY}/${ORG}/xinoxano:v1.0"
        log ""
        log "=== FASE 2: espardenyesbenlligades v19 ==="
        build_espardenyes || {
            warn "No s'ha pogut construir espardenyes (falten fitxers de context)"
            warn "Copia els fitxers i torna a executar: ./39-build-push.sh espardenyes"
        }
        if podman image exists "${REGISTRY}/${ORG}/espardenyesbenlligades:latest"; then
            push_image "${REGISTRY}/${ORG}/espardenyesbenlligades:latest"
            push_image "${REGISTRY}/${ORG}/espardenyesbenlligades:v19.0"
        fi
        ;;
    *)
        echo "Ús: $0 [xinoxano|espardenyes|all]"
        echo ""
        echo "  xinoxano   — Construir i pujar la imatge base sandbox"
        echo "  espardenyes— Construir i pujar espardenyesbenlligades v19"
        echo "  all        — Tots dos (ordre: base primer)"
        exit 1
        ;;
esac

log "Finalitzat."
