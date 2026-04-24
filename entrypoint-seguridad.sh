#!/usr/bin/env bash
# =============================================================================
# entrypoint-seguridad.sh — MLAI Security Container Entrypoint
#
# Modos:
#   monitor     — Inicia fail2ban + loop de monitorizacion (por defecto)
#   pentest     — Ejecuta pentest inmediato y sale
#   full        — Alias de pentest full
#   quick       — Alias de pentest quick
#   ens         — Ejecuta autoevaluación ENS (RD 311/2022)
#   ens-quick   — ENS solo controles críticos
#   shell       — Abre bash interactivo
#
# Uso interno (CronJob): /opt/mlai/security/scripts/pentest-cron.sh [full|quick]
# Uso ENS:             /opt/mlai/security/scripts/mlai-ens-auditoria.sh
# =============================================================================

set -euo pipefail

LOG_DIR="${SECURITY_LOG_DIR:-/opt/mlai/security/logs}"
REPORT_DIR="${SECURITY_REPORT_DIR:-/opt/mlai/security/reports}"
HONEY_DIR="${HONEY_LOG_PATH:-/data/honeypot}"
NS="${NS:-mlai}"
HOST_IP="${HOST_IP:-192.168.1.247}"
MODE="${1:-monitor}"

# Colores
R='\033[0;31m'; G='\033[0;32m'; Y='\033[1;33m'
BD='\033[1m'; N='\033[0m'

log()  { echo -e "[$(date '+%Y-%m-%d %H:%M:%S')] ${G}[SEC]${N} $*"; }
warn() { echo -e "[$(date '+%Y-%m-%d %H:%M:%S')] ${Y}[SEC]${N} $*"; }
err()  { echo -e "[$(date '+%Y-%m-%d %H:%M:%S')] ${R}[SEC]${N} $*"; }

ensure_dirs() {
  mkdir -p "$LOG_DIR" "$REPORT_DIR"
  # Crear subdirectorios
  mkdir -p "${LOG_DIR}/full" "${LOG_DIR}/quick" "${LOG_DIR}/honeypot"
  mkdir -p "${REPORT_DIR}/lynis" "${REPORT_DIR}/nmap" "${REPORT_DIR}/kube-bench"
  mkdir -p "${REPORT_DIR}/trivy" "${REPORT_DIR}/nikto" "${REPORT_DIR}/ens"
  mkdir -p /opt/mlai/security/{policies,incidents,backups}
}

banner() {
  echo -e "${R}${BD}"
  echo "  ╔══════════════════════════════════════════════════════╗"
  echo "  ║       MLAI Security Container v1.3                  ║"
  echo "  ║       drmicalet SL — Pentesting + ENS + Monitoring  ║"
  echo "  ╚══════════════════════════════════════════════════════╝"
  echo -e "${N}"
  echo -e "  Modo:      ${BD}${MODE}${N}"
  echo -e "  Namespace: ${NS}"
  echo -e "  Target:    ${HOST_IP}"
  echo -e "  Logs:      ${LOG_DIR}"
  echo -e "  Reports:   ${REPORT_DIR}"
  echo ""
}

# ── Fail2ban ──
start_fail2ban() {
  if command -v fail2ban-client &>/dev/null; then
    log "Iniciando fail2ban..."
    mkdir -p /var/run/fail2ban
    fail2ban-client -x start 2>/dev/null || true
    log "fail2ban iniciado"
  else
    warn "fail2ban no encontrado, saltando"
  fi
}

# ── Monitorización continua de honeypot ──
monitor_honeypot() {
  log "Monitorizando honeypot en ${HONEY_DIR}..."

  while true; do
    # Analizar conexiones recientes del honeypot (mel-de-romer)
    if [[ -f "${HONEY_DIR}/cowrie.json" ]]; then
      RECENT=$(find "${HONEY_DIR}" -name "cowrie.json" -mmin -60 2>/dev/null | head -1)
      if [[ -n "$RECENT" ]]; then
        ATTEMPTS=$(grep -c '"event":"login_attempt"' "$RECENT" 2>/dev/null || echo "0")
        CONNS=$(grep -c '"event":"connection"' "$RECENT" 2>/dev/null || echo "0")
        if [[ "$ATTEMPTS" -gt 0 ]] || [[ "$CONNS" -gt 0 ]]; then
          warn "Honeypot (mel-de-romer): ${ATTEMPTS} intentos login, ${CONNS} conexiones (ultima hora)"
        fi
      fi
    fi

    # Check puertos abiertos inesperados
    UNEXPECTED=$(ss -tuln 2>/dev/null | grep -v -E ":(2222|8888|8000|8001|8080|11434|5432|6379|6333|3000|27017|7474|9200|9090|9091|80|443|5000|5380|8200|30300|30301|30302|6443)" | grep LISTEN || true)
    if [[ -n "$UNEXPECTED" ]]; then
      err "Puertos inesperados detectados:"
      echo "$UNEXPECTED"
      echo "[$(date)] PUERTOS INESPERADOS: $UNEXPECTED" >> "${LOG_DIR}/alerts.log"
    fi

    sleep 300  # Cada 5 minutos
  done
}

# ── Loop de monitorización ──
run_monitor() {
  log "Iniciando modo monitorización continua..."
  start_fail2ban

  # Loop principal
  while true; do
    log "Check de monitorización..."
    ss -tuln 2>/dev/null >> "${LOG_DIR}/ports-$(date +%Y%m%d).log" 2>/dev/null || true
    ps aux 2>/dev/null | grep -v grep | head -30 >> "${LOG_DIR}/ps-$(date +%Y%m%d).log" 2>/dev/null || true
    df -h / /data 2>/dev/null >> "${LOG_DIR}/disk-$(date +%Y%m%d).log" 2>/dev/null || true

    sleep 3600  # Cada hora
  done &

  # Monitor honeypot en paralelo
  monitor_honeypot &

  # Mantener contenedor vivo
  wait
}

# ── Pentest puntual ──
run_pentest() {
  local scan_type="${2:-full}"
  if command -v /opt/mlai/security/scripts/pentest-cron.sh &>/dev/null; then
    exec /opt/mlai/security/scripts/pentest-cron.sh "$scan_type"
  else
    err "pentest-cron.sh no encontrado"
    exit 1
  fi
}

# ── ENS Auditoría ──
run_ens() {
  local ens_mode=""
  case "$MODE" in
    ens-quick)  ens_mode="--quick" ;;
    ens)        ens_mode="" ;;
  esac

  if command -v /opt/mlai/security/scripts/mlai-ens-auditoria.sh &>/dev/null; then
    log "Ejecutando autoevaluación ENS (RD 311/2022)..."
    exec /opt/mlai/security/scripts/mlai-ens-auditoria.sh \
      ${ens_mode} \
      --output "${REPORT_DIR}/ens" \
      --format all
  else
    err "mlai-ens-auditoria.sh no encontrado en /opt/mlai/security/scripts/"
    exit 1
  fi
}

# ── Main ──
ensure_dirs
banner

case "$MODE" in
  monitor)
    run_monitor
    ;;
  pentest|full|quick)
    run_pentest "$MODE"
    ;;
  ens|ens-quick)
    run_ens
    ;;
  shell|bash)
    exec /bin/bash
    ;;
  *)
    echo "Uso: $0 [monitor|pentest|full|quick|ens|ens-quick|shell]"
    echo ""
    echo "  monitor     Monitorización continua (fail2ban + honeypot + puertos)"
    echo "  pentest     Pentest completo y sale"
    echo "  full        Alias de pentest full"
    echo "  quick       Pentest rápido y sale"
    echo "  ens         Autoevaluación ENS completa (RD 311/2022)"
    echo "  ens-quick   ENS solo controles críticos"
    echo "  shell       Bash interactivo"
    exit 1
    ;;
esac
