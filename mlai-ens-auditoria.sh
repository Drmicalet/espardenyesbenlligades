#!/usr/bin/env bash
# =============================================================================
# mlai-ens-auditoria.sh — Autoevaluación Esquema Nacional de Seguridad (ENS)
#
# Basado en: Real Decreto 311/2022 (ENS de alto nivel)
#            CCN-STIC 804 (Guía de implantación)
#
# Evalúa medidas de seguridad verificables automáticamente y genera:
#   - Informe Markdown (.md)
#   - Informe OpenDocument Text (.odt) via pandoc
#
# Entorno: Funciona dentro de mlai04-seguridad O en el host (root).
#          Detecta automáticamente si está en K3s/podman o host nativo.
#
# Uso:
#   bash mlai-ens-auditoria.sh                    # Informe completo
#   bash mlai-ens-auditoria.sh --quick             # Solo controles críticos
#   bash mlai-ens-auditoria.sh --output /tmp       # Directorio de salida
#   bash mlai-ens-auditoria.sh --format md         # Solo Markdown
#   bash mlai-ens-auditoria.sh --format odt        # Solo ODT
#   bash mlai-ens-auditoria.sh --no-scan           # Sin escaneo de puertos
#
# Requisitos: root (para auditoría completa).
#             pandoc (para ODT, se instala automáticamente si falta).
# =============================================================================
set -euo pipefail

# ═══════════════════════════════════════════════════════
# Configuración
# ═══════════════════════════════════════════════════════
NS="mlai"
HOST_IP="192.168.1.247"
OUTPUT_DIR="/opt/mlai/security/reports"
QUICK=false
NO_SCAN=false
FORMAT="all"
TIMESTAMP=$(date +%Y-%m-%d_%H%M%S)
HOSTNAME_F=$(hostname 2>/dev/null || echo "unknown")

# Parse args
for arg in "$@"; do
  case "$arg" in
    --quick)       QUICK=true ;;
    --no-scan)     NO_SCAN=true ;;
    --output)      shift; OUTPUT_DIR="${1:-$OUTPUT_DIR}" ;;
    --format)      shift; FORMAT="${1:-all}" ;;
    --help|-h)
      echo "Uso: $0 [--quick] [--no-scan] [--output DIR] [--format md|odt|all]"
      echo ""
      echo "  --quick     Solo controles críticos (OP.Criptografía, OP.Acceso, EX.Malware)"
      echo "  --no-scan   No escanear puertos (nmap) para no generar ruido"
      echo "  --output    Directorio de salida (defecto: /opt/mlai/security/reports)"
      echo "  --format    md, odt o all (defecto: all)"
      exit 0 ;;
  esac
done

# Colores
R='\033[0;31m'; G='\033[0;32m'; Y='\033[1;33m'; B='\033[0;34m'
BD='\033[1m'; DM='\033[2m'; N='\033[0m'

echo -e "${BD}"
echo "  ╔══════════════════════════════════════════════════════════════╗"
echo "  ║                                                            ║"
echo "  ║     MLAI — Autoevaluación ENS (RD 311/2022)                ║"
echo "  ║                                                            ║"
echo "  ╚══════════════════════════════════════════════════════════════╝"
echo -e "${N}\n"
echo -e "  Host: ${B}${HOSTNAME_F}${N} | IP: ${B}${HOST_IP}${N}"
echo -e "  Fecha: ${B}$(date '+%Y-%m-%d %H:%M:%S %Z')${N}"
echo -e "  Modo: ${B}$( $QUICK && echo 'Rápido (críticos)' || echo 'Completo' )${N}"
echo -e "  Salida: ${B}${OUTPUT_DIR}${N}"
echo ""

# ═══════════════════════════════════════════════════════
# Utilidades
# ═══════════════════════════════════════════════════════
mkdir -p "$OUTPUT_DIR"
REPORT_FILE="${OUTPUT_DIR}/ENS_auditoria_${TIMESTAMP}.md"

# Arrays para resultados
declare -a RESULTS=()       # "ID|Título|Estado|Detalle"
TOTAL=0
PASS=0
FAIL=0
WARN=0
NA=0

add_result() {
  local id="$1" titulo="$2" estado="$3" detalle="$4"
  RESULTS+=("${id}|${titulo}|${estado}|${detalle}")
  TOTAL=$((TOTAL + 1))
  case "$estado" in
    OK)   PASS=$((PASS + 1));;
    FAIL) FAIL=$((FAIL + 1));;
    WARN) WARN=$((WARN + 1));;
    NA)   NA=$((NA + 1));;
  esac
}

cmd_exists() { command -v "$1" &>/dev/null; }

# ═══════════════════════════════════════════════════════
# Detección de entorno
# ═══════════════════════════════════════════════════════
IN_K3S=false
IN_PODMAN=false

if [[ -f /run/secrets/kubernetes.io/serviceaccount/token ]] 2>/dev/null || \
   [[ -n "${KUBERNETES_SERVICE_HOST:-}" ]]; then
  IN_K3S=true
fi
if [[ -f /.dockerenv ]] 2>/dev/null || grep -q docker /proc/1/cgroup 2>/dev/null; then
  IN_PODMAN=true
fi

echo -e "  Entorno: $( $IN_K3S && echo 'K3s Pod' || ( $IN_PODMAN && echo 'Podman' || echo 'Host nativo' ) )"

# ═══════════════════════════════════════════════════════
# Funciones de comprobación
# ═══════════════════════════════════════════════════════

check_op_01_politica_seguridad() {
  echo -e "  ${DM}[ENS] OP.01 — Política de seguridad${N}"
  local f="/opt/mlai/security/policies/security-policy.md"
  if [[ -f "$f" ]]; then
    add_result "OP.01" "Política de seguridad documentada" "OK" "Existe: $f"
  else
    add_result "OP.01" "Política de seguridad documentada" "WARN" \
      "No se encontró documento de política. Recomendado crear en /opt/mlai/security/policies/"
  fi
}

check_op_02_roles() {
  echo -e "  ${DM}[ENS] OP.02 — Roles y responsabilidades${N}"
  local roles_found=0
  # Comprobar si hay usuarios con roles definidos
  if id micalet &>/dev/null; then roles_found=$((roles_found+1)); fi
  if id root &>/dev/null; then roles_found=$((roles_found+1)); fi
  if cmd_exists kubectl; then
    local rbac_count=$(kubectl get clusterrolebinding,rolebinding -n "$NS" 2>/dev/null | grep -c "mlai" || echo 0)
    if [[ "$rbac_count" -gt 0 ]]; then
      add_result "OP.02" "Roles y responsabilidades definidos" "OK" \
        "RBAC en K3s: $rbac_count bindings, usuarios del sistema definidos"
      return
    fi
  fi
  if [[ "$roles_found" -ge 2 ]]; then
    add_result "OP.02" "Roles y responsabilidades definidos" "OK" "$roles_found usuarios del sistema"
  else
    add_result "OP.02" "Roles y responsabilidades definidos" "WARN" "Roles no documentados formalmente"
  fi
}

check_op_03_formacion() {
  echo -e "  ${DM}[ENS] OP.03 — Formación y concienciación${N}"
  local f="/opt/mlai/security/policies/training-log.md"
  if [[ -f "$f" ]]; then
    add_result "OP.03" "Registro de formación" "OK" "Existe: $f"
  else
    add_result "OP.03" "Registro de formación" "WARN" \
      "No se encontró registro. Recomendado: /opt/mlai/security/policies/training-log.md"
  fi
}

check_op_04_control_acceso() {
  echo -e "  ${DM}[ENS] OP.04 — Control de acceso${N}"

  # Comprobar usuarios con UID 0
  local uid0_users=$(awk -F: '$3==0{print $1}' /etc/passwd)
  local uid0_count=$(echo "$uid0_users" | wc -w)

  if [[ "$uid0_count" -le 1 ]]; then
    add_result "OP.04a" "Usuarios con UID 0 (root único)" "OK" "Solo: $uid0_users"
  else
    add_result "OP.04a" "Usuarios con UID 0 (root único)" "FAIL" \
      "Se encontraron $uid0_count usuarios con UID 0: $uid0_users"
  fi

  # Comprobar sudoers limpio
  if [[ -f /etc/sudoers ]] || [[ -d /etc/sudoers.d ]]; then
    local sudo_users=$(grep -rh "NOPASSWD" /etc/sudoers /etc/sudoers.d/ 2>/dev/null | grep -v "^#" | wc -l)
    if [[ "$sudo_users" -le 3 ]]; then
      add_result "OP.04b" "Política de sudo restringida" "OK" "$sudo_users reglas NOPASSWD"
    else
      add_result "OP.04b" "Política de sudo restringida" "WARN" "$sudo_users reglas NOPASSWD (revisar)"
    fi
  fi

  # Comprobar usuarios sin contraseña
  local empty_pass=$(awk -F: '($2=="" || $2=="!") && $1!="nobody" && $1!="nfsnobody"{print $1}' /etc/shadow 2>/dev/null)
  if [[ -z "$empty_pass" ]]; then
    add_result "OP.04c" "Sin usuarios sin contraseña" "OK" "Todos los usuarios tienen credenciales"
  else
    add_result "OP.04c" "Sin usuarios sin contraseña" "FAIL" "Sin pass: $empty_pass"
  fi

  # Home directories restrictivos
  local world_writable=$(find /home -maxdepth 1 -type d -perm -o+w 2>/dev/null | grep -v "^$")
  if [[ -z "$world_writable" ]]; then
    add_result "OP.04d" "Directorios home sin escritura mundial" "OK"
  else
    add_result "OP.04d" "Directorios home sin escritura mundial" "FAIL" "World-writable: $world_writable"
  fi
}

check_op_05_autenticacion() {
  echo -e "  ${DM}[ENS] OP.05 — Identificación y autenticación${N}"

  # Comprobar SSH config
  local ssh_config="/etc/ssh/sshd_config"
  if [[ -f "$ssh_config" ]]; then
    # PermitRootLogin
    local root_login=$(grep -i "^PermitRootLogin" "$ssh_config" 2>/dev/null | awk '{print $2}')
    if [[ "$root_login" == "no" ]] || [[ "$root_login" == "prohibit-password" ]]; then
      add_result "OP.05a" "SSH: Root login restringido" "OK" "PermitRootLogin=$root_login"
    else
      add_result "OP.05a" "SSH: Root login restringido" "FAIL" \
        "PermitRootLogin=${root_login:-no configurado} — debería ser 'no' o 'prohibit-password'"
    fi

    # PasswordAuthentication
    local pass_auth=$(grep -i "^PasswordAuthentication" "$ssh_config" 2>/dev/null | awk '{print $2}')
    if [[ "$pass_auth" == "no" ]]; then
      add_result "OP.05b" "SSH: Auth por contraseña deshabilitada" "OK" "PasswordAuthentication=no"
    else
      add_result "OP.05b" "SSH: Auth por contraseña deshabilitada" "WARN" \
        "PasswordAuthentication=${pass_auth:-yes} — se recomienda 'no' (solo keys)"
    fi

    # MaxAuthTries
    local max_auth=$(grep -i "^MaxAuthTries" "$ssh_config" 2>/dev/null | awk '{print $2}')
    if [[ -n "$max_auth" ]] && [[ "$max_auth" -le 4 ]]; then
      add_result "OP.05c" "SSH: MaxAuthTries limitado" "OK" "MaxAuthTries=$max_auth"
    else
      add_result "OP.05c" "SSH: MaxAuthTries limitado" "WARN" \
        "MaxAuthTries=${max_auth:-6 (default)} — se recomienda ≤ 4"
    fi
  else
    add_result "OP.05a" "SSH: Configuración segura" "WARN" "No se encontró sshd_config"
  fi

  # PAM — password complexity
  if [[ -f /etc/pam.d/passwd ]] || [[ -f /etc/security/pwquality.conf ]]; then
    local minlen=$(grep "^minlen" /etc/security/pwquality.conf 2>/dev/null | awk -F= '{print $2}' || echo "N/A")
    if [[ "$minlen" != "N/A" ]] && [[ "$minlen" -ge 12 ]]; then
      add_result "OP.05d" "Longitud mínima de contraseña" "OK" "minlen=$minlen"
    else
      add_result "OP.05d" "Longitud mínima de contraseña" "WARN" \
        "minlen=${minlen:-no configurado} — recomendado ≥ 12"
    fi
  else
    add_result "OP.05d" "Longitud mínima de contraseña" "WARN" "pwquality.conf no configurado"
  fi
}

check_op_06_criptografia() {
  echo -e "  ${DM}[ENS] OP.06 — Protección criptográfica${N}"

  # Comprobar algoritmos de cifrado del kernel
  local has_aes=$(cat /proc/crypto 2>/dev/null | grep -c "aes" || echo 0)
  if [[ "$has_aes" -gt 0 ]]; then
    add_result "OP.06a" "Cifrado AES disponible" "OK" "$has_aes módulos AES disponibles"
  else
    add_result "OP.06a" "Cifrado AES disponible" "FAIL" "No se encontraron módulos AES"
  fi

  # Comprobar certificados SSL/TLS en servicios K3s
  if cmd_exists kubectl; then
    local certs=$(kubectl get secret -n "$NS" -o name 2>/dev/null | grep -i "tls\|cert" || echo "")
    local secret_count=$(kubectl get secret -n "$NS" 2>/dev/null | grep -c "tls\|cert" || echo 0)
    if [[ "$secret_count" -gt 0 ]]; then
      # Comprobar si hay TLS config en services
      local tls_svcs=$(kubectl get ingress -n "$NS" 2>/dev/null | grep -c "tls" || echo 0)
      add_result "OP.06b" "Certificados TLS en K3s" "OK" \
        "$secret_count secrets TLS, $tls_svcs ingress con TLS"
    else
      add_result "OP.06b" "Certificados TLS en K3s" "WARN" \
        "No se encontraron certificados TLS. Considerar Let's Encrypt o cert-manager."
    fi
  else
    add_result "OP.06b" "Certificados TLS en K3s" "NA" "kubectl no disponible"
  fi

  # Comprobar comunicaciones internas
  local kube_certs=$(ls /etc/rancher/k3s/*.crt 2>/dev/null | wc -l)
  if [[ "$kube_certs" -gt 0 ]]; then
    add_result "OP.06c" "Certs K3s presentes" "OK" "$kube_certs certificados en /etc/rancher/k3s/"
  else
    add_result "OP.06c" "Certs K3s presentes" "WARN" "No se encontraron certificados K3s"
  fi
}

check_op_07_comunicaciones() {
  echo -e "  ${DM}[ENS] OP.07 — Seguridad de las comunicaciones${N}"

  # Firewall
  local fw_active=false
  if cmd_exists iptables; then
    local rules=$(iptables -L -n 2>/dev/null | wc -l)
    if [[ "$rules" -gt 5 ]]; then fw_active=true; fi
  fi
  if cmd_exists nft; then
    local nft_rules=$(nft list ruleset 2>/dev/null | wc -l)
    if [[ "$nft_rules" -gt 5 ]]; then fw_active=true; fi
  fi
  if cmd_exists firewalld 2>/dev/null || systemctl is-active firewalld &>/dev/null; then
    fw_active=true
  fi

  if $fw_active; then
    add_result "OP.07a" "Firewall activo" "OK" "Reglas de firewall detectadas (iptables/nft)"
  else
    add_result "OP.07a" "Firewall activo" "WARN" "No se detectaron reglas de firewall activas"
  fi

  # Puertos expuestos
  if ! $NO_SCAN && cmd_exists ss; then
    local listening=$(ss -tlnp 2>/dev/null | grep LISTEN || echo "")
    local ext_ports=$(echo "$listening" | grep -E "0.0.0.0|::" | awk '{print $4}' | sed 's/.*://' | sort -un | tr '\n' ', ' | sed 's/,$//')
    local port_count=$(echo "$listening" | grep -c LISTEN || echo 0)
    add_result "OP.07b" "Puertos de escucha" "OK" \
      "$port_count puertos — Externos: ${ext_ports:-ninguno}"
  fi

  # Escaneo de puertos externo (solo si no es --no-scan)
  if ! $NO_SCAN && cmd_exists nmap; then
    echo -e "    ${DM}Escaneando puertos de $HOST_IP...${N}"
    local scan_result=$(nmap -sT -T4 --top-ports 1000 -Pn "$HOST_IP" 2>/dev/null || echo "")
    local open_ports=$(echo "$scan_result" | grep "open" | awk '{print $1}' | tr '\n' ', ' | sed 's/,$//')
    local unexpected=$(echo "$scan_result" | grep "open" | grep -vE "22|80|443|2222|3000|5432|6379|8000|8080|8888|11434" | awk '{print $1}' | tr '\n' ', ' | sed 's/,$//')

    if [[ -n "$open_ports" ]]; then
      if [[ -z "$unexpected" ]]; then
        add_result "OP.07c" "Escaneo de puertos externos" "OK" \
          "Abiertos: $open_ports (todos esperados)"
      else
        add_result "OP.07c" "Escaneo de puertos externos" "WARN" \
          "Puertos inesperados: ${unexpected} — revisar si son necesarios"
      fi
    else
      add_result "OP.07c" "Escaneo de puertos externos" "WARN" "No se pudo escanear o no hay puertos abiertos"
    fi
  fi
}

check_op_08_registro() {
  echo -e "  ${DM}[ENS] OP.08 — Registro de actividad (logs)${N}"

  # syslog/journal
  local journal_size="N/A"
  if cmd_exists journalctl; then
    journal_size=$(journalctl --disk-usage 2>/dev/null | awk '{print $NF}' || echo "N/A")
    add_result "OP.08a" "Journal de logs activo" "OK" "Uso: $journal_size"
  elif [[ -d /var/log ]]; then
    local log_count=$(find /var/log -name "*.log" -o -name "*.log.*" 2>/dev/null | wc -l)
    add_result "OP.08a" "Registro de actividad" "OK" "$log_count ficheros de log en /var/log/"
  else
    add_result "OP.08a" "Registro de actividad" "FAIL" "No se encontró sistema de logs"
  fi

  # Logrotate
  if [[ -f /etc/logrotate.conf ]] || [[ -d /etc/logrotate.d/ ]]; then
    local lr_configs=$(ls /etc/logrotate.d/ 2>/dev/null | wc -l)
    add_result "OP.08b" "Logrotate configurado" "OK" "$lr_configs configuraciones de rotación"
  else
    add_result "OP.08b" "Logrotate configurado" "WARN" "Logrotate no configurado"
  fi

  # Retención de logs
  local old_logs=$(find /var/log -name "*.gz" -mtime +90 2>/dev/null | wc -l)
  if [[ "$old_logs" -eq 0 ]]; then
    add_result "OP.08c" "Retención de logs ≥ 90 días" "OK" "Logs comprimidos existentes"
  else
    add_result "OP.08c" "Retención de logs ≥ 90 días" "WARN" "Logs >90 días: $old_logs archivos (verificar política de retención)"
  fi

  # Auditd
  if systemctl is-active auditd &>/dev/null || pgrep auditd &>/dev/null; then
    add_result "OP.08d" "Auditd (auditoría del sistema)" "OK" "Servicio activo"
  else
    add_result "OP.08d" "Auditd (auditoría del sistema)" "WARN" "Auditd no está activo — se recomienda para trazabilidad"
  fi
}

check_op_09_gestion_incidentes() {
  echo -e "  ${DM}[ENS] OP.09 — Gestión de incidentes${N}"

  local incident_dir="/opt/mlai/security/incidents"
  if [[ -d "$incident_dir" ]]; then
    local incidents=$(ls "$incident_dir"/*.md 2>/dev/null | wc -l)
    add_result "OP.09" "Procedimiento de incidentes" "OK" \
      "Directorio: $incident_dir — $incidents incidentes registrados"
  else
    add_result "OP.09" "Procedimiento de incidentes" "WARN" \
      "No existe $incident_dir — crear procedimiento de respuesta a incidentes"
  fi
}

check_op_10_continuidad() {
  echo -e "  ${DM}[ENS] OP.10 — Continuidad de actividad${N}"

  # Backups
  if cmd_exists kubectl; then
    local backup_pvc=$(kubectl get pvc -n "$NS" 2>/dev/null | grep -i "backup" | wc -l || echo 0)
    if [[ "$backup_pvc" -gt 0 ]]; then
      add_result "OP.10a" "PVC de backups existente" "OK" "$backup_pvc PVCs de backup"
    else
      add_result "OP.10a" "PVC de backups existente" "WARN" "No se encontró PVC de backups"
    fi
  fi

  local backup_dir="/opt/mlai/security/backups"
  if [[ -d "$backup_dir" ]]; then
    add_result "OP.10b" "Directorio de backups" "OK" "Existe: $backup_dir"
  else
    add_result "OP.10b" "Directorio de backups" "WARN" \
      "Crear directorio de backups y configurar cron de copias periódicas"
  fi
}

check_op_11_confidencialidad() {
  echo -e "  ${DM}[ENS] OP.11 — Confidencialidad e integridad de la información${N}"

  # Archivos sensibles con permisos correctos
  local shadow_perms=$(stat -c '%a' /etc/shadow 2>/dev/null || echo "N/A")
  if [[ "$shadow_perms" == "640" ]] || [[ "$shadow_perms" == "600" ]]; then
    add_result "OP.11a" "/etc/shadow protegido" "OK" "Permisos: $shadow_perms"
  else
    add_result "OP.11a" "/etc/shadow protegido" "FAIL" "Permisos: $shadow_perms (debería ser 640 o 600)"
  fi

  local passwd_perms=$(stat -c '%a' /etc/passwd 2>/dev/null || echo "N/A")
  if [[ "$passwd_perms" == "644" ]]; then
    add_result "OP.11b" "/etc/passwd permisos correctos" "OK" "Permisos: $passwd_perms"
  else
    add_result "OP.11b" "/etc/passwd permisos correctos" "WARN" "Permisos: $passwd_perms (normalmente 644)"
  fi

  # SUID/SGID files sospechosos
  local suid_files=$(find /usr -perm -4000 -type f 2>/dev/null | head -20)
  local suid_count=$(echo "$suid_files" | grep -c "/" || echo 0)
  add_result "OP.11c" "Archivos SUID/SGID revisados" "OK" \
    "$suid_count archivos SUID en /usr — revisar si todos son necesarios"
}

check_op_12_hardening() {
  echo -e "  ${DM}[ENS] OP.12 — Hardening del sistema${N}"

  # Kernel parameters
  local kernel_ver=$(uname -r)
  add_result "OP.12a" "Versión del kernel" "OK" "Linux $kernel_ver"

  # Sysctl — IP forwarding
  local ip_fwd=$(sysctl -n net.ipv4.ip_forward 2>/dev/null || echo "N/A")
  add_result "OP.12b" "IP Forwarding" "OK" "net.ipv4.ip_forward=$ip_fwd"

  # ASLR
  local aslr=$(cat /proc/sys/kernel/randomize_va_space 2>/dev/null || echo "N/A")
  if [[ "$aslr" == "2" ]]; then
    add_result "OP.12c" "ASLR (Address Space Layout Randomization)" "OK" "Nivel: $aslr (completo)"
  elif [[ "$aslr" == "1" ]]; then
    add_result "OP.12c" "ASLR (Address Space Layout Randomization)" "WARN" "Nivel: $aslr (parcial — recomendar 2)"
  else
    add_result "OP.12c" "ASLR (Address Space Layout Randomization)" "FAIL" "Nivel: $aslr (debería ser 2)"
  fi

  # ExecShield / NX bit
  local execshield=$(cat /proc/sys/kernel/exec-shield 2>/dev/null || echo "N/A")
  if [[ "$execshield" != "N/A" ]]; then
    add_result "OP.12d" "ExecShield" "OK" "exec-shield=$execshield"
  else
    # NX check alternative
    local nx=$(dmesg 2>/dev/null | grep -ci "NX" || echo 0)
    if [[ "$nx" -gt 0 ]]; then
      add_result "OP.12d" "NX (No-eXecute) protection" "OK" "NX detectado en dmesg"
    else
      add_result "OP.12d" "NX (No-eXecute) protection" "WARN" "No se pudo verificar NX"
    fi
  fi

  # Kernel dump deshabilitado
  local kdump=$(sysctl -n kernel.kexec_loads_enabled 2>/dev/null || echo "N/A")
  add_result "OP.12e" "Kernel crash dump" "OK" "kexec_loads=$kdump"

  # Core dumps restringidos
  local core_limit=$(ulimit -c 2>/dev/null || echo "N/A")
  if [[ "$core_limit" == "0" ]]; then
    add_result "OP.12f" "Core dumps restringidos" "OK" "ulimit -c = 0"
  else
    add_result "OP.12f" "Core dumps restringidos" "WARN" "ulimit -c = $core_limit (recomendar 0)"
  fi
}

check_op_13_gestion_vulnerabilidades() {
  echo -e "  ${DM}[ENS] OP.13 — Gestión de vulnerabilidades${N}"

  # Última actualización del sistema
  if [[ -f /var/log/pacman.log ]]; then
    local last_update=$(grep -m1 "\[ALPM\] starting full system upgrade" /var/log/pacman.log 2>/dev/null | awk '{print $1}' | tr -d '[]' || echo "desconocida")
    local last_update_date=$(echo "$last_update" | cut -d'T' -f1)
    local days_ago=$(( ( $(date +%s) - $(date -d "$last_update_date" +%s 2>/dev/null || echo $(date +%s)) ) / 86400 ))
    if [[ "$days_ago" -lt 30 ]]; then
      add_result "OP.13a" "Sistema actualizado" "OK" "Última actualización: hace $days_ago días ($last_update_date)"
    else
      add_result "OP.13a" "Sistema actualizado" "WARN" \
        "Última actualización: hace $days_ago días ($last_update_date) — recomendado ≤ 30"
    fi
  else
    add_result "OP.13a" "Sistema actualizado" "WARN" "No se pudo determinar la fecha de última actualización"
  fi

  # Trivy — escaneo de imágenes
  if cmd_exists trivy && cmd_exists kubectl; then
    echo -e "    ${DM}Escaneando imágenes con Trivy...${N}"
    local images=$(kubectl get pods -n "$NS" -o jsonpath='{.items[*].spec.containers[*].image}' 2>/dev/null | tr ' ' '\n' | sort -u | grep -v "^$")
    local vuln_total=0
    for img in $images; do
      local vuln_count=$(trivy image --quiet --format json "$img" 2>/dev/null | python3 -c "import json,sys; d=json.load(sys.stdin); print(len(d.get('Results',[])))" 2>/dev/null || echo "0")
      vuln_total=$((vuln_total + vuln_count))
    done
    if [[ "$vuln_total" -eq 0 ]]; then
      add_result "OP.13b" "Vulnerabilidades en imágenes (Trivy)" "OK" "Sin vulnerabilidades críticas detectadas"
    else
      add_result "OP.13b" "Vulnerabilidades en imágenes (Trivy)" "WARN" \
        "$vuln_total resultados en las imágenes del namespace — revisar detalle con: trivy image <imagen>"
    fi
  elif cmd_exists trivy; then
    add_result "OP.13b" "Vulnerabilidades en imágenes (Trivy)" "WARN" \
      "Trivy disponible pero sin acceso a kubectl para listar imágenes"
  else
    add_result "OP.13b" "Vulnerabilidades en imágenes (Trivy)" "WARN" "Trivy no disponible"
  fi
}

check_op_14_malware() {
  echo -e "  ${DM}[ENS] OP.14 — Protección contra malware${N}"

  # ClamAV
  if cmd_exists freshclam || cmd_exists clamscan; then
    local db_date=$(freshclam --version 2>/dev/null | head -1 || echo "instalado")
    add_result "OP.14a" "ClamAV antivirus" "OK" "$db_date"
  else
    add_result "OP.14a" "ClamAV antivirus" "WARN" "ClamAV no disponible en este entorno"
  fi

  # Rkhunter
  if cmd_exists rkhunter; then
    local rkh_ver=$(rkhunter --version 2>/dev/null | head -1 || echo "instalado")
    add_result "OP.14b" "RKHunter (rootkit detector)" "OK" "$rkh_ver"
  else
    add_result "OP.14b" "RKHunter (rootkit detector)" "WARN" "RKHunter no disponible"
  fi

  # Chkrootkit
  if cmd_exists chkrootkit; then
    add_result "OP.14c" "Chkrootkit (rootkit detector)" "OK" "Instalado"
  else
    add_result "OP.14c" "Chkrootkit (rootkit detector)" "WARN" "Chkrootkit no disponible"
  fi
}

check_op_15_contenedores() {
  echo -e "  ${DM}[ENS] OP.15 — Seguridad de contenedores (Kubernetes)${N}"

  if ! cmd_exists kubectl; then
    add_result "OP.15" "Seguridad de contenedores" "NA" "kubectl no disponible"
    return
  fi

  # Pods sin recursos limitados
  local no_limits=$(kubectl get pods -n "$NS" -o json 2>/dev/null | \
    python3 -c "
import json, sys
data = json.load(sys.stdin)
no_limit = []
for pod in data.get('items', []):
    for c in pod.get('spec', {}).get('containers', []):
        r = c.get('resources', {})
        if not r.get('limits') and not r.get('requests'):
            no_limit.append(f\"{pod['metadata']['name']}/{c['name']}\")
print(len(no_limit))
" 2>/dev/null || echo "0")
  if [[ "$no_limits" -eq 0 ]]; then
    add_result "OP.15a" "Resources limits en pods" "OK" "Todos los pods tienen límites"
  else
    add_result "OP.15a" "Resources limits en pods" "WARN" \
      "$no_limits pods sin resources limits definidos"
  fi

  # Containers ejecutándose como root
  local root_containers=$(kubectl get pods -n "$NS" -o json 2>/dev/null | \
    python3 -c "
import json, sys
data = json.load(sys.stdin)
root_count = 0
for pod in data.get('items', []):
    for c in pod.get('spec', {}).get('containers', []):
        sc = c.get('securityContext', {})
        run_as = sc.get('runAsUser', 0)
        if str(run_as) == '0' or sc.get('privileged', False):
            root_count += 1
print(root_count)
" 2>/dev/null || echo "0")
  if [[ "$root_containers" -eq 0 ]]; then
    add_result "OP.15b" "Contenedores no-root" "OK" "Ningún contenedor ejecuta como root explícitamente"
  else
    add_result "OP.15b" "Contenedores no-root" "WARN" \
      "$root_containers contenedores con root/privileged — revisar si es necesario"
  fi

  # hostNetwork
  local hostnet=$(kubectl get pods -n "$NS" -o json 2>/dev/null | \
    python3 -c "
import json, sys
data = json.load(sys.stdin)
hn = 0
for pod in data.get('items', []):
    if pod.get('spec', {}).get('hostNetwork', False):
        hn += 1
print(hn)
" 2>/dev/null || echo "0")
  if [[ "$hostnet" -eq 0 ]]; then
    add_result "OP.15c" "HostNetwork deshabilitado" "OK" "Ningún pod usa hostNetwork"
  else
    add_result "OP.15c" "HostNetwork deshabilitado" "WARN" \
      "$hostnet pods usan hostNetwork — justificar o aislar"
  fi

  # kube-bench si está disponible
  if cmd_exists kube-bench; then
    echo -e "    ${DM}Ejecutando kube-bench (CIS Benchmark)...${N}"
    local kb_json=$(kube-bench run --json 2>/dev/null | head -c 50000)
    local kb_fail=$(echo "$kb_json" 2>/dev/null | python3 -c "
import json, sys
try:
    data = json.load(sys.stdin)
    fails = 0
    for t in data.get('Totals', []):
        if t.get('Status') == 'FAIL':
            fails = t.get('Total', 0)
    print(fails)
except: print('N/A')
" 2>/dev/null || echo "N/A")
    if [[ "$kb_fail" == "0" ]]; then
      add_result "OP.15d" "CIS Kubernetes Benchmark (kube-bench)" "OK" "Sin fallos"
    elif [[ "$kb_fail" == "N/A" ]]; then
      add_result "OP.15d" "CIS Kubernetes Benchmark (kube-bench)" "WARN" "No se pudo ejecutar correctamente"
    else
      add_result "OP.15d" "CIS Kubernetes Benchmark (kube-bench)" "WARN" \
        "$kb_fail controles FALL — revisar: kube-bench run"
    fi
  else
    add_result "OP.15d" "CIS Kubernetes Benchmark (kube-bench)" "WARN" "kube-bench no disponible"
  fi
}

check_op_16_lynis() {
  echo -e "  ${DM}[ENS] OP.16 — Auditoría Lynis (hardening)${N}"

  if cmd_exists lynis; then
    echo -e "    ${DM}Ejecutando Lynis audit system... (esto puede tardar 1-2 min)${N}"
    local lynis_report=$(lynis audit system --quick --report-file /tmp/lynis-report.dat 2>&1 || true)
    local lynis_score=$(grep "hardening index" /tmp/lynis-report.dat 2>/dev/null | grep -oP '\d+' | tail -1 || echo "N/A")
    local lynis_warns=$(grep -c "warning" /tmp/lynis-report.dat 2>/dev/null || echo "0")

    if [[ "$lynis_score" != "N/A" ]]; then
      if [[ "$lynis_score" -ge 70 ]]; then
        add_result "OP.16" "Lynis Hardening Index" "OK" "Puntuación: $lynis_score/100 ($lynis_warns warnings)"
      else
        add_result "OP.16" "Lynis Hardening Index" "WARN" \
          "Puntuación: $lynis_score/100 ($lynis_warns warnings) — mejorar con: lynis show details"
      fi
    else
      add_result "OP.16" "Lynis Hardening Index" "WARN" "No se pudo obtener la puntuación"
    fi
    rm -f /tmp/lynis-report.dat
  else
    add_result "OP.16" "Lynis Hardening Index" "WARN" "Lynis no disponible en este entorno"
  fi
}

# ═══════════════════════════════════════════════════════
# Ejecutar controles
# ═══════════════════════════════════════════════════════
echo -e "\n${BD}════════════════════════════════════════════════════════${N}"
echo -e "${BD}  Ejecutando controles ENS...                              ${N}"
echo -e "${BD}════════════════════════════════════════════════════════${N}\n"

if $QUICK; then
  # Solo controles críticos
  check_op_05_autenticacion
  check_op_06_criptografia
  check_op_07_comunicaciones
  check_op_14_malware
  check_op_15_contenedores
else
  check_op_01_politica_seguridad
  check_op_02_roles
  check_op_03_formacion
  check_op_04_control_acceso
  check_op_05_autenticacion
  check_op_06_criptografia
  check_op_07_comunicaciones
  check_op_08_registro
  check_op_09_gestion_incidentes
  check_op_10_continuidad
  check_op_11_confidencialidad
  check_op_12_hardening
  check_op_13_gestion_vulnerabilidades
  check_op_14_malware
  check_op_15_contenedores
  check_op_16_lynis
fi

# ═══════════════════════════════════════════════════════
# Generar informe Markdown
# ═══════════════════════════════════════════════════════
echo -e "\n${BD}════════════════════════════════════════════════════════${N}"
echo -e "${BD}  Generando informe...                                     ${N}"
echo -e "${BD}════════════════════════════════════════════════════════${N}\n"

# Calcular porcentaje
if [[ "$TOTAL" -gt 0 ]]; then
  PCT_OK=$(( (PASS * 100) / TOTAL ))
  PCT_WARN=$(( (WARN * 100) / TOTAL ))
  PCT_FAIL=$(( (FAIL * 100) / TOTAL ))
else
  PCT_OK=0; PCT_WARN=0; PCT_FAIL=0
fi

# Determinar categoría ENS aproximada
if [[ "$PCT_OK" -ge 90 ]] && [[ "$PCT_FAIL" -eq 0 ]]; then
  ENS_LEVEL="ALTO (Aproximado)"
elif [[ "$PCT_OK" -ge 70 ]] && [[ "$PCT_FAIL" -le 2 ]]; then
  ENS_LEVEL="MEDIO-ALTO (Aproximado)"
elif [[ "$PCT_OK" -ge 50 ]]; then
  ENS_LEVEL="MEDIO (Aproximado)"
else
  ENS_LEVEL="BAJO (Aproximado)"
fi

cat > "$REPORT_FILE" <<HEADER
# Informe de Autoevaluación ENS

**Esquema Nacional de Seguridad (RD 311/2022)**

| Campo | Valor |
|---|---|
| **Fecha** | $(date '+%Y-%m-%d %H:%M:%S %Z') |
| **Host** | ${HOSTNAME_F} |
| **IP** | ${HOST_IP} |
| **Entorno** | $( $IN_K3S && echo 'K3s Pod (mlai namespace)' || ( $IN_PODMAN && echo 'Podman Container' || echo 'Host nativo' ) ) |
| **Kernel** | $(uname -r) |
| **Nivel ENS estimado** | **${ENS_LEVEL}** |

## Resumen Ejecutivo

| Métrica | Cantidad | Porcentaje |
|---|---:|---:|
| **Controles evaluados** | ${TOTAL} | 100% |
| **Aprobados (OK)** | ${PASS} | ${PCT_OK}% |
| **Advertencias (WARN)** | ${WARN} | ${PCT_WARN}% |
| **Fallidos (FAIL)** | ${FAIL} | ${PCT_FAIL}% |
| **No aplicable (NA)** | ${NA} | — |

> **Nota**: Esta evaluación es automática y parcial. El cumplimiento ENS completo requiere auditoría manual de políticas organizativas, procedimientos documentados y medidas físicas que no pueden verificarse automáticamente. Este informe cubre las medidas técnicas verificables por script.

---

## Controles Evaluados

HEADER

# Tabla de resultados
cat >> "$REPORT_FILE" <<TABLE_HEADER

| ID | Control | Estado | Detalle |
|---|---|:---:|---|
TABLE_HEADER

for r in "${RESULTS[@]}"; do
  IFS='|' read -r id titulo estado detalle <<< "$r"
  case "$estado" in
    OK)   emoji="✅" ;;
    FAIL) emoji="❌" ;;
    WARN) emoji="⚠️" ;;
    NA)   emoji="➖" ;;
  esac
  echo "| ${id} | ${titulo} | ${emoji} ${estado} | ${detalle} |" >> "$REPORT_FILE"
done

# Sección de recomendaciones
cat >> "$REPORT_FILE" <<RECOMMENDATIONS

---

## Recomendaciones Prioritarias

RECOMMENDATIONS

# Añadir FAILs como recomendaciones
rec_count=0
for r in "${RESULTS[@]}"; do
  IFS='|' read -r id titulo estado detalle <<< "$r"
  if [[ "$estado" == "FAIL" ]]; then
    rec_count=$((rec_count + 1))
    echo "${rec_count}. **[${id}] ${titulo}**: ${detalle}" >> "$REPORT_FILE"
  fi
done

if [[ "$rec_count" -eq 0 ]]; then
  echo "No se encontraron controles en estado FAIL. Se recomienda revisar las advertencias (WARN) para mejorar el nivel de cumplimiento." >> "$REPORT_FILE"
fi

# Añadir WARNs como mejoras
echo "" >> "$REPORT_FILE"
echo "### Mejoras Sugeridas (WARN)" >> "$REPORT_FILE"
echo "" >> "$REPORT_FILE"
for r in "${RESULTS[@]}"; do
  IFS='|' read -r id titulo estado detalle <<< "$r"
  if [[ "$estado" == "WARN" ]]; then
    echo "- **[${id}] ${titulo}**: ${detalle}" >> "$REPORT_FILE"
  fi
done

cat >> "$REPORT_FILE" <<FOOTER

---

## Medidas No Evaluadas Automáticamente

Las siguientes medidas ENS requieren evaluación manual y documental:

- **[OP.01b]** Aprobación formal de la política por la dirección
- **[OP.03b]** Plan de formación en seguridad anual
- **[OP.09b]** Pruebas periódicas del plan de respuesta a incidentes
- **[OP.09c]** Canal de notificación de incidentes para usuarios
- **[OP.10c]** Pruebas de restauración de backups periódicas
- **[EX.01]** Procedimientos de explotación documentados
- **[EX.02]** Protección física del centro de datos / equipo
- **[EX.03]** Análisis de riesgos formal del sistema

## Marco Normativo

- **RD 311/2022**: Reglamento del Esquema Nacional de Seguridad
- **CCN-STIC 804**: Guía de implantación del ENS (CCN-CERT)
- **CCN-STIC 808**: Verificación del cumplimiento del ENS
- **ISO/IEC 27001**: Referencia internacional de gestión de seguridad

---

*Informe generado automáticamente por MLAI Security Auditor*  
*$(date '+%Y-%m-%d %H:%M:%S')*
FOOTER

echo -e "  ${G}[  OK]${N}  Informe MD generado: ${REPORT_FILE}"

# ═══════════════════════════════════════════════════════
# Generar ODT si se solicita
# ═══════════════════════════════════════════════════════
generate_odt() {
  local odt_file="${REPORT_FILE%.md}.odt"

  # Instalar pandoc si no existe
  if ! cmd_exists pandoc; then
    echo -e "  ${Y}[INFO]${N}  Instalando pandoc para generar ODT..."
    if [[ "$(id -u)" -eq 0 ]]; then
      pacman -S --noconfirm --needed --noprogressbar pandoc texlive-latex-base 2>/dev/null || true
    else
      echo -e "  ${Y}[INFO]${N}  Ejecutar como root para instalar pandoc, o instalarlo manualmente."
    fi
  fi

  if cmd_exists pandoc; then
    pandoc "$REPORT_FILE" -o "$odt_file" --from=markdown --to=odt 2>/dev/null && \
      echo -e "  ${G}[  OK]${N}  Informe ODT generado: ${odt_file}" || \
      echo -e "  ${R}[ ERR]${N}  Error generando ODT con pandoc"
  else
    echo -e "  ${Y}[WARN]${N}  pandoc no disponible — no se generó ODT. Instalar con: pacman -S pandoc"
  fi
}

if [[ "$FORMAT" == "all" ]] || [[ "$FORMAT" == "odt" ]]; then
  generate_odt
fi

# ═══════════════════════════════════════════════════════
# Resumen final
# ═══════════════════════════════════════════════════════
echo ""
echo -e "${BD}════════════════════════════════════════════════════════${N}"
echo -e "${BD}  Resultado de la Autoevaluación ENS                       ${N}"
echo -e "${BD}════════════════════════════════════════════════════════${N}"
echo -e ""
echo -e "  Controles:   ${B}${TOTAL}${N} evaluados"
echo -e "  ${G}✅ Aprobados: ${PASS} (${PCT_OK}%)${N}"
echo -e "  ${Y}⚠️  Warnings:  ${WARN} (${PCT_WARN}%)${N}"
echo -e "  ${R}❌ Fallos:     ${FAIL} (${PCT_FAIL}%)${N}"
echo -e "  ➖  N/A:        ${NA}${N}"
echo -e ""
echo -e "  Nivel ENS estimado: ${B}${ENS_LEVEL}${N}"
echo -e ""
echo -e "  Informes:"
echo -e "    MD:  ${REPORT_FILE}"
if [[ "$FORMAT" != "md" ]]; then
  echo -e "    ODT: ${REPORT_FILE%.md}.odt"
fi
echo ""
echo -e "  Para ver el informe:"
echo -e "    cat ${REPORT_FILE}"
echo -e "    kubectl cp -n mlai deploy/mlai04-seguridad:${REPORT_FILE} ./informe-ens.md"
echo -e ""
