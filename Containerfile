# ============================================================
# Containerfile.espardenyes — v19.0
# Espardenyes Benlligades: seguretat perimetral, pentesting,
# auditoria ENS (RD 311/2022) i K3s hardening recursiu
# ============================================================

FROM ghcr.io/drmicalet/xinoxano:latest

LABEL maintainer="drmicalet <m00mayoltur@gmail.com>"
LABEL description="Espardenyes Benlligades - Seguretat perimetral, pentesting, auditoria ENS (RD 311/2022) i K3s hardening recursiu"
LABEL version="19.0"
LABEL org.opencontainers.image.source="https://github.com/Drmicalet/espardenyesbenlligades"
LABEL org.opencontainers.image.title="espardenyesbenlligades"

# ----------------------------------------------------------
# Eines de seguretat, pentesting i auditoria
# ----------------------------------------------------------
RUN pacman -Syu --noconfirm && \
    pacman -S --noconfirm --needed \
        nmap lynis rkhunter clamav fail2ban nikto trivy htop amdgpu_top \
        jq curl wget iproute2 iputils bind-tools whois openssh openssl \
        audit logrotate python python-pip vim pandoc && \
    pacman -Scc --noconfirm

# ----------------------------------------------------------
# AUR: kube-bench-bin (via usuari builder)
# ----------------------------------------------------------
RUN su - builder -c 'yay -S --noconfirm kube-bench-bin'

# ----------------------------------------------------------
# Actualitzar bases de dades de seguretat
# ----------------------------------------------------------
RUN freshclam --quiet 2>/dev/null || true && \
    rkhunter --update 2>/dev/null || true && \
    rkhunter --propupd 2>/dev/null || true

# ----------------------------------------------------------
# Directoris
# ----------------------------------------------------------
RUN mkdir -p /opt/seguridad/{logs,reports/{ens,pentest,harden},scripts,pentest,config} && \
    chown -R builder:builder /opt/seguridad/reports

# ----------------------------------------------------------
# Fitxers de configuració i scripts
# Posa'ls al directori de context de build:
#   fail2ban-jail.local
#   entrypoint-seguridad.sh
#   pentest-cron.sh
#   mlai-ens-auditoria.sh
# ----------------------------------------------------------
COPY fail2ban-jail.local /etc/fail2ban/jail.local
COPY entrypoint-seguridad.sh /usr/local/bin/entrypoint.sh
COPY pentest-cron.sh /opt/seguridad/scripts/pentest-cron.sh
COPY mlai-ens-auditoria.sh /opt/seguridad/scripts/mlai-ens-auditoria.sh

RUN chmod +x /usr/local/bin/entrypoint.sh && \
    chmod +x /opt/seguridad/scripts/pentest-cron.sh && \
    chmod +x /opt/seguridad/scripts/mlai-ens-auditoria.sh

WORKDIR /opt/seguridad

ENV MODE=monitor \
    SCAN_INTERVAL=3600 \
    LOG_RETENTION_DAYS=30 \
    CLAMAV_SCAN_PATH=/data

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
