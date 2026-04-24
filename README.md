
> *Espardenyes ben lligades* — Valencià per a anar ben preparat, sense deixar res a l'atzar.

Contenidor de **seguretat perimetral, pentesting, auditoria ENS (RD 311/2022) i K3s hardening recursiu** per al clúster MLAI. La tercera pota del sistema, juntament amb el honeypot melderomer i el sandbox xinoxano.

## Per què espardenyes ben lligades?

Una espardenya mal lligada et pot fer caure a mitja carrera. Una ben lligada, pots córrer pel camí més pedregós sense preocupar-te. Aquest contenidor és la teva espardenya de seguretat ben lligada: no et fallarà quan més ho necessites.

## Què inclou?

### Eines de seguretat perimetral

| Eina | Tipus | Propòsit |
|------|-------|----------|
| **Lynis** | Auditoria | Auditoria de seguretat del sistema (local) |
| **rkhunter** | Detecció | Detector de rootkits |
| **ClamAV** | Antivirus | Escaneig de malware en fitxers |
| **fail2ban** | Protecció | Bloqueig d'IPs amb comportament sospitós |
| **kube-bench** | K3s | Comprovació CIS Benchmarks per a Kubernetes |
| **Trivy** | CVE | Escaneig de vulnerabilitats en imatges i configs |

### Eines de pentesting

| Eina | Tipus | Propòsit |
|------|-------|----------|
| **Nmap** | Xarxa | Descobriment de xarxes, ports i serveis |
| **Nikto** | Web | Escaneig de vulnerabilitats en servidors web |

### Auditoria ENS

| Component | Descripció |
|-----------|------------|
| **mlai-ens-auditoria.sh** | Script d'auditoria de l'Esquema Nacional de Seguretat (RD 311/2022). 913 línies, 16 controls (OP.01 — OP.16). Genera informes en Markdown i ODT via pandoc. |
| **pandoc** | Conversor de documents per generar informes ENS en format ODT. |

### Eines d'infraestructura

| Eina | Propòsit |
|------|----------|
| `htop` | Monitorització de recursos |
| `amdgpu_top` | Monitorització GPU AMD |
| `jq` | Processament JSON |
| `curl` / `wget` | Transferències |
| `bind-tools` | DNS (`dig`, `nslookup`) |
| `whois` | Consulta d'informació de dominis |
| `openssl` | Operacions criptogràfiques |
| `audit` | Framework d'auditoria del kernel |
| `logrotate` | Rotació de logs |
| `uv` | Gestor Python (heretat de xinoxano) |

### Estructura de directoris

```
/opt/seguridad/
├── logs/                # Logs d'auditoria i escaneigs
├── reports/
│   ├── ens/             # Informes ENS (MD + ODT)
│   ├── pentest/         # Informes de pentesting
│   └── harden/          # Informes de hardening K3s
├── scripts/
│   ├── pentest-cron.sh  # Automatització de pentesting
│   └── mlai-ens-auditoria.sh  # Auditoria ENS completa
├── pentest/             # Resultats de pentesting
└── config/              # Configuracions (fail2ban, etc.)
```

## Modes d'operació

L'entrypoint suporta diferents modes:

```bash
# Mode monitor (per defecte) — escanejos periòdics
MODE=monitor ./entrypoint.sh

# Pentesting complet
./entrypoint.sh pentest

# Pentesting ràpid
./entrypoint.sh pentest-quick

# Auditoria ENS completa
./entrypoint.sh ens

# Auditoria ENS ràpida
./entrypoint.sh ens-quick

# Shell interactiva
./entrypoint.sh shell
```

## Auditoria ENS (RD 311/2022)

L'script `mlai-ens-auditoria.sh` implementa 16 controls operatius de l'Esquema Nacional de Seguretat:

| Control | Descripció |
|---------|------------|
| OP.01 | Política de seguretat |
| OP.02 | Organització de la seguretat |
| OP.03 | Gestió d'actius |
| OP.04 | Control d'accés lògic |
| OP.05 | Xifrat |
| OP.06 | Seguretat operativa |
| OP.07 | Protecció contra malware |
| OP.08 | Seguretat en comunicacions |
| OP.09 | Gestió d'incidents |
| OP.10 | Continuïtat de l'activitat |
| OP.11 | Seguretat física i ambiental |
| OP.12 | Protecció del personal |
| OP.13 | Protecció de les comunicacions |
| OP.14 | Gestió de proveïdors |
| OP.15 | Configuració de seguretat |
| OP.16 | Monitorització i auditoria |

### Generar un informe ENS

```bash
# Des de dins del contenidor
cd /opt/seguridad
./scripts/mlai-ens-auditoria.sh

# L'informe es genera a:
ls -la reports/ens/
# → ens-auditoria-YYYY-MM-DD.md
# → ens-auditoria-YYYY-MM-DD.odt
```

## Hardening K3s recursiu

El contenidor inclou `kube-bench-bin` (AUR) per comprovar el compliment dels CIS Benchmarks de Kubernetes. L'script `38-harden-k3s-seguro.sh` (extern) proporciona hardening no destructiu amb 4 modes:

```bash
# Informe només (sense canvis)
./38-harden-k3s-seguro.sh

# Simulació (mostra els canvis que faria)
./38-harden-k3s-seguro.sh --dry-run

# Informe complet amb suggeriments
./38-harden-k3s-seguro.sh --full

# Aplicar canvis (amb confirmació)
./38-harden-k3s-seguro.sh --apply
```

9 àrees de hardening: RBAC, Xarxa, Pods, Secrets, etcd, Auditoria, Imatges, Host, Config.

## Construir

### Requisits del context de build

Cal tenir aquests fitxers al directori del Containerfile:

```
├── Containerfile
├── fail2ban-jail.local        # Configuració fail2ban
├── entrypoint-seguridad.sh    # Script d'entrada (182 línies)
├── pentest-cron.sh            # Automatització pentesting (337 línies)
└── mlai-ens-auditoria.sh      # Auditoria ENS (913 línies)
```

### Build

```bash
# Construir la imatge
podman build --network=host -t espardenyesbenlligades:v19.0 .

# Amb tag per a ghcr.io
podman build --network=host -t ghcr.io/drmicalet/espardenyesbenlligades:v19.0 .
```

## Desplegament a K3s

```bash
# Aplicar manifest
kubectl apply -f k3s-espardenyes.yaml

# Seguir l'estat
kubectl -n mlai rollout status deployment/mlai04-seguridad

# Accés al contenidor
kubectl -n mlai exec -it mlai04-seguridad -- bash

# Llançar auditoria ENS
kubectl -n mlai exec mlai04-seguridad -- /opt/seguridad/scripts/mlai-ens-auditoria.sh
```

## Variables d'entorn

| Variable | Per defecte | Descripció |
|----------|-------------|------------|
| `MODE` | `monitor` | Mode d'operació |
| `SCAN_INTERVAL` | `3600` | Interval entre escanejos (segons) |
| `LOG_RETENTION_DAYS` | `30` | Dies de retenció de logs |
| `CLAMAV_SCAN_PATH` | `/data` | Ruta per a escaneig ClamAV |

## Relació amb la família MLAI

```
arch-base-privileged
    └── xinoxano (base + uv, sandbox)
            └── espardenyesbenlligades (aquest contenidor)
```

| Contenidor | Funció | Estat |
|------------|--------|-------|
| **espardenyesbenlligades** | Seguretat perimetral + ENS | v19 |
| **melderomer** | Honeypot Cowrie | Acabat |
| **xinoxano** | Sandbox + uv | Actiu |
| **aidagents** | Agent Claw (OpenClaw) | Actiu |

## Descàrrega

```bash
podman pull ghcr.io/drmicalet/espardenyesbenlligades:latest
```

## Historial de versions

| Versió | Canvis |
|--------|--------|
| v18.0 | Pentesting complet + hardening base |
| v19.0 | + pandoc + auditoria ENS (RD 311/2022) + uv (via xinoxano) |

## Llicència

Projecte personal. Lliure ús amb menció.

---

*Drmicalet — [GitHub](https://github.com/Drmicalet)*
