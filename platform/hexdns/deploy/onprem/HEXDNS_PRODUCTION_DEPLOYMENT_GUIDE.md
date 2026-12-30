# HexDNS Production Deployment Guide

## 1. Purpose

This guide prepares the first production deployment of HexDNS from the repository at `/home/hexdns-manager/HexDNS`.

It is written for a Forward Deployed Engineer (FDE). Follow it step by step. Do not deploy HexShield in this task. Do not change production DNS until the cutover section is explicitly approved by the customer.

**Production capability classification: PARTIAL**

Repository evidence:

- `deploy/onprem/README.md` says the four-VM Compose files are deployment templates, not a full production installer, HA implementation, backup/restore substitute, monitoring substitute, or release-signing gate.
- The on-prem path can start Manager API, Admin Console, Manager PostgreSQL, PowerDNS PostgreSQL, PowerDNS Authoritative, Unbound, dnsdist, optional Agent/writer/broker, optional Prometheus/Alertmanager/Grafana, and optional VM4 trust/CA services.
- The on-prem path does not deploy authoritative secondaries, PostgreSQL HA, PowerDNS DB HA, pgBackRest/WAL/PITR, anycast/VRRP, production secondary transfer automation, or a proven destructive database restore.
- Built-in Manager backup is a portable JSON-plus-documents archive. Restore is rehearsal-only; database replacement remains blocked by design.
- Air-gap installer scripts exist, but `scripts/airgap/README.md` and installer code mark them as conservative foundations, not the final HA installer.

**DEPLOYABLE_NOW**

- Single-host lab or controlled pilot using `deploy/onprem/scripts/start-all.sh`.
- Four-VM template bring-up using the per-VM Compose wrapper scripts.
- Manager migration job through `manager-migrate`.
- Manager health/readiness checks.
- Bootstrap admin and initial zone registration through Manager API.
- Optional Agent profile on VM3 when all production trust material and writer inputs are provisioned.
- Portable Manager backup and restore rehearsal through Manager API.
- Non-mutating ACME DNS-01 readiness preflight.

**MUST_FIX_BEFORE_PRODUCTION**

- Approved production IP/FQDN plan and firewall rules.
- Production image registry or signed offline image bundle with non-floating tags or digests.
- Production secret and certificate custody outside shell history.
- Manager TLS/mTLS, Agent mTLS, desired-state signing, Manager PKI, and secrets encryption keys.
- BFF PostgreSQL session role/login and BFF secret files.
- Physical PostgreSQL backup/restore for Manager DB and PowerDNS DB, including WAL/PITR or an approved equivalent.
- A tested restore drill in an isolated environment.
- Authoritative secondary design and TSIG if the production topology requires transfers.
- Monitoring targets, TLS, alert routing, and acceptance.
- Rollback plan approved by DNS owner, including restoring the previous DNS serving path after cutover.
- Confirmation that no placeholder values remain in `.env`.

**OPTIONAL_LATER**

- VM4 step-ca if the site already has an approved CA.
- Optional observability profile after telemetry QA.
- DNSSEC, secure DNS transports, resolver cache invalidation, topology apply, production topology planner, and HexShield integration.

## 2. Architecture Overview

Actual on-prem Compose path:

```text
Admin browser
  -> HexDNS Admin Console on VM1, HTTPS 443
  -> HexDNS Manager API on VM1, HTTPS/mTLS 8443
  -> Manager PostgreSQL on VM2, TCP 5432
  -> optional Agent control path to VM3 over Manager API
  -> Agent on VM3, local health 127.0.0.1:18080
  -> zone-writer on VM3, Unix socket only
  -> PowerDNS Authoritative on VM3, API 8081 and DNS 53 inside dnsplane
  -> PowerDNS PostgreSQL on VM2, TCP 5433 by default
  -> Unbound on VM3, DNS 53 inside dnsplane
  -> dnsdist on VM3, client-facing UDP/TCP 53
  -> DNS clients
```

Optional paths:

```text
Prometheus/Grafana on VM1
  -> dnsdist metrics on VM3:8083
  -> PowerDNS API/metrics on VM3:8081
  -> Unbound exporter on VM3:9167

VM4 step-ca
  -> trusted certificate clients on 9000
```

HexShield is not deployed by this guide. `docker-compose.vm4-trust-ca.yml` contains a `hexshield-runner` service, but this task excludes HexShield. Do not start VM4 unless the customer explicitly approves the trust/CA plane and the HexShield image placeholder has been replaced or the service is removed by a later approved change.

## 3. What Will Be Deployed

The primary supported on-prem files are:

| File | What it is | Use | Required | Production or lab | Placeholders/secrets | Starts services | Validates | Safe to rerun | Rollback behavior |
|---|---|---|---|---|---|---|---|---|---|
| `.env.example` | Four-VM environment template | Copy to local `.env` on each VM and fill site values | Yes | Template with production controls and example values | Contains placeholders and example-only values | No | No | Yes as a reference | None |
| `README.md` | On-prem operator notes | Read before deployment | Yes | Mixed: production template plus lab guidance | No secrets | No | No | Yes | Documents stop/restart only |
| `docker-compose.vm1-management.yml` | Manager/API/Console/migration/optional observability | VM1 startup | Yes for management | Production-shaped template | Uses env secret inputs and mounted files | Yes | Compose dependency on migration | `up -d` is generally safe; migration is idempotent by schema table | No automatic rollback |
| `docker-compose.vm2-database.yml` | Manager PostgreSQL and PowerDNS PostgreSQL | VM2 startup | Yes | Production-shaped template using lab init SQL for schemas | Defaults include placeholder DB passwords if `.env` is not fixed | Yes | PostgreSQL healthchecks | `up -d` safe; `down --volumes` destructive | No rollback |
| `docker-compose.vm3-dns-data-plane.yml` | PowerDNS, Unbound, dnsdist, optional Agent/writer/broker/exporter | VM3 startup | Yes for DNS serving | Production-shaped template; Agent profile fail-closed | Uses PowerDNS API key and key-file mounts | Yes | Some container healthchecks | `up -d` safe; profile selection matters | No automatic rollback |
| `docker-compose.vm4-trust-ca.yml` | step-ca plus HexShield runner | Do not use for this HexDNS-only task unless separately approved | No for HexDNS first deployment | Trust/CA plus HexShield placeholder | CA state and HexShield config | Yes | No healthcheck | `up -d` safe only after image/config readiness | No automatic rollback |
| `dnsdist/dnsdist.conf` | dnsdist front door config | VM3 | Yes | Production-shaped but needs access review | Reads hashed web/API secrets from mounted files | No | No | Yes | Revert file/image and restart dnsdist |
| `unbound/unbound.conf` | Recursive resolver config | VM3 | Yes | Closed-network internal-zone profile | No secrets | No | No | Yes | Revert file/image and restart Unbound |
| `powerdns/pdns.conf` | Includes PowerDNS config directory | VM3 | Yes | Template support | No secrets | No | No | Yes | Revert file/image and restart PowerDNS |
| `powerdns/pdns-onprem.j2` | PowerDNS Authoritative template | VM3 | Yes | Production-shaped | Uses DB password and API key via env | No | No | Yes | Revert and restart PowerDNS |
| `postgres/provision-bff-session-role.sql` | BFF session runtime role grants | Run after Manager migration 039 with PostgreSQL admin | Required if Console BFF session store is PostgreSQL | Production | No credentials | No | SQL checks role ownership/membership | Safe if role policy remains same | No rollback; do not drop roles without DBA approval |
| `images/manager-api.Dockerfile` | Manager API image build | Release/image build only | Yes if building locally | Build artifact | No secrets | No | Version parity checks | Yes | Rebuild previous image |
| `images/console.Dockerfile` | Console image build | Release/image build only | Yes if building locally | Build artifact | No secrets | No | Version parity checks | Yes | Rebuild previous image |
| `images/console-server.mjs` | Console HTTPS/BFF server | Runtime inside console image | Yes | Production BFF server | Reads mounted secret files | Starts server inside container | Fails closed for missing TLS/session DB secrets | Restart safe | Revert image |
| `observability/*` | Prometheus/Grafana configs | Optional observability profile | Optional | Needs production target/TLS review | Has example targets and secret-file mounts | No | No | Yes | Disable profile |

### Deployment Helper Scripts

Prefer these scripts over manual Compose commands where they match the task. They all expect `deploy/onprem/.env` unless `HEXDNS_ENV_FILE` points elsewhere.

| Script | Purpose | When to run | Required inputs | What it changes | Expected success output | Failure/rollback behavior | Safe to rerun? |
|---|---|---|---|---|---|---|---|
| `scripts/start-all.sh` | Starts single-host on-prem/dev stack in VM order, optionally registers zone and starts VM4 | Controlled single-host pilot only | `.env`, Docker, images, IPs, optional zone | Starts VM2, VM3, VM1, optional VM4; may call `register-domain.sh` | `HexDNS single-host stack start complete` | Stops on first failed wait/check; no automatic rollback | Yes, preserves volumes |
| `scripts/start-vm1-management.sh` | Starts migration, Manager API, Admin Console | VM1 startup | `.env`, DB reachable, images, TLS/secrets | Starts VM1 containers | Compose exits 0 | No rollback; inspect logs | Yes |
| `scripts/start-vm2-database.sh` | Starts Manager DB and PowerDNS DB | VM2 first | `.env`, persistent Docker volumes | Starts DB containers and creates volumes if missing | Compose exits 0 | No rollback | Yes, preserves volumes |
| `scripts/start-vm3-dns-data-plane.sh` | Starts PowerDNS, Unbound, dnsdist | VM3 after DB | `.env`, DB reachable, images, PowerDNS secret | Starts DNS data-plane containers | Compose exits 0 | No rollback | Yes |
| `scripts/start-vm4-trust-ca.sh` | Starts step-ca and HexShield runner | Out of scope unless CA plane approved | `.env`, CA/HexShield images/config | Starts VM4 containers | Compose exits 0 | No rollback | Yes |
| `scripts/register-domain.sh` | Bootstraps admin, logs in, creates initial zone via Manager API, optionally one-time provider create | After VM1 is healthy | `.env`, admin password, Manager TLS/client files | Creates first admin if needed; creates zone; may call Manager DNS apply | `zone registered...` and `zone applied...` | Stops on HTTP/API error; no DB rollback | Mostly idempotent for existing zone |
| `scripts/health-check.sh` | Checks networks, containers, port bindings, Manager/Console/PowerDNS/DNS probes | After startup and after restart/reboot | `.env`, Docker, curl/dig for live probes | Read-only | `health check passed` | Exits nonzero on failures | Yes |
| `scripts/acme-dns01-preflight.sh` | Non-mutating DNS-01 readiness check for HexShield later | Before recording HexShield handoff readiness | `.env`, zone, signing/secrets files, optional token for live Manager check | Read-only | `ACME DNS-01 preflight passed` | Exits nonzero with blockers | Yes |
| `scripts/stop-all.sh` | Stops VM4, VM1, VM3, VM2 in reverse order | Safe stop or rollback before cutover | `.env` | Stops containers; preserves volumes by default | `HexDNS single-host stack stopped` | If `--volumes` is used, data is deleted | Yes without `--volumes` |
| `scripts/restart-all.sh` | Stops, optionally rebuilds dev images, starts all again | Development/pilot restarts | `.env`, Docker images/build context | Stops/starts containers; may rebuild | `restart complete` | No automatic rollback | Yes, but production should use `--skip-build` |
| `scripts/restart-vm1-management.sh` | Restarts VM1 and optionally rebuilds dev images | VM1 config/image changes | `.env` | Stops/starts VM1 containers | `VM1 management restart complete` | No automatic rollback | Yes; use `--skip-build` in production |
| `scripts/restart-vm2-database.sh` | Restarts DB containers without volumes | DB container restart | `.env` | Stops/starts DB containers | `VM2 database restart complete` | No automatic rollback | Yes, preserves volumes |
| `scripts/restart-vm3-dns-data-plane.sh` | Restarts VM3, optional Agent/zone-writer profiles | DNS config/image changes | `.env`, optional `--profile agent` | Stops/starts VM3 containers | `VM3 DNS data-plane restart complete` | No automatic rollback | Yes, preserves volumes |
| `scripts/restart-vm4-trust-ca.sh` | Restarts VM4 | CA plane only, out of scope for HexShield | `.env` | Stops/starts VM4 containers | `VM4 trust/CA restart complete` | No automatic rollback | Yes |
| `scripts/build-dev-images.sh` | Builds local Manager, Console, Agent, writer, broker images | Development/single-host pilot only | `.env`, Docker, source tree | Builds images | `building image:` or `image already present:` | Build failure leaves previous image if present | Yes |
| `scripts/configure-single-host-dev.sh` | Creates local lab `.env` and console `.env.local` with generated dev secrets | Lab only | Host IP, interactive admin password, openssl | Writes ignored local config files | `created: ...` | Refuses existing config unless `--force` | Not safe without `--force`; lab only |
| `scripts/generate-dev-tls.sh` | Generates development CA/server/client TLS bundle | Lab only | `.env`, openssl | Writes TLS files under dev/local TLS dir | `generated dev TLS bundle` | Replaces dev CA; browser trust must be updated | Lab only |
| `scripts/reset-single-host-dev.sh` | Deletes lab containers, volumes, generated TLS, optional images/config | Lab cleanup only | `.env`, `--confirm-delete-data` | Deletes local lab data | `development state removed` | Destructive by design | No for production |

## 4. What Will NOT Be Deployed

- HexShield.
- Production DNS cutover.
- Production DNS records or zones, except a controlled test zone after approval.
- Authoritative secondaries unless added through a separately approved topology.
- Anycast, VRRP, or external load-balancer configuration.
- PostgreSQL HA, pgBackRest, WAL archiving, PITR, or database standby.
- Destructive restore.
- Direct edits to PowerDNS tables or zone files.
- Secret generation or secret rotation.
- Git push.

## 5. Prerequisites

Official host sizing is **NOT DEFINED IN REPOSITORY**.

Repository-defined requirements:

- Linux VMs or bare-metal servers.
- Docker Engine with Docker Compose plugin.
- Static or DHCP-reserved IPs.
- Internal time source/NTP.
- Internal routing between VM1, VM2, VM3, and optional VM4.
- Internal registry or imported image archives for production/offline use.
- PostgreSQL 16 image by default: `registry.internal/library/postgres:16-alpine`.
- Go 1.22 for Manager/Agent builds.
- Bun 1.3.5 for Console builds.
- Node 22 Alpine for Console runtime image.
- PostgreSQL TLS is not configured by the bundled DB containers; set `HEXDNS_MANAGER_DB_SSLMODE=require` only when DB TLS is actually configured.
- `curl`, `dig`, `python3`, `node`, `openssl`, and `docker` are needed by helper scripts.

Engineering recommended starting point, not an official requirement:

| VM | CPU | RAM | Disk | Notes |
|---|---:|---:|---:|---|
| VM1 Management | 2-4 vCPU | 8 GB | 100 GB | Manager, Console, optional observability |
| VM2 Database | 4 vCPU | 16 GB | 250 GB+ fast persistent disk | Manager DB and PowerDNS DB; add real backups |
| VM3 DNS Data Plane | 2-4 vCPU | 8 GB | 100 GB | PowerDNS, Unbound, dnsdist, Agent/writer |
| VM4 Trust/CA | 2 vCPU | 4 GB | 50 GB | Optional, do not deploy HexShield now |

## 6. Server Preparation

### Step 1. Record repository state

**What you are doing:** Record the exact code being used.

**Why:** The deployment must be repeatable and auditable.

**Command:**

```bash
git -C /home/hexdns-manager/HexDNS status --short
git -C /home/hexdns-manager/HexDNS branch --show-current
git -C /home/hexdns-manager/HexDNS rev-parse HEAD
git -C /home/hexdns-manager/HexDNS rev-parse --abbrev-ref --symbolic-full-name @{u}
git -C /home/hexdns-manager/HexDNS rev-list --left-right --count @{u}...HEAD
git -C /home/hexdns-manager/HexDNS log -10 --oneline
python3 /home/hexdns-manager/HexDNS/scripts/release/product_version.py
```

**Expected result:** Clean or explained working tree, branch `main`, upstream `origin/main`, product version `0.22.0-rc3`.

**If it fails:** Stop. Ask the repository owner for the correct release checkout.

**Do not continue until:** The branch, HEAD, version, and working tree status are recorded in the deployment ticket.

### Step 2. Prepare one `.env` per VM

**What you are doing:** Copy the environment template and replace placeholders.

**Why:** The Compose files read site-specific values from `.env`.

**Command:**

```bash
cd /home/hexdns-manager/HexDNS/deploy/onprem
cp .env.example .env
chmod 0600 .env
```

**Expected result:** A root-owned or operator-owned `.env` file that is not committed.

**If it fails:** Fix file ownership and permissions.

**Do not continue until:** All `REPLACE_ME`, `placeholder-*`, lab-only values, and example-only IPs/FQDNs are replaced.

## 7. FQDN/IP Worksheet

Do not reuse the example IPs/FQDNs below as production defaults. They are examples only.

| Variable | Description | Example only | FDE must provide? | Validation |
|---|---|---|---|---|
| `HEXDNS_MANAGEMENT_IP` | VM1 private IP | `10.20.10.10` | Yes | Must be assigned to VM1 |
| `HEXDNS_DATABASE_IP` | VM2 private IP | `10.20.10.20` | Yes | Must be assigned to VM2 |
| `HEXDNS_DNS_IP` | VM3 DNS service IP | `10.20.10.30` | Yes | Must be assigned to VM3 or approved VIP |
| `HEXDNS_TRUST_IP` | VM4 trust/CA IP | `10.20.10.40` | Optional | Only if VM4 is used |
| `HEXDNS_MANAGER_FQDN` | Manager API name | `hexdns-manager.ops.prod.internal` | Yes | Must match Manager TLS SAN |
| `HEXDNS_CONSOLE_FQDN` | Admin Console name | `hexdns-console.ops.prod.internal` | Yes | Must match Console TLS SAN |
| `STEP_CA_FQDN` | Optional step-ca name | `step-ca.ops.prod.internal` | Optional | Only if VM4 is used |
| `HEXDNS_BOOTSTRAP_ZONE` | Initial test/internal zone | `corp.example.internal.` | Yes | Must end with dot |
| `HEXDNS_BOOTSTRAP_ZONE_OWNER` | Owner label | `platform` | Yes | Non-secret text |
| `HEXDNS_ACME_DNS01_AUTHORITATIVE_SERVER` | Authoritative observation server/VIP | `<HEXDNS_DNS_IP>` | Yes for production | Must not be recursive resolver or PowerDNS API |
| `HEXDNS_OBSERVED_STATE_PROBE_TARGETS` | Observer targets | `source,role,ip,53,udp` | If observer enabled | Semicolon-separated specs |
| NTP servers | Trusted time | Customer NTP | Yes | Required for TLS, DNSSEC, audit |
| Backup destination | Off-host backup store | Customer backup repo | Yes | Must support restore drill |

## 8. Port/Firewall Matrix

| Service | Source | Destination | Protocol | Port | Purpose | Expose to users? | Expose to management? | Internal only? |
|---|---|---|---|---:|---|---|---|---|
| Admin Console | Admin subnet | VM1 `HEXDNS_MANAGEMENT_IP` | TCP | `HEXDNS_CONSOLE_PORT`, default 443 | Web UI | No | Yes | No |
| Manager API | Admin subnet, automation, Agent via mTLS | VM1 | TCP | `HEXDNS_MANAGER_PORT`, default 8443 | API and Agent control | No | Yes | No |
| Manager PostgreSQL | VM1 only | VM2 | TCP | `HEXDNS_MANAGER_DB_PORT`, default 5432 | Manager database | **DO NOT EXPOSE** | No | Yes |
| PowerDNS PostgreSQL | VM3 only | VM2 | TCP | `HEXDNS_PDNS_DB_PORT`, default 5433 | PowerDNS DB | **DO NOT EXPOSE** | No | Yes |
| PowerDNS API | VM1 and node-local writer only | VM3 | TCP | `HEXDNS_POWERDNS_API_PORT`, default 8081 | Provider API | **DO NOT EXPOSE** | Restricted | Yes |
| DNS via dnsdist | DNS clients | VM3/VIP | UDP | `HEXDNS_DNS_EXPOSE_PORT`, default 53 | DNS queries | Yes | No | No |
| DNS via dnsdist | DNS clients | VM3/VIP | TCP | `HEXDNS_DNS_EXPOSE_PORT`, default 53 | DNS queries and large answers | Yes | No | No |
| dnsdist web/API metrics | VM1 monitoring only | VM3 management IP | TCP | `HEXDNS_DNSDIST_METRICS_PORT`, default 8083 | Metrics/API | **DO NOT EXPOSE** | Restricted | Yes |
| Unbound exporter | VM1 monitoring only | VM3 management IP | TCP | `HEXDNS_UNBOUND_EXPORTER_PORT`, default 9167 | Metrics | **DO NOT EXPOSE** | Restricted | Yes |
| Prometheus | Admin/monitoring subnet only | VM1 | TCP | `HEXDNS_PROMETHEUS_PORT`, default 9090 | Metrics | **DO NOT EXPOSE** | Restricted | Yes |
| Grafana | Admin/monitoring subnet only | VM1 | TCP | `HEXDNS_GRAFANA_PORT`, default 3000 | Dashboards | No | Restricted | No |
| Alertmanager | Prometheus only | VM1 | TCP | 9093 | Alerts | **DO NOT EXPOSE** | Restricted | Yes |
| step-ca | Trusted cert clients | VM4 | TCP | `STEP_CA_PORT`, default 9000 | CA/ACME | No | Restricted | No |
| Agent health | Container-local only | VM3 agent container | TCP | 18080 | Agent health | **DO NOT EXPOSE** | No | Yes |
| Unbound control | Broker only | VM3 volume socket | Unix socket | N/A | Cache invalidation | **DO NOT EXPOSE** | No | Yes |
| Zone writer | Agent only | VM3 volume socket | Unix socket | N/A | Fenced PowerDNS writes | **DO NOT EXPOSE** | No | Yes |

## 9. Secrets/Trust Worksheet

Do not print or paste secret values into tickets, shell commands, or chat.

| Secret/trust item | Owner | Storage | Created by repo script? | External provision? | Rotation | Backup requirement |
|---|---|---|---|---|---|---|
| Manager DB password | DBA/platform | `.env` or secret manager | Dev script only | Yes | DBA policy | DB recovery vault |
| PowerDNS DB password | DBA/platform | `.env` or secret manager | Dev script only | Yes | DBA policy | DB recovery vault |
| PowerDNS API key | DNS/platform | `.env` for Manager; owner-only file for writer | Dev script only | Yes | Replace key and restart dependent services | Secret escrow |
| Manager TLS server cert/key | PKI | `HEXDNS_MANAGER_TLS_DIR` | Dev script only | Yes | PKI rotation, SIGHUP/restart | Cert/key escrow |
| Manager client CA | PKI | `HEXDNS_MANAGER_TLS_DIR/ca.crt` | Dev script only | Yes | PKI rotation | CA escrow |
| Console TLS cert/key | PKI | `HEXDNS_CONSOLE_TLS_DIR` | Dev script only | Yes | PKI rotation | Cert/key escrow |
| BFF database URL | App/security | `HEXDNS_BFF_SECRETS_DIR/hexdns-bff-database-url` | No | Yes | Replace file, restart console | Secret escrow |
| BFF session keyring | App/security | `HEXDNS_BFF_SECRETS_DIR/hexdns-bff-session-keyring` | No | Yes | Keyring overlap | Secret escrow |
| BFF rate-limit HMAC key | App/security | `HEXDNS_BFF_SECRETS_DIR/hexdns-bff-rate-limit-hash-key` | No | Yes | Keyring overlap | Secret escrow |
| OIDC client secret | IAM/security | BFF secret file | No | If OIDC used | IAM policy | Secret escrow |
| Desired-state signing private key | Platform trust | `HEXDNS_MANAGER_SIGNING_KEY_DIR` on VM1 | No | Yes | Trust process | Offline escrow |
| Desired-state signing public key | Platform trust | VM1 and VM3 public key dir | No | Yes | Paired with private key | Backup public copy |
| Manager Agent-cert CA cert/key | PKI | `HEXDNS_MANAGER_PKI_DIR` on VM1 | No | Yes | PKI process | CA escrow |
| Manager secrets encryption key | Security | `HEXDNS_MANAGER_SECRETS_DIR/secrets.key` | No | Yes | File-key rotation not automated | Offline escrow |
| Backup encryption key | Security | `HEXDNS_BACKUP_ENCRYPTION_KEY_FILE` if enabled | No | Yes | Future KMS/HSM not implemented | Critical escrow |
| DNSSEC keys | DNS/security | Provider/engine custody | No | If DNSSEC enabled | DNSSEC ceremony | DNSSEC escrow |
| TSIG keys | DNS/security | Manager encrypted metadata plus engine config | No for production ceremony | If transfers enabled | TSIG rotation plan | Secret escrow |
| dnsdist web/API password hashes | DNS/monitoring | `HEXDNS_DNSDIST_WEB_PASSWORD_HASH_FILE`, `HEXDNS_DNSDIST_API_KEY_HASH_FILE` | No | Yes | Replace hash files | Secret escrow |
| Grafana admin password | Monitoring | `HEXDNS_GRAFANA_ADMIN_PASSWORD_FILE` | No | Yes | Monitoring policy | Secret escrow |

## 10. Configuration Preparation

| File to copy | Destination | Fields to change | Fields not to change | Secret fields | Example non-secret value |
|---|---|---|---|---|---|
| `deploy/onprem/.env.example` | `deploy/onprem/.env` on each VM | IPs, FQDNs, image refs, ports, TLS dirs, DB names/users, feature flags | Do not weaken production fail-closed flags | DB passwords, API key, tokens, key paths | `HEXDNS_COMPOSE_PROJECT_PREFIX=hexdns` |
| `deploy/onprem/postgres/provision-bff-session-role.sql` | Run from VM2/DB admin session | None in file; create separate LOGIN outside file | Do not add credentials to SQL | None in file | role `hexdns_bff_session_runtime` |
| `deploy/onprem/observability/prometheus-targets.json` | Local edited copy | Replace example target IPs and labels | Preserve JSON shape | No raw passwords | `site_id`: customer site code |

Required `.env` production checks:

- `HEXDNS_MANAGER_IMAGE`, `HEXDNS_CONSOLE_IMAGE`, `HEXDNS_AGENT_IMAGE`, `HEXDNS_ZONE_WRITER_IMAGE`, and `HEXDNS_UNBOUND_BROKER_IMAGE` point to approved internal images.
- No image uses `latest`.
- `HEXDNS_DESIRED_STATE_ENVIRONMENT=production`.
- `HEXDNS_DESIRED_STATE_EXPIRY_ENFORCED=true`.
- `HEXDNS_REQUIRE_AGENT_ZONE_DELIVERY_FENCES=true`.
- `HEXDNS_AGENT_RUNTIME_PROFILE=production`.
- `HEXDNS_AGENT_AUTH_MODE=mtls`.
- `HEXDNS_AGENT_REQUIRE_MTLS=true`.
- `HEXDNS_AGENT_ALLOW_INSECURE_HTTP=false`.
- `HEXDNS_SECRETS_DEV_AUTO_CREATE=false`.
- `HEXDNS_PKI_DEV_AUTO_CREATE=false`.
- `HEXDNS_DESIRED_STATE_SIGNING_DEV_AUTO_CREATE=false`.
- `HEXDNS_ALLOW_DIRECT_DNS_APPLY=true` only for one-time bootstrap zone creation, then set it to `false` and restart Manager.

## 11. Preflight

### STOP - DO NOT DEPLOY UNTIL THIS PASSES

There is no single production preflight script in `deploy/onprem`. Use these checks before any start command.

### Step 1. Static configuration preflight

**What you are doing:** Confirm files and placeholders are ready.

**Why:** The Compose defaults include placeholders that must never become production settings.

**Command:**

```bash
cd /home/hexdns-manager/HexDNS/deploy/onprem
grep -R "REPLACE_ME\\|placeholder-\\|CHANGE_ME\\|latest" .env
```

**Expected result:** No output, except an explicitly documented non-production staging value.

**If it fails:** Replace the value or obtain written approval for a non-production pilot.

**Do not continue until:** Placeholder and floating values are gone.

### Step 2. Docker and Compose preflight

**What you are doing:** Confirm container runtime is available.

**Why:** All on-prem services are started by Docker Compose.

**Command:**

```bash
docker version
docker compose version
```

**Expected result:** Both commands succeed.

**If it fails:** Install or repair Docker and the Compose plugin.

**Do not continue until:** Docker daemon and Compose are usable.

### Step 3. Render Compose without starting services

**What you are doing:** Ask Compose to parse the env and YAML.

**Why:** This catches missing required variables before startup.

**Command:**

```bash
cd /home/hexdns-manager/HexDNS/deploy/onprem
docker compose --env-file .env -p hexdns-vm2-database -f docker-compose.vm2-database.yml config
docker compose --env-file .env -p hexdns-vm3-dns-data-plane -f docker-compose.vm3-dns-data-plane.yml config
docker compose --env-file .env -p hexdns-vm1-management -f docker-compose.vm1-management.yml config
```

**Expected result:** Compose prints rendered config and exits 0.

**If it fails:** Fix `.env`, image references, or YAML path issues.

**Do not continue until:** All three Compose files render.

### Step 4. ACME DNS-01 static preflight

**What you are doing:** Check non-mutating DNS-01 publication prerequisites.

**Why:** HexShield will later depend on this path, but HexShield is not deployed now.

**Command:**

```bash
cd /home/hexdns-manager/HexDNS/deploy/onprem
./scripts/acme-dns01-preflight.sh --static-only --zone <TEST_ZONE>.
```

**Expected result:** `ACME DNS-01 preflight passed`.

**If it fails:** Fix signing keys, secrets key, Agent writer settings, and authoritative server config.

**Do not continue until:** Static preflight passes.

### Step 5. HA inventory dry-run if using production HA topology examples

**What you are doing:** Validate a production-style topology inventory.

**Why:** Current on-prem Compose does not create full HA; this dry-run catches obvious unsafe HA plans.

**Command:**

```bash
cd /home/hexdns-manager/HexDNS
scripts/airgap/installer/validate-ha-inventory.sh --inventory examples/topology/production-hidden-primary.yaml
```

**Expected result:** JSON with `"status": "pass"` for a valid inventory.

**If it fails:** Fix the customer inventory. Do not deploy based on invalid HA assumptions.

**Do not continue until:** The actual customer inventory validates.

## 12. Connected/Offline Package Preparation

### Connected deployment

The on-prem README says production images must already exist on the host or in an internal registry. Production should not build from source on the server unless the release process explicitly approves it.

**Required images from `.env`:**

- `HEXDNS_MANAGER_IMAGE`
- `HEXDNS_CONSOLE_IMAGE`
- `HEXDNS_AGENT_IMAGE`
- `HEXDNS_ZONE_WRITER_IMAGE`
- `HEXDNS_UNBOUND_BROKER_IMAGE`
- `HEXDNS_POSTGRES_IMAGE`
- `HEXDNS_PDNS_AUTH_IMAGE`
- `HEXDNS_UNBOUND_IMAGE`
- `HEXDNS_DNSDIST_IMAGE`
- Optional observability images
- Optional `STEP_CA_IMAGE`

**Do not use:** `latest`.

### Air-gapped deployment

The repo provides offline bundle foundations:

```bash
cd /home/hexdns-manager/HexDNS
make offline-bundle
make verify-offline-bundle
```

Important limitations:

- `scripts/airgap/README.md` says this is still not the final HA installer.
- `scripts/airgap/image-list.txt` contains some floating external examples such as `powerdns/pdns-auth-49:latest`; production must replace those with approved immutable references.
- `verify-bundle.sh` requires `HEXDNS_TRUSTED_ARTIFACT_VERSION_VERIFIER` from outside the candidate bundle.
- Production signing requires `HEXDNS_BUNDLE_SIGNING_REQUIRED=true` and externally managed signing keys.

Image import scripts:

```bash
scripts/airgap/load-images.sh --bundle <BUNDLE_DIR>
scripts/airgap/verify-images.sh <BUNDLE_DIR>
```

## 13. Database Setup

### Step 1. Start database VM

**What you are doing:** Start Manager PostgreSQL and PowerDNS PostgreSQL.

**Why:** Manager migrations and PowerDNS require databases first.

**Command:**

```bash
cd /home/hexdns-manager/HexDNS/deploy/onprem
./scripts/start-vm2-database.sh
```

**Expected result:** `manager-db` and `pdns-db` containers are running and healthy.

**If it fails:** Check DB passwords, ports 5432/5433, storage, and Docker logs.

**Do not continue until:** Both DB containers are healthy.

### Step 2. BFF session role

**What you are doing:** Provision the NOLOGIN BFF capability role after Manager migration 039.

**Why:** The Admin Console uses a dedicated PostgreSQL session store in production.

**Command:**

```bash
psql "<MANAGER_DB_ADMIN_URL>" -v ON_ERROR_STOP=1 -f deploy/onprem/postgres/provision-bff-session-role.sql
```

**Expected result:** SQL completes without exceptions.

**If it fails:** Stop and ask the DBA to inspect role ownership and grants.

**Do not continue until:** The BFF runtime LOGIN is separately created and granted membership without broad database privileges.

### Step 3. Manager migrations

**What you are doing:** Run the Manager migration job.

**Why:** The Manager cannot safely start against an unmigrated schema.

**Command:**

```bash
cd /home/hexdns-manager/HexDNS/deploy/onprem
docker compose --env-file .env -p hexdns-vm1-management -f docker-compose.vm1-management.yml up -d manager-migrate
docker compose --env-file .env -p hexdns-vm1-management -f docker-compose.vm1-management.yml logs manager-migrate
```

**Expected result:** `manager-migrate` exits 0. The code applies SQL files from `/app/migrations` and records versions in `schema_migrations`.

**If it fails:** Do not continue. Preserve logs and DB state. Fix the migration issue before starting Manager API.

**Do not continue until:** Migration has succeeded.

## 14. HexDNS Deployment

### Main deployment entry point

For a controlled single-host pilot, the main entry point is:

```bash
cd /home/hexdns-manager/HexDNS/deploy/onprem
./scripts/start-all.sh --skip-trust <TEST_ZONE>.
```

For actual four-VM production-shaped deployment, use the per-VM scripts in this order.

### Step 1. VM2 database

```bash
cd /home/hexdns-manager/HexDNS/deploy/onprem
./scripts/start-vm2-database.sh
```

Why first: databases must exist before PowerDNS and Manager.

### Step 2. VM3 DNS data plane

```bash
cd /home/hexdns-manager/HexDNS/deploy/onprem
./scripts/start-vm3-dns-data-plane.sh
```

Why second: PowerDNS API and DNS serving must exist before Manager provider checks and bootstrap apply.

To include production Agent/writer after all trust material is staged:

```bash
cd /home/hexdns-manager/HexDNS/deploy/onprem
docker compose --env-file .env -p hexdns-vm3-dns-data-plane --profile agent -f docker-compose.vm3-dns-data-plane.yml up -d
```

### Step 3. VM1 management

```bash
cd /home/hexdns-manager/HexDNS/deploy/onprem
./scripts/start-vm1-management.sh
```

Why third: `manager-migrate` must complete before `manager-api`; Console depends on Manager.

### Step 4. Register test/bootstrap zone

```bash
cd /home/hexdns-manager/HexDNS/deploy/onprem
./scripts/register-domain.sh <TEST_ZONE>.
```

Why fourth: this creates the first admin if needed, logs in, creates the zone through Manager API, and performs the one-time PowerDNS zone bootstrap if `HEXDNS_ALLOW_DIRECT_DNS_APPLY=true`.

After this one-time bootstrap, set:

```env
HEXDNS_ALLOW_DIRECT_DNS_APPLY=false
```

Then restart Manager:

```bash
cd /home/hexdns-manager/HexDNS/deploy/onprem
./scripts/restart-vm1-management.sh --skip-build
```

### Step 5. VM4 trust/CA

Do not run this for the first HexDNS-only deployment unless separately approved:

```bash
cd /home/hexdns-manager/HexDNS/deploy/onprem
./scripts/start-vm4-trust-ca.sh
```

Why optional: VM4 contains step-ca and a HexShield runner placeholder. HexShield is out of scope.

## 15. Service Health Checks

### Main health command

```bash
cd /home/hexdns-manager/HexDNS/deploy/onprem
./scripts/health-check.sh --skip-trust
```

Expected final line:

```text
health check passed: 0 warning(s)
```

If warnings exist, review them. If failures exist, do not continue.

| Service | How to check | Expected result | What failure means |
|---|---|---|---|
| Manager API health | `curl` through `health-check.sh` to `/healthz` | PASS | TLS, process, or routing problem |
| Manager API readiness | `curl` through `health-check.sh` to `/readyz` | PASS | DB/provider readiness problem |
| Console | `curl` through `health-check.sh` to `https://<console>/` | PASS | TLS/BFF/session secret problem |
| Manager DB | `docker compose ... ps manager-db` | healthy | DB not ready |
| PowerDNS DB | `docker compose ... ps pdns-db` | healthy | PowerDNS backend unavailable |
| PowerDNS auth | `health-check.sh` container check and API probe | PASS or explicit warning if placeholder API key | Auth server/API issue |
| Unbound | `health-check.sh` container check | PASS | Resolver not running |
| dnsdist | `health-check.sh` container and port check | PASS | DNS front door not running |
| Agent | `docker compose --profile agent ... ps agent` and container healthcheck | healthy | Agent trust/writer/profile failure |
| zone-writer | `docker compose --profile agent ... ps zone-writer` | healthy | Writer socket/API key/TLS failure |
| resolver-cache-broker | `docker compose --profile agent ... ps resolver-cache-broker` | running | Cache invalidation unavailable |
| Observer | Manager observed-state worker only if enabled | `/api/v1/zones/{id}/observed-state` | Probe target config incomplete |
| Prometheus/Grafana | `docker compose --profile observability ... ps` | running | Optional observability issue |

## 16. DNS Functional Tests

Run these before changing any production client DNS settings.

### Step 1. UDP SOA query

```bash
dig @<HEXDNS_DNS_IP> <TEST_ZONE>. SOA +time=2 +tries=1 +short
```

Expected result: SOA answer for the test zone.

If it fails: PowerDNS zone may not exist, Unbound stub zone may not match, or dnsdist may not be forwarding.

### Step 2. TCP SOA query

```bash
dig @<HEXDNS_DNS_IP> <TEST_ZONE>. SOA +tcp +time=2 +tries=1 +short
```

Expected result: SOA answer for the test zone.

If it fails: TCP 53 firewall/listener issue.

### Step 3. Refusal for unknown zones

```bash
dig @<HEXDNS_DNS_IP> example.com A +time=2 +tries=1
```

Expected result: Closed-network behavior. The bundled Unbound config sets `local-zone: "." refuse`.

If it resolves public names unexpectedly: Stop and inspect Unbound config and forwarding policy.

### Step 4. Hidden primary exposure check

```bash
dig @<POWERDNS_INTERNAL_IP> <TEST_ZONE>. SOA +time=2 +tries=1 +short
```

Expected result: Only approved management/internal networks can reach the PowerDNS path. Normal client networks should use dnsdist, not the hidden primary.

If clients can reach PowerDNS API or hidden primary directly: Fix firewall before cutover.

## 17. Agent/Governed-Write Test

Do not manually edit the PowerDNS DB or zone files.

Use the governed path:

```text
Manager desired state
  -> signed desired-state envelope
  -> Agent
  -> zone-writer Unix socket
  -> PowerDNS API
  -> readback
  -> dnsdist/Unbound answer
  -> observed-state evidence if enabled
```

Production Agent prerequisites:

- `HEXDNS_AGENT_RUNTIME_PROFILE=production`
- `HEXDNS_AGENT_EXPECTED_ENVIRONMENT=production`
- `HEXDNS_AGENT_AUTH_MODE=mtls`
- `HEXDNS_AGENT_REQUIRE_MTLS=true`
- `HEXDNS_AGENT_VERIFY_DESIRED_STATE_SIGNATURE=true`
- `HEXDNS_AGENT_DESIRED_STATE_EXPIRY_ENFORCED=true`
- `HEXDNS_AGENT_REQUIRE_ZONE_DELIVERY_FENCES=true`
- `HEXDNS_AGENT_ALLOW_APPLY=true`
- `HEXDNS_AGENT_ZONE_WRITER_ENABLED=true`
- `HEXDNS_AGENT_ZONE_WRITER_SOCKET_PATH=/run/hexdns-zone-writer/writer.sock`

If a safe built-in lab proof is needed before production planning:

```bash
cd /home/hexdns-manager/HexDNS
make lab-acme-dns01-agent-writer-smoke
make lab-zone-writer-live-smoke
```

These are lab smokes, not production acceptance.

## 18. DNSSEC/TSIG

### DNSSEC

Status: OPTIONAL / EXTERNAL REQUIREMENT.

Repository facts:

- DNSSEC is disabled by default.
- Enablement requires `HEXDNS_DNSSEC_ENABLED=true`.
- Manager APIs exist under `/api/v1/zones/{id}/dnssec`.
- Private DNSSEC key generation/custody remains provider/engine/site responsibility.

Do not generate production DNSSEC keys during this deployment unless the customer DNSSEC ceremony explicitly approves it.

### TSIG

Status: REQUIRED for production authoritative transfers if secondaries are used; otherwise EXTERNAL REQUIREMENT.

Repository facts:

- TSIG APIs exist under `/api/v1/topology/tsig-keys`.
- Default algorithm is `hmac-sha256`.
- Rotation defaults: `HEXDNS_TSIG_ROTATION_DAYS=90`, `HEXDNS_TSIG_ROTATION_OVERLAP_HOURS=24`.
- Production TSIG custody needs file-key or approved equivalent and must not expose raw secrets.
- On-prem Compose does not deploy authoritative secondaries.

Do not paste TSIG secrets into shell commands.

## 19. First Administrator Login

The first admin is created by `register-domain.sh` through:

```text
POST /api/v1/auth/bootstrap
POST /api/v1/auth/login
```

Inputs:

- `HEXDNS_BOOTSTRAP_ADMIN_USERNAME`
- `HEXDNS_BOOTSTRAP_ADMIN_DISPLAY_NAME`
- `HEXDNS_BOOTSTRAP_ADMIN_PASSWORD`, or an interactive password prompt

Do not use `admin/admin`.

Immediately after first login:

1. Open `https://<HEXDNS_CONSOLE_FQDN>/login`.
2. Sign in with the bootstrap admin.
3. Change password if required by site policy.
4. Create named human admin users.
5. Configure MFA if approved.
6. Create scoped API tokens only for approved automation.
7. Disable or rotate bootstrap credentials according to customer policy.

## 20. UI Walkthrough

Open:

```text
https://<HEXDNS_CONSOLE_FQDN>/
```

Current UI routes include:

- `/overview` - system overview.
- `/dns-ops` - DNS operations.
- `/zones` - zones.
- `/records/search` - record search.
- `/resolver` - resolver view.
- `/dnssec` - DNSSEC.
- `/secure-dns` - secure DNS.
- `/workflows` and `/requests` - change workflow.
- `/fleet` and `/nodes` - node and Agent fleet.
- `/topology` - HA topology.
- `/security-compliance`, `/security`, `/integrations`, `/audit`.
- `/backup-dr` and `/backups`.
- `/ops` - metrics and alerts.
- `/settings`.

FDE checks:

1. Overview shows no critical alerts that block deployment.
2. Zones shows the test zone.
3. Fleet/Nodes shows Agent only if the Agent profile is enabled.
4. DNS operations/provider health is clean.
5. Backup/DR can create and verify a portable backup.
6. Audit log records bootstrap and zone registration.
7. Security pages show expected users, roles, sessions, and MFA/OIDC settings.
8. Integrations show HexShield/ACME capabilities only as preparation, not HexShield deployment.

If the UI does not expose an operation, use the Manager API endpoint listed in `services/manager-api/internal/api/server.go` and the OpenAPI file at `services/manager-api/openapi/openapi.yaml`.

## 21. Backup/Restore Verification

Before production cutover, require a verified backup and a restore rehearsal.

### Step 1. Create backup

**Command:**

```bash
curl -sS -X POST "https://<HEXDNS_MANAGER_FQDN>:8443/api/v1/backups" \
  --cacert <MANAGER_CA_FILE> \
  --cert <CLIENT_CERT_FILE> \
  --key <CLIENT_KEY_FILE> \
  -H "Authorization: Bearer <TOKEN_FROM_SECRET_STORE>" \
  -H "Content-Type: application/json" \
  -H "Idempotency-Key: backup-before-cutover-001" \
  --data '{"kind":"full"}'
```

Expected result: HTTP 201 with a backup ID, status `succeeded`, and archive metadata.

If it fails: Do not continue. Check `HEXDNS_BACKUP_DIR`, permissions, encryption configuration, and Manager logs.

### Step 2. Verify backup

```bash
curl -sS -X POST "https://<HEXDNS_MANAGER_FQDN>:8443/api/v1/backups/<BACKUP_ID>/verify" \
  --cacert <MANAGER_CA_FILE> \
  --cert <CLIENT_CERT_FILE> \
  --key <CLIENT_KEY_FILE> \
  -H "Authorization: Bearer <TOKEN_FROM_SECRET_STORE>" \
  -H "Idempotency-Key: verify-before-cutover-001"
```

Expected result: verification status `verified`.

### Step 3. Plan restore

```bash
curl -sS -X POST "https://<HEXDNS_MANAGER_FQDN>:8443/api/v1/restores/plan" \
  --cacert <MANAGER_CA_FILE> \
  --cert <CLIENT_CERT_FILE> \
  --key <CLIENT_KEY_FILE> \
  -H "Authorization: Bearer <TOKEN_FROM_SECRET_STORE>" \
  -H "Content-Type: application/json" \
  --data '{"backupId":"<BACKUP_ID>","dryRun":true}'
```

Expected result: `canExecute:false`, `databaseRestoreMode:"portable-json-rehearsal-only"`.

This is not enough for production disaster recovery. Production requires external physical DB backup/restore proof.

## 22. Production Cutover

Do not move all DNS traffic at once.

### Phase 1. Internal test zone

- Use a non-production zone approved by DNS owner.
- Verify UDP and TCP.
- Verify audit and backup after the change.

### Phase 2. Low-risk production record or zone

- Lower TTLs in the existing DNS system before cutover if applicable.
- Move only one low-risk zone or record.
- Monitor for at least one TTL window.

### Phase 3. Broader migration

- Batch zones by business criticality.
- Keep previous DNS serving path ready.
- Do not disable old DNS until validation passes.

### Phase 4. Full service

- Only after backup, restore rehearsal, monitoring, rollback, and DNS validation are accepted.
- Record exact time, zones, serials, and approving owner.

## 23. Post-Cutover Verification

Checklist:

- UDP 53 answers expected records.
- TCP 53 answers expected records.
- SOA serial is correct.
- NS records are correct.
- A/AAAA records are correct.
- CNAME records are correct.
- TXT records are correct.
- MX records are correct if applicable.
- Unknown zones are refused if policy requires.
- Hidden primary/API/DB are not exposed to clients.
- dnsdist is answering on the approved VIP/IP.
- Unbound behavior matches closed-network policy.
- Agent health is good.
- Observer state is current if enabled.
- No provider drift.
- Metrics and alerts are visible.
- Audit entries exist for cutover actions.
- Backup after cutover succeeds.

## 24. Monitoring/Alerts

Optional observability profile:

```bash
cd /home/hexdns-manager/HexDNS/deploy/onprem
docker compose --env-file .env -p hexdns-vm1-management --profile observability -f docker-compose.vm1-management.yml up -d
docker compose --env-file .env -p hexdns-vm3-dns-data-plane --profile observability -f docker-compose.vm3-dns-data-plane.yml up -d
```

Do not rely on it until:

- `prometheus-targets.json` has production targets and labels.
- Prometheus TLS files exist.
- Grafana admin password file exists.
- Alertmanager routing is approved.
- Firewall exposes metrics only to management/monitoring.
- `docs/operations/DNS_QUERY_VOLUME.md` gates are satisfied before `HEXDNS_DNS_TELEMETRY_ENABLED=true`.

## 25. Reboot Test

Run only after initial deployment, health checks, DNS tests, and backup verification pass.

**What you are doing:** Confirm services recover after host reboot.

**Why:** First production deployment is incomplete until reboot behavior is known.

**Command:**

```bash
sudo reboot
```

After reboot:

```bash
cd /home/hexdns-manager/HexDNS/deploy/onprem
./scripts/health-check.sh --skip-trust
```

Expected result: Containers with `restart: unless-stopped` restart automatically. `manager-migrate` is `restart: "no"` and should remain completed.

If services do not restart: Check Docker daemon auto-start, container restart policies, volume mounts, and network/IP binding.

Do not continue until: Recovery time and service state are recorded.

## 26. Rollback

### If deployment fails before cutover

1. Stop new changes.
2. Preserve logs:

```bash
cd /home/hexdns-manager/HexDNS/deploy/onprem
docker compose --env-file .env -p hexdns-vm1-management -f docker-compose.vm1-management.yml logs > /tmp/hexdns-vm1.log
docker compose --env-file .env -p hexdns-vm2-database -f docker-compose.vm2-database.yml logs > /tmp/hexdns-vm2.log
docker compose --env-file .env -p hexdns-vm3-dns-data-plane -f docker-compose.vm3-dns-data-plane.yml logs > /tmp/hexdns-vm3.log
```

3. Stop services without deleting volumes:

```bash
cd /home/hexdns-manager/HexDNS/deploy/onprem
./scripts/stop-all.sh
```

4. Do not run `--volumes`.
5. Fix configuration or return to the previously approved release image.

### If DNS fails after cutover

1. Freeze changes in HexDNS.
2. Preserve logs and current SOA/answers.
3. Restore previous DNS serving path using the customer-approved DNS rollback plan.
4. Do not delete HexDNS volumes or databases.
5. Verify previous authoritative servers answer UDP/TCP.
6. Verify SOA, NS, and affected record types.
7. Keep HexDNS running only for diagnosis if it does not affect clients.
8. Run a post-incident backup before making repairs.

Supported repository rollback entry points:

- `deploy/onprem/scripts/stop-all.sh` stops containers and preserves volumes by default.
- `deploy/onprem/scripts/restart-*.sh --skip-build` restarts without deleting data.
- Manager workflow rollback exists only if `HEXDNS_ENABLE_WORKFLOW_ROLLBACK=true`, but the on-prem template defaults it to false.
- `scripts/airgap/installer/rollback.sh` restores install metadata only; it is not a production service/database rollback.

Never use `stop-all.sh --volumes` as first-line rollback.

## 27. Troubleshooting

| Symptom | Likely cause | Action |
|---|---|---|
| Compose cannot bind IP | VM IP not assigned | Fix `HEXDNS_*_IP` or host networking |
| `manager-migrate` fails | DB URL/schema/migration error | Stop, preserve logs, DBA review |
| Manager fails at startup | Missing TLS, PKI, signing, secrets, PowerDNS config | Check Manager logs and `.env` |
| Console fails | Missing TLS/BFF secret files or DB TLS CA | Check console logs and mounted files |
| Agent unhealthy | Missing mTLS, signing public key, writer socket | Check Agent logs and production profile settings |
| zone-writer unhealthy | API key file/TLS/HTTP setting invalid | Check `HEXDNS_POWERDNS_API_KEY_HOST_FILE` and writer env |
| DNS query times out | Firewall/dnsdist/Unbound | Check UDP/TCP 53 and container state |
| Unknown public names resolve | Resolver not fail-closed | Review `unbound/unbound.conf` |
| Health check warns PowerDNS key placeholder | Placeholder value remains | Replace API key |
| Restore plan cannot execute | Expected current behavior | Use external physical DB restore process |

## 28. Upgrade

Future upgrade procedure, not for today:

1. Obtain approved release artifact or image bundle.
2. Verify signatures/checksums.
3. Confirm image tags/digests are immutable and match product version.
4. Create Manager backup and external physical DB backup.
5. Verify backup and run restore rehearsal.
6. Run preflight and Compose render.
7. Start/upgrade VM2 only if DB image/config changes require it.
8. Run `manager-migrate`.
9. Restart VM1 management with new Manager/Console images.
10. Restart VM3 DNS data plane only if DNS/Agent images change.
11. Run `health-check.sh`.
12. Verify UDP/TCP DNS.
13. Verify Agent governed write path.
14. Keep previous images and DB backups until acceptance.
15. Roll back by restoring previous images/config and the previous DNS serving path; database restore requires the approved physical restore process.

## 29. Decommission

### Stop services without deleting data

```bash
cd /home/hexdns-manager/HexDNS/deploy/onprem
./scripts/stop-all.sh
```

This preserves volumes.

### Delete data

Only after written decommission approval:

```bash
cd /home/hexdns-manager/HexDNS/deploy/onprem
./scripts/stop-all.sh --volumes
```

This deletes named Docker volumes. Do not use it for rollback.

## 30. HexShield Readiness Handoff

Record these after HexDNS is production-deployed. Do not deploy HexShield now.

| Value | Record |
|---|---|
| HexDNS Manager API URL |  |
| Manager trust CA |  |
| Manager mTLS requirements |  |
| Scoped token/service identity process |  |
| DNS-01 integration endpoint | `/api/v1/integrations/acme-dns01/*` |
| Application-record endpoint | `/api/v1/integrations/hexshield/application-records` |
| Removal/tombstone endpoint/process |  |
| Authoritative DNS VIP/IP |  |
| Zone(s) |  |
| HexDNS Console URL |  |
| Application-record scopes | `hexshield:application_records:write` or approved equivalent |
| DNS-01 scopes | `dns01:present`, `dns01:cleanup`, `dns01:read`, `dns01:check` or approved equivalent |
| HexDNS release version | `0.22.0-rc3` |
| HexDNS commit | `758e025ade612e2b7b787064e53840e4355a5f95` at inspection |
| Backup status |  |
| Production health status |  |

## 31. Final Production Acceptance Checklist

- [ ] Repository branch, HEAD, version, and working tree recorded.
- [ ] Customer approved production capability gaps and external gates.
- [ ] `.env` has no placeholders or floating images.
- [ ] Static IPs and FQDNs approved.
- [ ] Firewall approved.
- [ ] Time/NTP working.
- [ ] TLS/mTLS files provisioned.
- [ ] Desired-state signing keys provisioned.
- [ ] Manager PKI provisioned.
- [ ] Manager secrets encryption key provisioned.
- [ ] BFF secret files provisioned.
- [ ] Backup encryption policy approved.
- [ ] External physical DB backup/restore plan approved.
- [ ] Images imported/pulled and verified.
- [ ] Compose render passes.
- [ ] ACME DNS-01 static preflight passes.
- [ ] VM2 DB healthy.
- [ ] Manager migrations pass.
- [ ] VM3 DNS data plane healthy.
- [ ] VM1 Manager/Console healthy.
- [ ] Agent/writer healthy if enabled.
- [ ] UDP/TCP DNS tests pass.
- [ ] Unknown-zone fail-closed behavior verified.
- [ ] Portable backup created and verified.
- [ ] Restore rehearsal recorded.
- [ ] Monitoring/alerts accepted.
- [ ] Rollback procedure understood.
- [ ] Reboot test passed.
- [ ] Cutover approved by DNS owner.
- [ ] Post-cutover verification passed.
- [ ] HexShield handoff values recorded.

## 32. Command Quick Reference

Repository state:

```bash
git -C /home/hexdns-manager/HexDNS status --short
git -C /home/hexdns-manager/HexDNS branch --show-current
git -C /home/hexdns-manager/HexDNS rev-parse HEAD
python3 /home/hexdns-manager/HexDNS/scripts/release/product_version.py
```

Start:

```bash
cd /home/hexdns-manager/HexDNS/deploy/onprem
./scripts/start-vm2-database.sh
./scripts/start-vm3-dns-data-plane.sh
./scripts/start-vm1-management.sh
./scripts/register-domain.sh <TEST_ZONE>.
```

Health:

```bash
cd /home/hexdns-manager/HexDNS/deploy/onprem
./scripts/health-check.sh --skip-trust
```

ACME DNS-01 preflight:

```bash
cd /home/hexdns-manager/HexDNS/deploy/onprem
./scripts/acme-dns01-preflight.sh --static-only --zone <TEST_ZONE>.
```

Stop without deleting data:

```bash
cd /home/hexdns-manager/HexDNS/deploy/onprem
./scripts/stop-all.sh
```

Restart VM1 without rebuild:

```bash
cd /home/hexdns-manager/HexDNS/deploy/onprem
./scripts/restart-vm1-management.sh --skip-build
```

DNS tests:

```bash
dig @<HEXDNS_DNS_IP> <TEST_ZONE>. SOA +time=2 +tries=1 +short
dig @<HEXDNS_DNS_IP> <TEST_ZONE>. SOA +tcp +time=2 +tries=1 +short
```
