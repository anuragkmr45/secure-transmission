# HexShield Lab Deployment Guide

Use this guide on an isolated development machine or VM. The base lab
uses local HTTP with login disabled. Keep the API bound to loopback.
[Compose files](../compose/) define the services and [helper scripts](scripts/)
run common lab tasks. See [deployment options](../README.md) before choosing
a profile. For production evaluation, use the [readiness runbook](../../docs/runbooks/PRODUCTION_QA_READINESS.md).

## What This Lab Starts

Default lab:

```text
FDE laptop or lab VM
  -> Docker Compose
  -> HexShield PostgreSQL
  -> HexShield API/dashboard
  -> HexShield worker
  -> optional local step-ca and HexDNS DNS-01 fixture
  -> optional xDS/SDS/Envoy gateway
  -> optional Prometheus/Grafana/OTel
```

Default local ports:

| Service | Local address | Purpose |
|---|---:|---|
| HexShield API/dashboard | `127.0.0.1:18080` | API and dashboard |
| PostgreSQL | `127.0.0.1:25432` from `.env.example` | Lab DB |
| HexDNS fixture, optional | `127.0.0.1:18081` | Lab-only DNS-01 fixture |
| xDS, optional gateway profile | `127.0.0.1:18083` | Gateway config delivery |
| SDS state, optional gateway profile | `127.0.0.1:18085` | Certificate/trust delivery state |
| Envoy gateway, optional | `127.0.0.1:19443` | HTTPS gateway |
| Probe, optional gateway profile | `127.0.0.1:18084` | Independent probe |
| Prometheus, optional | `127.0.0.1:19090` | Metrics |
| Alertmanager, optional | `127.0.0.1:19093` | Alerts |
| Grafana, optional | `127.0.0.1:13000` | Dashboards |
| OTel collector, optional | `127.0.0.1:13133`, `14318`, `18888` | Telemetry |

## Example two-machine lab

These addresses describe one private lab. Replace them with approved
endpoints for your network. The base lab needs no external HexDNS endpoint.

| Item | Value |
|---|---|
| HexDNS host IP | `172.22.128.114` |
| HexShield host IP | `172.22.128.118` |
| HexDNS Manager API | Use the approved HTTPS URL matching the Manager certificate. |
| HexDNS authoritative DNS | `172.22.128.114` |
| HexDNS frontend URL | Use the separately configured UI address. |
| HexShield gateway bind IP | `172.22.128.118` |
| HexShield gateway DNS target | `172.22.128.118` |

Review [the template](../../.env.example) before using a local `.env` file.
The LAN overlay can publish the gateway beyond loopback. Use a dedicated,
authorized test network for that profile.

## Easy Lab Scripts

The startup helpers select `docker compose` or `docker-compose` and load
the lab environment. The manual commands below use Docker Compose v2.
Only source a shell-compatible `.env` file that you have reviewed.
Rendered Compose files may contain credentials. Keep them private.

| Script | What it does |
|---|---|
| `deploy/lab/scripts/lab-config.sh` | Creates `.env` if missing and renders the Compose config without starting containers. |
| `deploy/lab/scripts/lab-up.sh` | Creates `.env` if missing, validates Compose, starts PostgreSQL, API, and worker, and waits for `/readyz`. |
| `deploy/lab/scripts/lab-gateway-up.sh` | Starts the two-machine HexDNS gateway overlay after checking token files exist. Use `--dns01-only` when only the DNS-01 token is available. |
| `deploy/lab/scripts/lab-smoke.sh` | Starts the base lab, runs the CP1 Compose smoke, then runs the HexDNS external gateway preflight. |
| `deploy/lab/scripts/lab-logs.sh` | Shows recent lab logs. |
| `deploy/lab/scripts/lab-down.sh` | Stops the lab while keeping volumes. Use `--delete-volumes` only for an approved lab reset. |

## Step 1. Prepare The OS

WHAT YOU ARE DOING: Prepare one Linux/macOS lab machine or one lab VM.

WHY: HexShield lab is Docker-first and uses Node scripts for smoke tests.

COMMAND:

```bash
docker --version
docker info >/dev/null
docker compose version
curl --version
node --version
npm --version
```

Confirm that the daemon check succeeds and Docker, Compose, curl, Node and npm print versions.

IF IT FAILS: Install Docker Engine or Docker Desktop and Node.js 20 or newer.

DO NOT CONTINUE UNTIL: Docker works and Node is version 20 or newer.

## Step 2. Go To The HexShield Repo

Run the commands from the HexShield repository root. From a subdirectory
of this checkout, verify the path with the following commands.

```bash
cd "$(git rev-parse --show-toplevel)"
test -f package.json && test -f deploy/compose/docker-compose.yml
```

## Step 3. Install Node Dependencies

WHAT YOU ARE DOING: Install npm dependencies.

WHY: Smoke scripts use Node packages from `package.json`.

COMMAND:

```bash
npm ci
```

EXPECTED RESULT: npm finishes successfully.

IF IT FAILS: Fix npm/network/cache issues before continuing.

DO NOT CONTINUE UNTIL: `node_modules` exists and `npm ci` succeeded.

## Step 4. Prepare Lab Environment File

WHAT YOU ARE DOING: Copy the environment example.

WHY: Compose reads local ports, lab profile, and HexDNS integration settings
from `.env`.

COMMAND:

```bash
test -f .env || cp .env.example .env
```

EXPECTED RESULT: `.env` exists in the HexShield repo root.

IF IT FAILS: Make sure `.env.example` exists.

DO NOT CONTINUE UNTIL: `.env` exists.

## Step 5. Edit `.env` For Local Lab

Review the paths, ports and network settings in `.env`. Set `HEXSHIELD_DB_SECRET`
to a private lab value through your local configuration process. Keep the file
owner-only and never share it. If the database already exists, keep its
configured credential. Ensure its connection settings match the port you chose.

Use these settings for the base lab. Later steps describe the optional profiles.

```text
HEXSHIELD_COMPOSE_DB_PORT=25432
HEXSHIELD_COMPOSE_API_PORT=18080
HEXSHIELD_DEPLOYMENT_PROFILE=lab
HEXDNS_APPLICATION_RECORDS_ENABLED=false
HEXSHIELD_CP2_ISSUANCE_ENABLED=false
```

The base Compose file sets its own lab authentication flags. Use the
local-auth overlay in Step 13 to require a login. If another service owns
port `18080`, choose a free `HEXSHIELD_COMPOSE_API_PORT` such as `19080`.
The direct Node development server has a separate `PORT` setting.

Prepare the owner-only probe and local admin files before starting the API.
The probe secret is mounted even when the gateway profile is inactive.

```bash
npm run cp3:prepare-dev-auth
```

## Step 6. Check For Port Conflicts

WHAT YOU ARE DOING: Make sure local lab ports are free.

WHY: Docker cannot bind ports already in use.

COMMAND:

```bash
ss -ltnup | grep -E ':(18080|19080|25432|18081|18083|18084|18085|19443|19090|19093|13000)\b' || true
```

EXPECTED RESULT: No output, or only services you intentionally plan to stop.

IF IT FAILS: Stop the conflicting service or change the matching port in `.env`.

DO NOT CONTINUE UNTIL: Required ports are free or intentionally changed.

## Step 7. Validate and start the base lab

WHAT YOU ARE DOING: Start the base HexShield lab with the helper script.

WHY: The script validates Compose, starts PostgreSQL, then starts the API and
worker in the right order.

COMMAND:

```bash
./deploy/lab/scripts/lab-config.sh
./deploy/lab/scripts/lab-up.sh
```

The helper checks `/readyz` when curl is installed and prints the dashboard URL.
Continue to Step 10 after success. Steps 8 and 9 are manual alternatives.

IF IT FAILS: Read the error, fix `.env`, then run:

```bash
./deploy/lab/scripts/lab-logs.sh
```

DO NOT CONTINUE UNTIL: `/readyz` passes.

## Step 8. Start Only The Database First

WHAT YOU ARE DOING: Optional manual fallback: start PostgreSQL.

WHY: Use this only when you are debugging the helper script.

COMMAND:

```bash
set -a
. ./.env
set +a
docker compose -f deploy/compose/docker-compose.yml up -d hexshield-db
```

EXPECTED RESULT: `hexshield-db` starts.

IF IT FAILS: Run:

```bash
set -a
. ./.env
set +a
docker compose -f deploy/compose/docker-compose.yml logs --tail=100 hexshield-db
```

DO NOT CONTINUE UNTIL: The DB is healthy.

## Step 9. Start The Base API And Worker Lab

WHAT YOU ARE DOING: Optional manual fallback: start HexShield API/dashboard and
worker.

WHY: Use this only when you are debugging the helper script.

COMMAND:

```bash
set -a
. ./.env
set +a
docker compose -f deploy/compose/docker-compose.yml up -d hexshield-api hexshield-worker
```

EXPECTED RESULT: API and worker containers start.

IF IT FAILS: Read API and worker logs.

DO NOT CONTINUE UNTIL: API is healthy.

## Step 10. Check API Readiness

WHAT YOU ARE DOING: Call the readiness endpoint.

WHY: It is the simplest human health check.

COMMAND:

```bash
set -a
. ./.env
set +a
curl -fsS http://127.0.0.1:${HEXSHIELD_COMPOSE_API_PORT:-18080}/readyz
```

EXPECTED RESULT: A successful HTTP response.

IF IT FAILS: Confirm the API port in `.env`, then check logs.

DO NOT CONTINUE UNTIL: `/readyz` works.

## Step 11. Open The Dashboard

WHAT YOU ARE DOING: Open the local dashboard.

WHY: This proves the FDE can use the UI.

URL:

```text
http://127.0.0.1:18080/dashboard
```

If you changed `HEXSHIELD_COMPOSE_API_PORT`, use that port instead.

EXPECTED RESULT: The HexShield dashboard page opens.

IF IT FAILS: Check API readiness and logs.

DO NOT CONTINUE UNTIL: The dashboard loads.

## Step 12. Run The Base Compose Smoke

WHAT YOU ARE DOING: Run the basic application registration smoke.

WHY: This proves the API, DB, worker, dashboard, idempotency, audit, and outbox
path are working.

COMMAND:

```bash
npm run cp1:compose-smoke
```

EXPECTED RESULT: JSON output contains `"ok": true`.

IF IT FAILS: Keep the JSON output and check container logs.

DO NOT CONTINUE UNTIL: The smoke passes.

## Step 13. Optional Local Auth Lab

Set `HEXSHIELD_LOCAL_ADMIN_EMAIL` in the lab environment. The
[local-auth overlay](../compose/docker-compose.local-auth.yml) enables local
admin login. The credential file bootstraps the initial account. Keep it private.

WHY: This is closer to a real operator workflow, but still lab-only.

COMMAND:

```bash
npm run cp3:prepare-dev-auth

set -a
. ./.env
set +a

docker compose \
  -f deploy/compose/docker-compose.yml \
  -f deploy/compose/docker-compose.local-auth.yml \
  up -d hexshield-api hexshield-worker
```

EXPECTED RESULT: API starts with local auth enabled.

IF IT FAILS: Check that the generated local admin password file exists and is
owner-only.

DO NOT CONTINUE UNTIL: Auth mode is understood and documented for the lab.

## Step 14. Optional PKI And DNS-01 Fixture Lab

WHAT YOU ARE DOING: Start local step-ca and the built-in HexDNS fixture.

This step uses the isolated DNS-01 fixture. Use the base API configuration for
the fixture smoke. The optional login overlay has a separate authentication flow.

```bash
set -a
. ./.env
set +a
npm run cp2:prepare-pki-dev
HEXSHIELD_CP2_ISSUANCE_ENABLED=true docker compose -f deploy/compose/docker-compose.yml --profile pki up -d
npm run cp2:compose-smoke
```

Look for `"ok": true`, a certificate with status `ISSUED` and no remaining
fixture records. If issuance fails, check the worker's issuance setting,
the CA and the fixture. Issuance alone leaves route activation unverified.

## Step 15. Optional Gateway Lab

Use the [CP3 gateway procedure](../../docs/runbooks/CONTROL_PLANE_CORE.md#cp3-gateway-bootstrap-path)
for the full gateway test. Its commands use a separate Compose project named
`hexshield-cp3`. Stop any lab currently using those ports first and run the
procedure from its PKI setup step. Certificates in a different project's
volumes are unavailable to this gateway.

The procedure issues the reference certificate, prepares backend and
management mTLS, starts the gateway services, copies the public CA root
and runs the aggregate smoke. Verify the independent probe and application
state before recording activation. Follow the same project's shutdown
instructions before returning to the base lab.

## Step 16. Optional Observability Lab

WHAT YOU ARE DOING: Start Prometheus, Alertmanager, Grafana, and OTel collector.

WHY: This proves lab monitoring components can run.

COMMAND:

```bash
set -a
. ./.env
set +a

docker compose -f deploy/compose/docker-compose.yml --profile observability up -d
npm run cp6:prometheus-runtime-smoke
npm run cp6:grafana-alerts-smoke
npm run cp6:otel-runtime-smoke
```

EXPECTED RESULT: Smokes pass.

IF IT FAILS: Check observability logs.

DO NOT CONTINUE UNTIL: Observability evidence passes or is marked skipped.

## Step 17. Optional HexDNS Integration Lab

WHAT YOU ARE DOING: Connect HexShield to a running HexDNS lab.

WHY: This proves HexShield can use HexDNS integration paths in a lab.

Use this only after HexDNS lab is running and the scoped token files exist.
Do not paste token contents into `.env`.

Review these example settings for the two-machine lab. Set
`HEXSHIELD_CP2_ISSUANCE_ENABLED=true` for lab issuance. In full mode, enable
`HEXDNS_APPLICATION_RECORDS_ENABLED` and supply separate owner-only file
references via `HEXDNS_DNS01_TOKEN_FILE_ON_HOST` and
`HEXDNS_APPLICATION_RECORD_TOKEN_FILE_ON_HOST`. For `--dns01-only` keep
application records disabled and provide application DNS separately.

```text
HEXSHIELD_HEXDNS_DNS01_MANAGER_URL=https://manager.hexshield.test
HEXSHIELD_HEXDNS_APPLICATION_RECORDS_MANAGER_URL=https://manager.hexshield.test
HEXSHIELD_HEXDNS_DNS01_ALLOW_HTTP=false
HEXSHIELD_HEXDNS_APPLICATION_RECORDS_ALLOW_HTTP=false
HEXSHIELD_HEXDNS_AUTHORITATIVE_DNS=172.22.128.114
HEXSHIELD_GATEWAY_DNS_TARGET_GATEWAY_A_TARGET=172.22.128.118
HEXSHIELD_GATEWAY_BIND_ADDRESS=172.22.128.118
```

Replace the example hostname with the approved Manager endpoint. Check
hostname validation, CA trust and any required client identity before sending
credentials. For a private CA, review the read-only CA mount and container
paths in the [full overlay](../compose/docker-compose.hexdns-host-secrets-lab.yml)
or [DNS-01 overlay](../compose/docker-compose.hexdns-dns01-host-secret-lab.yml).
The external gateway configuration requires a Compose implementation
that supports `!override`. The gateway helper starts the gateway profile only.
It expects the required CA and gateway material to be prepared in the same lab.

For a separate same-host, isolated Docker lab with disposable credentials,
review the following example network settings in `.env`. The internal HTTP
service name is specific to that test network.

```text
HEXSHIELD_HEXDNS_DOCKER_NETWORK_LAB=true
HEXSHIELD_HEXDNS_PREFLIGHT_RUNTIME_NETWORK=lab_lab
HEXSHIELD_HEXDNS_DNS01_MANAGER_URL=http://manager-api:8080
HEXSHIELD_HEXDNS_FRONTEND_URL=http://host.docker.internal:5173
HEXSHIELD_COMPOSE_API_PORT=19080
HEXSHIELD_HEXDNS_LAB_NETWORK=lab_lab
```

Before starting the gateway, run:

```bash
npm run qa:hexdns:external-gateway-preflight
```

For the two-machine lab, start with only the DNS-01 token:

```bash
./deploy/lab/scripts/lab-gateway-up.sh --dns01-only
```

For the two-machine lab, start with DNS-01 and application-record tokens:

```bash
./deploy/lab/scripts/lab-gateway-up.sh
```

For a same-host Docker-network lab, add the Docker-network overlay:

```bash
set -a
. ./.env
set +a

docker compose \
  -f deploy/compose/docker-compose.yml \
  -f deploy/compose/docker-compose.hexdns-external-gateway-lab.yml \
  -f deploy/compose/docker-compose.hexdns-dns01-host-secret-lab.yml \
  -f deploy/compose/docker-compose.hexdns-docker-network-lab.yml \
  -f deploy/compose/docker-compose.gateway-lan-lab.yml \
  --profile gateway up -d
```

EXPECTED RESULT: HexShield starts while using HexDNS Manager API and HexDNS
authoritative DNS in the lab.

IF IT FAILS: Check token file paths, token permissions, HexDNS Manager URL, and
HexDNS DNS reachability.

DO NOT CONTINUE UNTIL: The preflight passes and token files are mounted as
Docker secrets.

## Step 18. View Logs

WHAT YOU ARE DOING: Read recent logs.

WHY: Logs identify the failing service.

COMMAND:

```bash
./deploy/lab/scripts/lab-logs.sh
```

EXPECTED RESULT: Recent logs print.

IF IT FAILS: Check Docker Compose project state.

## Step 19. Stop The Lab

WHAT YOU ARE DOING: Stop containers while keeping volumes.

WHY: This frees local ports without deleting lab DB data.

COMMAND:

```bash
./deploy/lab/scripts/lab-down.sh
```

EXPECTED RESULT: Containers stop.

IF IT FAILS: Check Docker status.

DO NOT CONTINUE UNTIL: Containers are stopped.

## Step 20. Reset The Lab Only If Approved

WHAT YOU ARE DOING: Delete lab containers and named volumes.

WHY: This removes lab DB and PKI state.

COMMAND:

```bash
./deploy/lab/scripts/lab-down.sh --delete-volumes
```

EXPECTED RESULT: Containers and volumes are removed.

IF IT FAILS: Stop and ask for help.

DO NOT CONTINUE UNTIL: You are sure deleting lab data is acceptable.

## Quick Command List

After reviewing `.env` for the base lab and installing dependencies, use the
following commands from the repository root. They assume the default API
port. Adjust the port and export `HEXSHIELD_COMPOSE_API_PORT` if needed.

```bash
npm run cp3:prepare-dev-auth
./deploy/lab/scripts/lab-up.sh
curl -fsS "http://127.0.0.1:${HEXSHIELD_COMPOSE_API_PORT:-18080}/readyz"
npm run cp1:compose-smoke
```

Stop the base lab with `./deploy/lab/scripts/lab-down.sh` after completing your
checks. External HexDNS and gateway tests require their own prerequisites.

## Lab Completion Checklist

- [ ] Docker works.
- [ ] Node.js 20 or newer works.
- [ ] npm dependencies installed.
- [ ] `.env` exists and contains lab-only values.
- [ ] Ports are free or changed.
- [ ] Compose config renders.
- [ ] Database starts and is healthy.
- [ ] API starts and `/readyz` passes.
- [ ] Dashboard opens.
- [ ] `npm run cp1:compose-smoke` passes.
- [ ] Optional local-auth lab passes or is skipped.
- [ ] Optional PKI fixture lab passes or is skipped.
- [ ] Optional gateway lab passes or is skipped.
- [ ] Optional observability lab passes or is skipped.
- [ ] Optional HexDNS integration lab passes or is skipped.
