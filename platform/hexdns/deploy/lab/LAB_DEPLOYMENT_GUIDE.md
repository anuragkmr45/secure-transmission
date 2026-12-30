# HexDNS Lab Deployment Guide

This guide is for a local or VM-based lab. It is not a production deployment.
Use it to prove that HexDNS Manager, PostgreSQL, PowerDNS, Unbound, dnsdist,
Agent paths, backup smokes, and optional HA smokes work in a safe test setup.

## What This Lab Starts

Default lab:

```text
FDE laptop or lab VM
  -> Docker Compose
  -> Manager PostgreSQL
  -> PowerDNS PostgreSQL
  -> PowerDNS Authoritative
  -> Unbound resolver
  -> dnsdist DNS front door
  -> optional Manager API
  -> optional Agent/security/backup/HA smokes
```

Default local ports:

| Service | Local address | Purpose |
|---|---:|---|
| Manager API | `127.0.0.1:18080` | HexDNS API |
| Manager PostgreSQL | `127.0.0.1:15432` | Manager DB |
| PowerDNS PostgreSQL | `127.0.0.1:15433` | DNS DB |
| PowerDNS DNS | `127.0.0.1:5300` | Direct authoritative DNS |
| PowerDNS API | `127.0.0.1:8081` | Lab provider API |
| Unbound DNS | `127.0.0.1:5301` | Resolver path |
| dnsdist DNS | `127.0.0.1:5302` | Main lab DNS front door |
| dnsdist admin | `127.0.0.1:8083` | dnsdist admin/metrics |
| Prometheus, optional | `127.0.0.1:19090` | Observability profile |
| Grafana, optional | `127.0.0.1:13000` | Observability profile |

## Current Two-Machine Lab Values

Use these values for the current lab:

| Item | Value |
|---|---|
| HexDNS host IP | `172.22.128.114` |
| HexShield host IP | `172.22.128.118` |
| HexDNS Manager API | `http://172.22.128.114:18080` |
| HexDNS LAN DNS | `172.22.128.114:53` |
| HexDNS Console/BFF dev origin | `http://172.22.128.114:5174` |
| HexShield gateway target | `172.22.128.118` |

The current lab env files have been updated for these values:

- `deploy/lab/.env`
- `deploy/lab/.env.example`
- `hexdns-console/.env`

## Easy Lab Scripts

Use these scripts for the two-machine LAN lab. They automatically choose
`docker compose` or `docker-compose`, load `deploy/lab/.env` themselves, and do
not pass `--env-file` to Docker. This avoids the common `unknown flag:
--env-file` problem on hosts with an older Docker CLI.

| Script | What it does |
|---|---|
| `deploy/lab/scripts/lab-lan-config.sh` | Creates `deploy/lab/.env` if missing and renders the LAN Compose config without starting containers. |
| `deploy/lab/scripts/lab-lan-up.sh` | Creates `deploy/lab/.env` if missing, validates Compose, starts HexDNS Manager and DNS on `172.22.128.114`, and waits for `/readyz`. |
| `deploy/lab/scripts/lab-lan-smoke.sh` | Starts the LAN lab, checks Manager readiness, runs a DNS probe if `dig` exists, then runs `make lab-dns-smoke`. |
| `deploy/lab/scripts/lab-lan-logs.sh` | Shows recent LAN lab logs. |
| `deploy/lab/scripts/lab-lan-down.sh` | Stops the LAN lab while keeping volumes. Use `--delete-volumes` only for an approved lab reset. |

## Step 1. Prepare The OS

WHAT YOU ARE DOING: Prepare one Linux/macOS lab machine or one lab VM.

WHY: The lab is Docker-first and uses local tools for checks.

COMMAND:

```bash
docker --version
docker compose version
python3 --version
curl --version
dig -v
```

EXPECTED RESULT: All commands print a version.

IF IT FAILS: Install Docker Engine or Docker Desktop, Docker Compose v2,
Python 3, curl, and `dig` from `dnsutils` or `bind-utils`.

DO NOT CONTINUE UNTIL: Docker runs and `dig`, `curl`, and `python3` exist.

## Step 2. Go To The HexDNS Repo

WHAT YOU ARE DOING: Work from the HexDNS repository root.

WHY: The Makefile commands expect this directory.

COMMAND:

```bash
cd /home/hexdns-manager/HexDNS
```

EXPECTED RESULT: You are in the HexDNS repo.

IF IT FAILS: Check that the repository exists at that path.

DO NOT CONTINUE UNTIL: `pwd` prints `/home/hexdns-manager/HexDNS`.

## Step 3. Prepare Lab Environment File

WHAT YOU ARE DOING: Copy the lab environment example.

WHY: Compose reads local port and image settings from this file.

COMMAND:

```bash
test -f deploy/lab/.env || cp deploy/lab/.env.example deploy/lab/.env
```

EXPECTED RESULT: `deploy/lab/.env` exists.

IF IT FAILS: Make sure `deploy/lab/.env.example` exists.

DO NOT CONTINUE UNTIL: The file exists and contains only lab-safe values.

## Step 4. Check For Port Conflicts

WHAT YOU ARE DOING: Make sure common lab ports are free.

WHY: Docker cannot start if another service already owns a port.

COMMAND:

```bash
ss -ltnup | grep -E ':(18080|15432|15433|5300|5301|5302|8081|8083)\b' || true
```

EXPECTED RESULT: No output, or only services you intentionally plan to stop.

IF IT FAILS: Stop the conflicting local service or change the matching port in
`deploy/lab/.env`.

DO NOT CONTINUE UNTIL: Lab ports are free or intentionally changed.

## Step 5. Render The Compose File

WHAT YOU ARE DOING: Ask Docker Compose to parse the lab config.

WHY: This catches typos before anything starts.

COMMAND:

```bash
./deploy/lab/scripts/lab-lan-config.sh
```

EXPECTED RESULT: The command exits successfully.

IF IT FAILS: Read the error, fix `deploy/lab/.env`, and run it again.

DO NOT CONTINUE UNTIL: Compose config renders successfully.

## Step 6. Start The Base Lab

WHAT YOU ARE DOING: Start the default DNS data plane.

WHY: This starts PostgreSQL, PowerDNS, Unbound, and dnsdist.

COMMAND:

```bash
make lab-up
```

EXPECTED RESULT: Docker containers start in the background.

IF IT FAILS: Run `make lab-logs` and fix the first failing service.

DO NOT CONTINUE UNTIL: `docker compose -f deploy/lab/docker-compose.yml ps`
shows the base services running.

## Step 6A. Start The LAN Lab For HexShield Access

WHAT YOU ARE DOING: Start HexDNS with the LAN overlay.

WHY: HexShield is on another machine, so it must reach HexDNS Manager and DNS
through `172.22.128.114`.

COMMAND:

```bash
./deploy/lab/scripts/lab-lan-up.sh
```

EXPECTED RESULT: Manager API listens on `172.22.128.114:18080` and DNS listens
on `172.22.128.114:53`.

IF IT FAILS: Check that `172.22.128.114` is actually assigned to this machine
and that ports `53` and `18080` are free. Then run:

```bash
./deploy/lab/scripts/lab-lan-logs.sh
```

DO NOT CONTINUE UNTIL: HexShield can reach `http://172.22.128.114:18080/readyz`.

## Step 7. Run The Main DNS Smoke Test

WHAT YOU ARE DOING: Verify the normal lab DNS path.

WHY: This proves Manager-published DNS records resolve through dnsdist.

COMMAND:

```bash
make lab-dns-smoke
```

EXPECTED RESULT: The smoke test passes.

IF IT FAILS: Check `make lab-logs`. If an old lab volume has stale data, stop
and decide whether a lab reset is acceptable.

DO NOT CONTINUE UNTIL: `make lab-dns-smoke` passes.

## Step 8. Manually Check DNS

WHAT YOU ARE DOING: Query the lab DNS front door.

WHY: This gives a simple human check outside the smoke script.

COMMAND:

```bash
dig @127.0.0.1 -p 5302 repo.corp.internal. A +short
dig @127.0.0.1 -p 5302 repo.corp.internal. A +tcp +short
dig @127.0.0.1 -p 5302 example.com A
```

EXPECTED RESULT: The lab record answers over UDP and TCP. `example.com` is
refused or blocked in strict lab mode.

IF IT FAILS: Run `make lab-dns-smoke` and `make lab-logs`.

DO NOT CONTINUE UNTIL: UDP, TCP, and refusal behavior match expectations.

## Step 9. Run Workflow Smoke

WHAT YOU ARE DOING: Test the governed DNS write path.

WHY: HexDNS should write DNS through Manager/workflow/provider logic, not by
manual database or zone-file edits.

COMMAND:

```bash
make lab-workflow-smoke
make lab-rollback-smoke
```

EXPECTED RESULT: A test change is created, approved, executed, verified, then
rolled back.

IF IT FAILS: Keep logs and do not manually edit PowerDNS tables.

DO NOT CONTINUE UNTIL: Both workflow smoke tests pass.

## Step 10. Run Agent Smoke

WHAT YOU ARE DOING: Verify Agent enrollment and desired-state polling.

WHY: This proves the Agent path without touching production DNS.

COMMAND:

```bash
make lab-agent-smoke
```

EXPECTED RESULT: Agent enrollment, polling, render, apply reporting, and
heartbeat checks pass.

IF IT FAILS: Run `make lab-logs` and inspect Manager/Agent errors.

DO NOT CONTINUE UNTIL: Agent smoke passes.

## Step 11. Run Secure Agent Smoke

WHAT YOU ARE DOING: Verify lab certificate and signed desired-state behavior.

WHY: This proves dev-local CA and desired-state signature checks in lab.

COMMAND:

```bash
make lab-agent-secure-smoke
```

EXPECTED RESULT: CSR signing, certificate info, renewal, signed desired-state,
and health-gated promotion pass.

IF IT FAILS: Treat it as lab evidence failure. Do not reuse generated lab keys
for production.

DO NOT CONTINUE UNTIL: Secure Agent smoke passes or the failure is documented.

## Step 12. Run Service Health Smoke

WHAT YOU ARE DOING: Check config validation and DNS health gates.

WHY: This proves staged config validation and DNS probes.

COMMAND:

```bash
make lab-service-health-smoke
```

EXPECTED RESULT: Validation, DNS probes, and health gate pass.

IF IT FAILS: Check whether DNS records are missing or services are unhealthy.

DO NOT CONTINUE UNTIL: Service health smoke passes.

## Step 13. Run Backup And Restore-Plan Smokes

WHAT YOU ARE DOING: Prove backup creation and restore planning.

WHY: The lab should show that backup artifacts can be created and verified.

COMMAND:

```bash
make backup-smoke
make restore-plan-smoke
make support-bundle-smoke
```

EXPECTED RESULT: Backup, restore plan, and support bundle smokes pass.

IF IT FAILS: Do not call the lab backup path healthy. Keep logs.

DO NOT CONTINUE UNTIL: All three commands pass.

## Step 14. Optional HA Lab

WHAT YOU ARE DOING: Start and test the optional HA profile.

WHY: This proves the local HA DNS simulation, not production HA.

COMMAND:

```bash
make lab-ha-smoke
make lab-zone-replication-smoke
make lab-failover-smoke
```

EXPECTED RESULT: Site A/Site B dnsdist paths, primary/secondary DNS, and
failover checks pass.

IF IT FAILS: Collect logs and do not claim HA lab evidence.

DO NOT CONTINUE UNTIL: Optional HA evidence is either passed or marked skipped.

## Step 15. Optional Observability Lab

WHAT YOU ARE DOING: Run observability API smokes.

WHY: This proves Manager metrics and operations endpoints.

COMMAND:

```bash
make metrics-smoke
make observability-smoke
make acceptance-smoke
```

EXPECTED RESULT: Metrics, diagnostics, alerts, and acceptance APIs pass.

IF IT FAILS: Check Manager logs.

DO NOT CONTINUE UNTIL: Observability evidence is passed or marked skipped.

## Step 16. View Logs

WHAT YOU ARE DOING: Read recent lab logs.

WHY: Logs explain failures better than Compose status alone.

COMMAND:

```bash
./deploy/lab/scripts/lab-lan-logs.sh
```

EXPECTED RESULT: Recent logs print for the lab containers.

IF IT FAILS: Use raw Compose logs:

```bash
docker compose -f deploy/lab/docker-compose.yml logs --tail=200
```

## Step 17. Stop The Lab

WHAT YOU ARE DOING: Stop running containers.

WHY: This frees local ports while keeping named volumes.

COMMAND:

```bash
./deploy/lab/scripts/lab-lan-down.sh
```

EXPECTED RESULT: Lab containers stop.

IF IT FAILS: Run:

```bash
docker compose -f deploy/lab/docker-compose.yml --profile manager --profile agent --profile ha --profile observability down
```

DO NOT CONTINUE UNTIL: Containers are stopped.

## Step 18. Reset The Lab Only If Approved

WHAT YOU ARE DOING: Delete lab state.

WHY: This removes named volumes and old lab data.

COMMAND:

```bash
./deploy/lab/scripts/lab-lan-down.sh --delete-volumes
```

EXPECTED RESULT: Containers and lab volumes are removed.

IF IT FAILS: Stop and ask for help.

DO NOT CONTINUE UNTIL: You are sure deleting lab data is acceptable.

## Quick Command List

```bash
cd /home/hexdns-manager/HexDNS
test -f deploy/lab/.env || cp deploy/lab/.env.example deploy/lab/.env
./deploy/lab/scripts/lab-lan-config.sh
./deploy/lab/scripts/lab-lan-up.sh
make lab-dns-smoke
make lab-workflow-smoke
make lab-rollback-smoke
make lab-agent-smoke
make lab-agent-secure-smoke
make lab-service-health-smoke
make backup-smoke
make restore-plan-smoke
make support-bundle-smoke
./deploy/lab/scripts/lab-lan-logs.sh
./deploy/lab/scripts/lab-lan-down.sh
```

## Lab Completion Checklist

- [ ] Docker works.
- [ ] `python3`, `curl`, and `dig` are installed.
- [ ] `deploy/lab/.env` exists.
- [ ] Compose config renders.
- [ ] Base lab starts.
- [ ] `make lab-dns-smoke` passes.
- [ ] UDP DNS check passes.
- [ ] TCP DNS check passes.
- [ ] External-name refusal check passes.
- [ ] Workflow smoke passes.
- [ ] Rollback smoke passes.
- [ ] Agent smoke passes.
- [ ] Secure Agent smoke passes or is documented as skipped.
- [ ] Service health smoke passes.
- [ ] Backup smoke passes.
- [ ] Restore-plan smoke passes.
- [ ] Support bundle smoke passes.
- [ ] Optional HA smokes pass or are skipped.
- [ ] Optional observability smokes pass or are skipped.
