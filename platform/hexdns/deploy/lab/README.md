# HexDNS Airgap Lab

This lab proves the Slice 4 DNS data-plane path:

```text
client -> dnsdist -> Unbound -> PowerDNS Authoritative -> PostgreSQL
Manager API -> PowerDNS HTTP API for explicit provider plan/apply actions
Manager API -> change workflow -> PowerDNS HTTP API for approved workflow execution
Agent -> Manager API for enrollment, desired-state polling, heartbeat, and config apply reporting
Manager API -> local tar.gz backup/support artifacts for Slice 10 smoke validation
Manager API -> local metrics/diagnostics/alerts/acceptance APIs for Slice 12 smoke validation
```

The lab is for developer validation only. It is not a production topology, installer, HA design, or hardened deployment.

## What Works

- PowerDNS Authoritative uses the PostgreSQL gpgsql backend.
- The default PowerDNS PostgreSQL init creates schema only; it does not seed hidden provider-only zones.
- Manager/UI is the default lab source of truth: create a zone in Manager, then publish it to PowerDNS through the DNS apply workflow.
- Unbound forwards configured internal lab zones to PowerDNS and refuses unknown public names in strict air-gap mode.
- dnsdist forwards client-facing DNS queries to Unbound.
- UDP and TCP DNS queries work through dnsdist.
- The Manager API can use `HEXDNS_DNS_PROVIDER=powerdns` to health-check, list/export zones, and explicitly apply record-set changes through `/api/v1/dns/apply`.
- The Manager API lab profile enables `HEXDNS_ALLOW_DIRECT_DNS_APPLY=true` explicitly and uses local bootstrap/login human-session auth during smoke testing.
- The Manager API lab profile enables `HEXDNS_ENABLE_WORKFLOW_DNS_EXECUTION=true` explicitly so `make lab-workflow-smoke` can execute an approved workflow request.
- The Manager API lab profile enables `HEXDNS_ENABLE_WORKFLOW_ROLLBACK=true` explicitly so `make lab-rollback-smoke` can prove record rollback execution.
- Workflow execution creates a change request, submits it, approves it with a distinct lab approver principal, executes record changes through the DNS provider interface, updates Manager desired state after provider success, and verifies answers through dnsdist.
- Workflow rollback deletes/restores supported record changes through the DNS provider interface and updates Manager desired state after provider rollback success.
- Node enrollment tokens, dev bearer node credentials, desired-state polling, staged config rendering, guarded file promotion, heartbeat, preflight, service-health, and config-apply reporting are proven by `make lab-agent-smoke`.
- The lab agent smoke uses a temporary state directory and explicitly enables agent file promotion for that temp directory only.
- `make lab-agent-secure-smoke` is the supported optional Slice 9/B0013 path for dev-local CA CSR signing, agent-local private key generation, pinned desired-state trust, expiry/node-scope checks, health-gated file promotion, `cert-info`, and `cert-renew`. The current-worktree lab run passed against migration-complete PostgreSQL and verified enrollment, signed desired-state retrieval, promotion/health reporting, and renewal. It remains lab evidence, not production mTLS proof.
- The secure-agent smoke uses `auto` against the HTTP-only internal lab Manager, so its bearer node credential remains the operational authentication path. Even when the smoke runs, it is certificate-lifecycle evidence, not TLS/mTLS handshake or production-enforcement evidence.
- Slice 10 backup/support foundations are proven by `make backup-smoke`, `make restore-plan-smoke`, and `make support-bundle-smoke`.
- Backup artifacts and support bundles are written inside the Manager container under `/tmp/hexdns-backups` and `/tmp/hexdns-support` in the lab profile.
- Restore planning works in the lab, but restore execution remains disabled by default and is intentionally blocked unless `HEXDNS_ENABLE_RESTORE=true`.
- `make airgap-bundle-smoke` builds a dev offline artifact bundle with binaries, migrations, OpenAPI, docs, lab configs, scripts, image list, placeholder SBOM/licenses, and checksum verification. It is not a production installer.
- Slice 12 observability foundations are proven by `make metrics-smoke`, `make observability-smoke`, `make acceptance-smoke`, `make installer-acceptance-smoke`, and `make log-redaction-smoke`.
- Observability smoke covers Manager `/metrics`, protected ops status/diagnostics/metrics-summary/active-alert APIs, acceptance-run persistence, and agent redaction behavior. It does not start Prometheus or Grafana.
- Slice 13 service-health foundations are proven by `make lab-service-health-smoke`: staged config validation, reload-skipped default behavior, UDP/TCP DNS probes through dnsdist, external-name refusal, health-gate pass, and Manager-recorded validation/probe status.
- Ordinary Manager zone/record CRUD still changes desired state only; it does not automatically mutate PowerDNS.

## Commands

From the repository root:

```bash
make lab-up
make lab-dns-smoke
make lab-workflow-smoke
make lab-rollback-smoke
make lab-agent-smoke
make lab-agent-secure-smoke
make lab-service-health-smoke
make backup-smoke
make restore-plan-smoke
make support-bundle-smoke
make airgap-bundle-smoke
make offline-bundle
make verify-offline-bundle
make offline-bundle-tamper-smoke
make installer-preflight-smoke
make installer-dry-run-smoke
make lab-dr-drill
make metrics-smoke
make observability-smoke
make acceptance-smoke
make installer-acceptance-smoke
make log-redaction-smoke
make lab-logs
make lab-down
```

`make lab-dns-smoke` checks:

- running lab containers
- Manager-first zone creation for the configured test zone, defaulting to `corp.internal.`
- Manager DNS apply publishing of the zone into PowerDNS
- Manager DNS apply publishing of baseline `repo` and `git` A records
- direct PowerDNS SOA and A answers after Manager publication
- Unbound stub answers after Manager publication
- dnsdist UDP answers after Manager publication
- dnsdist TCP answers after Manager publication
- `example.com` is refused instead of publicly resolved
- Manager API PowerDNS provider health/list/export
- Manager provider apply creates a disposable A record, resolves it through dnsdist, and deletes it from PowerDNS
- Manager auth bootstrap creates the first lab Platform Admin if needed, logs in, creates a scoped API token, and uses that token for protected smoke calls

The smoke test requires local `dig`, `curl`, `python3`, and Docker Compose.
If PowerDNS already contains the test zone but Manager does not, the smoke test fails closed and asks for lab reset or import/reconciliation instead of silently accepting provider-only state.
`deploy/lab/postgres/pdns-demo-seed.sql` keeps the old `corp.internal.` demo data as an explicit opt-in fixture; it is not mounted by default.

`make lab-workflow-smoke` checks:

- running lab containers
- Manager migrations and profiled Manager API startup
- local bootstrap/login and scoped API token creation
- change request create, submit, approve, and execute
- workflow execution through the PowerDNS provider interface
- resolution of `slice6-workflow-<timestamp>.corp.internal. A 10.20.4.100` through dnsdist
- `example.com` remains refused/blocked

The workflow smoke uses the API token as requester and seeds a separate lab-only approver user/token directly in the local Manager PostgreSQL database. This is necessary because Slice 7 blocks API-token owner self-approval. The lab-only token is not printed and is not a production bootstrap pattern.

`make lab-rollback-smoke` checks:

- running lab containers
- Manager migrations and profiled Manager API startup
- local bootstrap/login and scoped API token creation
- separate lab-only approver token creation
- change request create, submit, approve, and execute for `slice7-rollback-<timestamp>.corp.internal. A 10.20.4.101`
- rollback endpoint execution with `HEXDNS_ENABLE_WORKFLOW_ROLLBACK=true`
- direct PowerDNS authoritative deletion proof after rollback
- dnsdist deletion proof when resolver cache permits
- `example.com` remains refused/blocked

The smoke test uses these optional environment variables for the lab-only admin identity:

```bash
HEXDNS_LAB_ADMIN_USERNAME=lab-admin
HEXDNS_LAB_ADMIN_PASSWORD=<set locally if reusing an existing lab DB volume>
```

If an existing lab volume already contains a different bootstrap password, set `HEXDNS_LAB_ADMIN_PASSWORD` before running `make lab-dns-smoke`.

`make lab-agent-smoke` checks:

- running lab containers
- Manager migrations and profiled Manager API startup
- bootstrap/login
- one-time node enrollment token creation
- agent enrollment through `hexdns-agent enroll`
- failed token reuse
- Manager desired-state creation for the enrolled node
- `hexdns-agent preflight` reporting when a node credential exists
- `hexdns-agent poll-once` fetching desired state and rendering PowerDNS/Unbound/dnsdist configs
- config promotion into a temporary dev state directory with `allowApply: true`
- config apply result and heartbeat visible through Manager node health APIs

The agent smoke does not reload PowerDNS, Unbound, or dnsdist services. Real service reload remains disabled by default.

`make lab-agent-secure-smoke` checks:

- running lab containers
- Manager migrations and profiled Manager API startup with explicit `HEXDNS_PKI_MODE=dev-local-ca`
- explicit `HEXDNS_PKI_DEV_AUTO_CREATE=true`
- explicit `HEXDNS_DESIRED_STATE_SIGNING_ENABLED=true`
- explicit `HEXDNS_DESIRED_STATE_SIGNING_DEV_AUTO_CREATE=true`
- bootstrap/login
- one-time node enrollment token creation
- agent-local private key and CSR generation
- Manager CSR signing and CA certificate return
- agent certificate/key/CA storage under the temporary state directory
- signed desired-state creation by Manager
- agent fail-closed signature verification before render/apply
- health-gated config promotion with service reload skipped
- `hexdns-agent cert-info`
- `hexdns-agent cert-renew`
- node health showing verified signature, passed health gate, skipped service reload, and certificate metadata

The secure smoke stores dev CA and signing keys inside the temporary Manager container filesystem. These keys are lab-only and are not a production key-custody design.

`make lab-service-health-smoke` checks:

- running lab containers
- Manager migrations and profiled Manager API startup with signed desired state
- agent enrollment with a local key/CSR
- staged config validation before promotion
- service reload skipped because reload is disabled by default
- DNS probes for `repo.corp.internal.` over UDP and TCP through dnsdist
- DNS probe that expects `example.com` to be REFUSED
- health gate pass only after validation and probes pass
- Manager node health records `validationStatus=passed`, `dnsProbeStatus=passed`, and `healthGateStatus=passed`

`make backup-smoke` checks:

- running lab containers
- Manager migrations and profiled Manager API startup
- bootstrap/login
- backup creation with idempotency key
- backup checksum verification
- backup manifest retrieval
- backup archive existence in the Manager container
- a basic forbidden-marker scan for obvious secret strings

`make restore-plan-smoke` checks:

- backup creation
- restore plan generation from the backup manifest
- planned verification/restore steps
- `HEXDNS_ENABLE_RESTORE=false` blocks restore execution by default

`make support-bundle-smoke` checks:

- sanitized support bundle creation
- support bundle manifest retrieval
- archive existence in the Manager container
- a basic forbidden-marker scan for obvious secret strings

`make airgap-bundle-smoke` checks:

- Manager and Agent binary builds through Docker
- dev offline bundle layout creation under `.hexdns-airgap-bundles/`
- checksum manifest generation
- checksum manifest verification

`make offline-bundle` creates the Slice 11 production-style offline bundle foundation under `.hexdns-airgap-bundles/`. `make verify-offline-bundle` verifies manifest/schema/checksums and scans for known forbidden secret markers. `make offline-bundle-tamper-smoke` proves verification fails after modifying a generated artifact.

`make installer-preflight-smoke` and `make installer-dry-run-smoke` run the generated installer foundation in dry-run mode only. No production paths are modified.

`make lab-dr-drill` runs a lab-safe disaster recovery drill: backup creation, backup verification, restore planning, and confirmation that restore execution remains disabled by default. It does not destructively restore the active lab.

`make lab-ha-smoke`, `make lab-zone-replication-smoke`, and `make lab-failover-smoke` use the optional HA Compose profile. They do not change the default lab path. The HA smokes prove Site A and Site B dnsdist paths, seeded primary/two-secondary SOA consistency, resolver backend failover including secondary-2 service when primary and secondary-1 are unavailable, and continued external-name refusal.

`make metrics-smoke`, `make observability-smoke`, and `make acceptance-smoke` run the same lab observability flow:

- Manager migrations and profiled Manager API startup
- bootstrap/login and scoped API token creation
- `/metrics` Prometheus text scrape
- protected ops status, diagnostics, metrics-summary, and active-alert APIs
- acceptance run creation and retrieval

`make installer-acceptance-smoke` runs the offline installer acceptance script in dry-run mode against the latest generated bundle. `make log-redaction-smoke` exercises agent diagnostics and redacted config output without contacting external services.

## Exposed Host Ports

Host DNS/API ports are bound to `127.0.0.1` to avoid exposing the developer lab on the LAN:

- `127.0.0.1:5300`: PowerDNS Authoritative DNS.
- `127.0.0.1:5301`: Unbound DNS.
- `127.0.0.1:5302`: dnsdist DNS.
- `127.0.0.1:8081`: PowerDNS HTTP API.
- `127.0.0.1:8083`: dnsdist webserver placeholder.
- `127.0.0.1:18080`: Manager API when the smoke test starts the profiled Manager service.

Optional HA profile ports:

- `127.0.0.1:1153`: Site A dnsdist DNS.
- `127.0.0.1:1154`: Site A Unbound DNS.
- `127.0.0.1:1155`: HA primary PowerDNS Authoritative DNS.
- `127.0.0.1:1181`: HA primary PowerDNS API.
- `127.0.0.1:1253`: Site B dnsdist DNS.
- `127.0.0.1:1254`: Site B Unbound DNS.
- `127.0.0.1:1255`: HA secondary PowerDNS Authoritative DNS.
- `127.0.0.1:1355`: HA secondary-2 PowerDNS Authoritative DNS.
- HA secondary transfer control is container-local only; no secondary
  PowerDNS API port is exposed on the host.

Database ports remain high developer ports:

- `15432`: Manager PostgreSQL.
- `15433`: PowerDNS PostgreSQL.

## Local Env Configuration

Lab Compose variables are documented in `deploy/lab/.env.example`. Copy it to a
local ignored file before changing machine-specific IPs, ports, lab-only
passwords, image names, allow-lists, or the PowerDNS API key:

```bash
cp deploy/lab/.env.example deploy/lab/.env
```

Use the helper script when starting a LAN lab. It loads `deploy/lab/.env`
itself and works with either `docker compose` or `docker-compose`:

```bash
./deploy/lab/scripts/lab-lan-config.sh
./deploy/lab/scripts/lab-lan-up.sh
```

Do not commit `deploy/lab/.env`. It is for local lab values only. For the full
Wi-Fi workflow, see `docs/operations/LAN_LAB_DNS_WORKFLOW.md`.

## Private And Exposed Compose Split

For network-readiness work, use the split compose files instead of editing the
default developer lab ports:

- `docker-compose.private.yml` runs Manager PostgreSQL, PowerDNS PostgreSQL,
  PowerDNS Authoritative, Unbound, dnsdist, migrations, and Manager API on the
  internal Docker network only. It publishes no host ports.
- `docker-compose.exposed.yml` is an overlay that exposes only `dnsdist` DNS
  port `53/tcp` and `53/udp`, plus Manager API HTTPS/mTLS port `8443`.

The following services must stay private:

- `manager-db`
- `pdns-db`
- `pdns-auth` HTTP API on `8081`
- `manager-migrate`
- dnsdist admin/web UI on `8083`

The following services may be exposed to a trusted private network:

- `dnsdist` on `53/tcp` and `53/udp` for DNS clients.
- `manager-api` on `8443/tcp` for administrators, SecureCommKit, and platform
  automation, with HTTPS/mTLS enabled.

Example private-only start:

```bash
docker compose -f deploy/lab/docker-compose.private.yml up -d
```

Example private-network exposure start:

```bash
HEXDNS_MANAGER_EXPOSE_IP=10.20.10.10 \
HEXDNS_DNS_EXPOSE_IP=10.20.10.30 \
HEXDNS_TLS_DIR=/etc/hexdns/tls \
docker compose \
  -f deploy/lab/docker-compose.private.yml \
  -f deploy/lab/docker-compose.exposed.yml \
  up -d
```

The exposed overlay requires:

- `server.crt` and `server.key` for the Manager API in `HEXDNS_TLS_DIR`.
- `ca.crt` client CA bundle in `HEXDNS_TLS_DIR` when mTLS is required.
- firewall rules that allow only trusted internal clients to reach port `53`
  and `8443`.

Do not expose PostgreSQL, the PowerDNS HTTP API, or zone files to application
teams or automation. Integrations must use Manager API for changes and DNS
port `53` for lookups.

For a stronger Proxmox-style split across management, database, DNS data-plane,
and trust/CA VMs, see `deploy/onprem/`. Those compose files keep the same
security rule: only DNS `53` and Manager HTTPS/mTLS should be reachable by
normal network clients and automation.

## Manager PowerDNS Provider Config

The Manager API defaults to the mock DNS provider:

```bash
HEXDNS_DNS_PROVIDER=mock
```

For lab experiments against PowerDNS HTTP API:

```bash
HEXDNS_DNS_PROVIDER=powerdns
HEXDNS_POWERDNS_API_URL=http://127.0.0.1:8081
HEXDNS_POWERDNS_API_KEY=<lab-only key from local secret source>
HEXDNS_POWERDNS_SERVER_ID=localhost
HEXDNS_POWERDNS_HTTP_TIMEOUT=5s
```

Inside Compose, the profiled Manager API uses `http://pdns-auth:8081` on the private lab network.

The profiled Manager API also sets:

```bash
HEXDNS_ALLOW_DIRECT_DNS_APPLY=true
HEXDNS_ENABLE_WORKFLOW_DNS_EXECUTION=true
HEXDNS_ENABLE_WORKFLOW_ROLLBACK=true
```

Those settings are lab-only. The Manager API defaults are `false`.

The agent defaults are also safe:

```bash
HEXDNS_AGENT_ALLOW_APPLY=false
HEXDNS_AGENT_ALLOW_SERVICE_RELOAD=false
HEXDNS_AGENT_VERIFY_DESIRED_STATE_SIGNATURE=false
HEXDNS_AGENT_HEALTH_GATE_ENABLED=true
HEXDNS_ENABLE_RESTORE=false
HEXDNS_BACKUP_DIR=/tmp/hexdns-backups
HEXDNS_SUPPORT_BUNDLE_DIR=/tmp/hexdns-support
```

The smoke test enables apply only inside a temporary agent state directory; it does not write production config paths.

## HA / Multi-Site Lab Profile

The HA profile is enabled only for Slice 14 HA smokes:

```bash
docker compose -f deploy/lab/docker-compose.yml --profile ha up -d
make lab-ha-smoke
make lab-zone-replication-smoke
make lab-tsig-transfer-smoke
make lab-failover-smoke
make lab-ixfr-smoke
```

Expected HA query paths:

- client -> Site A dnsdist `1153` -> Site A Unbound `1154` -> HA primary/secondary PowerDNS.
- client -> Site B dnsdist `1253` -> Site B Unbound `1254` -> HA primary/secondary PowerDNS.

The HA lab keeps external recursion blocked. Queries for `example.com` should return REFUSED, NXDOMAIN, timeout, or another non-public-recursive result.

The HA profile uses isolated primary and secondary PowerDNS PostgreSQL backends. The zone replication smoke configures a runtime TSIG key, triggers PowerDNS AXFR from the primary to the secondary, updates a primary-side test record and SOA serial, and verifies that the secondary receives the update. The TSIG transfer smoke verifies no-key and wrong-key AXFR attempts do not expose zone records.

IXFR metadata is configured where practical, but the lab proof remains AXFR-first unless `make lab-ixfr-smoke` reports `IXFR_PROVEN`. If IXFR cannot be proven with the current PowerDNS image/config, the smoke prints `IXFR_NOT_PROVEN_DOCUMENTED`.

Slice 16 also adds dry-run HA installer planning:

```bash
make installer-ha-plan-smoke
make installer-ha-upgrade-plan-smoke
make installer-ha-rollback-plan-smoke
```

Slice 17 adds production HA validation and dry-run deployment planning:

```bash
make lab-production-ha-validation-smoke
make lab-deployment-plan-smoke
make lab-ha-runbook-smoke
make installer-ha-acceptance-smoke
```

These commands validate inventory, create/simulate deployment plans, verify rollout/rollback waves, and confirm production topology apply is still blocked by default.

Slice 21 adds secure DNS transport planning/rendering validation:

```bash
make lab-secure-dns-smoke
```

The secure DNS smoke verifies that `HEXDNS_SECURE_DNS_ENABLED=false` is the default, classic UDP/TCP DNS still resolves internal records through dnsdist, external recursion remains blocked/refused, DoT/DoH listener metadata can be planned without private key material, and DoQ reports `DOQ_UNSUPPORTED_DOCUMENTED` until a QUIC-capable dnsdist runtime is validated.

## Air-Gap Notes

The Compose file references public images as development placeholders. Air-gapped use must mirror or package these images into the offline bundle before installation. The lab does not contact public DNS during query handling; Unbound refuses names outside configured internal zones.

## Known Limitations

- Lab credentials are non-production placeholders.
- The PowerDNS provider is proven only against this local lab.
- Resolver caching can keep a just-deleted test answer until TTL expiry; the smoke test verifies deletion directly against PowerDNS authoritative data.
- Hidden-primary/secondary topology is modeled and smoke-tested in the HA profile. AXFR transfer is proven with runtime TSIG metadata; IXFR is proven only when `make lab-ixfr-smoke` reports `IXFR_PROVEN`.
- Workflow execution is sequential and non-transactional across DNS provider operations. If one item fails, later items are not attempted and rollback eligibility is shown for applied items.
- Rollback execution is implemented for record create/update/delete rollback plans only.
- Scheduler APIs are present, but there is no background scheduler; the manual due runner is disabled unless explicitly configured.
- Zone-delete workflow execution is intentionally deferred.
- Zone-level rollback execution is intentionally unsupported.
- TSIG metadata/generation/redaction foundations exist. TSIG-protected HA lab transfer is proven. Slice 16 adds file-key encryption-at-rest foundations, but production KMS/HSM custody and key-ceremony policy remain open.
- DNSSEC has a disabled-by-default planning/status/trust-anchor foundation and `make lab-dnssec-smoke`. Production DNSSEC signing policy, private-key custody, and rollover execution remain future work.
- Secure DNS transports have a disabled-by-default DoT/DoH planning/rendering foundation and `make lab-secure-dns-smoke`. The default lab does not start live DoT/DoH listeners, and DoQ remains documented unsupported until a compatible runtime is proven.
- Slice 9/B0013 provides source-tested exact-hostname CSR issuance/renewal, validated Agent-local storage, fingerprint authentication hooks and bounded old-fingerprint overlap. Mandatory production mTLS, supervised renewal, reconnect-before-retirement, revocation/cleanup, CA rollover and live current-worktree handshake evidence remain absent.
- Dev/lab node credentials are bearer tokens stored hashed by Manager. The secure smoke does not require TLS client-cert auth.
- Agent render/apply is file-level only; production service reload remains disabled by default.
- The health gate currently validates local file/config state in lab. Production DNS probes and service-specific validation hooks remain future work.
- Backup archives are not encrypted in Slice 10.
- Restore execution is plan-only in Slice 10 unless explicitly enabled, and full production database replacement is not implemented.
- Support bundle redaction is best-effort and covered by tests for known secret-like fields/markers; final enterprise support policy is still needed.
- The dev offline bundle has checksum verification and placeholders for SBOM/licenses/signatures, but it is not an installer and does not include mirrored container image tarballs.
- Slice 11 production-style bundles sanitize lab placeholder secrets before packaging deploy files, but they still require production image/package mirroring and release signing policy.
- Installer scripts are dry-run foundations and are not a final HA production installer.
- Slice 17 deployment planning is validation/simulation only; it does not execute remote production orchestration, BGP, VRRP, package installation, or service reload.
- No production hardening is represented by this Compose file.
