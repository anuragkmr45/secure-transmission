---
title: HexDNS current architecture and developer guide
status: evidence
scope: Current-source architecture, runtime flow, security boundaries, certificate ownership, readiness, and learning guide
owner_role: Principal Architect
last_reviewed_sha: d0f6699d7b2e9ed9c3f49ba7b59419536fb9c4f4
last_reviewed_date: 2026-07-20
supersedes: []
related_requirements: TRD;NFR;GA
related_adrs: ADR-0024;ADR-0029
---

# HexDNS current architecture and developer guide

This guide is a teaching aid for the executable repository at the reviewed
documentation checkpoint. It separates verified behavior from the target
architecture and from production gaps. It is not a production or GA approval.

Evidence labels used below:

- `VERIFIED_CODE`: implemented in current source.
- `VERIFIED_CONFIG`: active Compose or configuration behavior.
- `VERIFIED_SCHEMA`: present in migrations and database access code.
- `VERIFIED_TEST` / `VERIFIED_RUNTIME`: proven by a relevant test or Docker run.
- `PARTIAL`: a bounded slice exists, but the requested production contract is
  incomplete.
- `DOCUMENTED_ONLY` / `UNVERIFIED`: described or expected, but not proven by
  executable current-source evidence.

## 1. Executive summary

HexDNS is an air-gapped DNS control plane. The Manager owns administrative
intent, validation, approval, audit, desired-state coordination, and operational
metadata. PowerDNS Authoritative serves the effective authoritative data from a
separate PostgreSQL database. Unbound provides the resolver path and dnsdist is
the client-facing edge. A Go Agent can enroll, poll, verify, render, health-gate,
and promote node configuration, but normal record publication is still split
between Manager-to-PowerDNS provider calls and the partially hardened Agent
path.

The browser security boundary is already the requested BFF design: browser
JavaScript receives an opaque session cookie only; Keycloak or Manager bearer
tokens remain on the server, encrypted in shared PostgreSQL when configured.
The current Dockerized live OIDC proof observed zero browser bearer headers and
zero token material in local/session storage. The mock-only `hexdns.demoRole`
value is not an OAuth credential.

Certificate rotation is purpose-specific. Application/workload HTTPS, DoT, and
DoH certificates belong to the approved site PKI/SecureCommKit/HexShield trust
plane. HexDNS may publish only the temporary `_acme-challenge` TXT proof. BFF,
Manager, and PowerDNS transport bundles are staged by the deployment/PKI owner
and activated with validated `SIGHUP` reloads. Agent node identity renewal is a
separate opt-in Manager/Agent feature and is not workload certificate rotation.

Current evidence is strong for same-daemon ARM64 lab/CI contracts, but not for
clean-target ARM64 qualification, broad browser UAT, production PKI/CA rollover,
PowerDNS writer fencing, independent observed-state reconciliation, database
failover/PITR, or GA.

Evidence:

- `docs/architecture/AS_BUILT_HEXDNS_V1.md:1-140` — current product boundary,
  component graph, ownership and BFF classification.
- `hexdns-console/src/lib/api/client.ts:51-78,116-150` — legacy credential
  cleanup, browser Authorization removal, CSRF and same-origin credentials.
- `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/FRONTEND_QUALITY_CURRENT_C2F6F10_EVIDENCE.md`
  — current same-daemon frontend/BFF contract evidence.
- `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/CI_CURRENT_F261E58_EVIDENCE.md`
  — current Docker-first CI result and its active-network limitation.

## 2. What HexDNS does

An administrator uses the console to inspect zones, records, nodes, workflow
requests, topology, DNSSEC, secure-DNS metadata, backups, and operations. The
Manager authenticates the actor, applies RBAC and validation, writes control-plane
state and immutable audit evidence, and coordinates an approved publication
operation. DNS clients never use the Manager API for DNS answers; they query
dnsdist, which routes to Unbound and the authoritative path.

The important distinction is between three states:

| State | Meaning | Current source of truth |
| --- | --- | --- |
| Intent/desired state | What the administrator or automation requested | Manager PostgreSQL |
| Serving state | What PowerDNS currently serves | PowerDNS PostgreSQL through PowerDNS |
| Observed state | Independent evidence that serving and resolver paths agree | Only partial health/replication projections today |

The repository intentionally does not treat a successful Manager database write
or an HTTP provider response alone as proof that DNS is active.

Evidence:

- `docs/architecture/DNS_STATE_AND_LIFECYCLE.md:1-230` — state model,
  publication and recovery rules.
- `hexdns-console/src/routes/_app.zones.$id.tsx:685-719,781-825` — UI copy
  explicitly separates Manager record persistence from DNS publication.
- `services/manager-api/internal/api/server.go:1480-1607` — workflow execution
  records provider result/read-back and enters an ambiguous state when final
  Manager persistence fails.

## 3. Current architecture diagram

```mermaid
flowchart LR
  Admin[Administrator browser]
  Console[React/TypeScript console]
  BFF[Console BFF]
  IdP[Keycloak/OIDC optional]
  Manager[Go Manager API]
  MDB[(Manager PostgreSQL)]
  Agent[Go node Agent]
  State[(Agent state: staged/active/previous/LKG)]
  PDNS[PowerDNS Authoritative]
  PDB[(PowerDNS PostgreSQL)]
  Unbound[Unbound recursive/stub resolver]
  DNSDist[dnsdist edge]
  Client[DNS clients]
  Trust[Site PKI / SecureCommKit / HexShield]

  Admin -->|HTTPS, opaque cookie| Console
  Console -->|same-origin cookie + CSRF| BFF
  BFF <-->|authorization code, refresh, logout| IdP
  BFF -->|server-side bearer or mTLS| Manager
  Manager -->|SQL transactions| MDB
  Manager -->|current compatibility/workflow provider path| PDNS
  PDNS --> PDB
  Manager <-->|enroll, claim/renew, desired state, health| Agent
  Agent --> State
  State -. service configuration / future normal writer .-> PDNS
  Client -->|UDP/TCP 53| DNSDist
  DNSDist --> Unbound
  Unbound -->|internal stub| PDNS
  Trust -->|certificates and ACME DNS-01 control| BFF
  Trust -->|certificates and CA bundles| Manager
```

The dotted Agent-to-PowerDNS path is target/partial behavior: the current lab
renders configuration and skips real service reload by default; Manager provider
calls remain a live compatibility path. In the on-prem profile,
`HEXDNS_REQUIRE_AGENT_ZONE_DELIVERY_FENCES=true` now rejects Manager workflow,
rollback, DNSSEC enable/disable, and ACME DNS-01 present/cleanup provider
mutations before dispatch. This is a deliberate fail-closed fence, not an
implementation of the missing Agent-only writer.

Evidence:

- `docs/architecture/AS_BUILT_HEXDNS_V1.md:31-61` — as-built graph.
- `docs/architecture/TARGET_HEXDNS_V1.md:45-105` — hidden-primary/Agent-only
  target and external certificate ownership.
- `deploy/lab/README.md:1-45,175-240` — lab query and provider flow.

## 4. Repository map

| Directory | Purpose and entry point | Build/test/start path | Communications |
| --- | --- | --- | --- |
| `hexdns-console/` | React 19 + TypeScript, TanStack Start/Router, Vite; `src/routes`, `src/lib/api/client.ts`, `server/bff-session.mjs` | `make frontend-quality-all`; package scripts in `package.json`; pinned quality Dockerfile | Browser ↔ BFF; BFF ↔ Manager/Keycloak |
| `services/manager-api/` | Go HTTP API; `cmd/hexdns-manager/main.go`; `internal/api`, `auth`, `rbac`, `workflow`, `dns`, `store` | `make test-manager`, `make build-manager`, `make migrate-manager`; `go test ./...` only inside Docker quality path | BFF/clients ↔ Manager; Manager ↔ Manager DB, PowerDNS API, Agent |
| `services/agent/` | Go node daemon/CLI; `cmd/hexdns-agent/main.go`; apply/renderer/reconcile/state/signing | `make test-agent`, `make build-agent`, lab Agent smokes | Agent ↔ Manager; local state ↔ DNS service config |
| `services/manager-api/migrations/` | Ordered Manager PostgreSQL schema, migrations `001`–`041` | Manager `migrate` command and Docker Compose migration jobs | Manager runtime and BFF session store |
| `deploy/lab/` | Developer-only Compose with Manager DB, PowerDNS DB/Authoritative, Unbound, dnsdist and optional HA | `make lab-up`, smoke targets, `make lab-down` | Isolated lab networks/volumes |
| `deploy/onprem/` | Four-VM Compose templates: management, database, DNS data plane, trust/CA | `.env.example`, `start-all.sh`, health and installer scripts | Firewall-separated VM roles |
| `deploy/observability/` | Prometheus config and alerts | Observability smokes; no Grafana runtime | Manager/Agent metrics and alerts |
| `scripts/ci/` | Isolated CI orchestration and cleanup | `make ci` | Creates unique Compose project |
| `scripts/dev/` | Bounded DNS, workflow, Agent, security, backup, UAT and QA harnesses | Make targets listed by `make help` | Docker lab and fresh PostgreSQL projects |
| `docs/` | Product requirements, ADRs, as-built/target architecture, operations, release evidence | `make docs-check`, `make tracker-check` | Human/process source of truth, never runtime state |

There is no root `README.md`; the repository's runnable orientation is in
`Makefile`, `deploy/lab/README.md`, `deploy/onprem/README.md`, and the canonical
architecture/operations documents.

Evidence:

- `Makefile:1-180` — Docker-first entry points and explicit feature defaults.
- `hexdns-console/package.json:1-55` — frontend scripts and toolchain.
- `services/manager-api/cmd/hexdns-manager/main.go:32-238` — Manager startup,
  dependency construction and TLS setup.
- `services/agent/cmd/hexdns-agent/main.go:93-234` — Agent commands, HTTP server,
  reconciliation loop and certificate-renewal loop.

## 5. Component-by-component explanation

### 5.1 Web console

The frontend uses React/TypeScript, Vite, TanStack Start/Router, TanStack Query,
Zod and Playwright. Routes are file-based under `src/routes`; `_app.tsx` is the
authenticated shell and feature pages include zones/records, requests/workflows,
nodes/fleet, DNS operations, resolver, DNSSEC, secure DNS, topology, backups,
security/compliance, audit and settings.

State is split between TanStack Query server data and local React state. The API
client parses the Manager envelope, normalizes bounded request IDs, attaches
CSRF/idempotency headers, and converts network/timeout/API failures into
`ApiError`. Mock mode is an explicit local walkthrough and must not make
`/api/v1/` requests. API mode does not substitute mock data after a failed call.

Authentication and authorization have two layers:

- UI route/permission checks control visibility and usability only.
- Manager middleware and route wrappers (`requireAuth`, `requirePermission`,
  `requireNodeAuth`) are authoritative.

Evidence:

- `hexdns-console/package.json:1-55` — framework/tooling and test commands.
- `hexdns-console/src/lib/api/config.ts:1-46` and `vite.config.ts:29-81` — mock
  versus API mode.
- `hexdns-console/src/lib/api/client.ts:116-198` — request, error, CSRF and
  cookie behavior.
- `hexdns-console/e2e/specs/mock-isolation.spec.ts` and
  `bff-browser-session-contract.spec.ts` — mode and browser boundary tests.

### 5.2 BFF authentication/session path

`server/bff-session.mjs` handles same-origin login, OIDC authorization-code/PKCE,
session lookup, refresh, logout, CSRF and Manager forwarding. `server/oidc-client.mjs`
performs discovery, JWKS/ID-token checks, refresh and revocation. The session
cookie is `__Host-hexdns_session` in secure mode and has `HttpOnly`, `Secure`,
`SameSite=Strict`, `Path=/`, and bounded `Max-Age`. Keycloak access/refresh/ID
tokens stay in the BFF session payload; PostgreSQL mode encrypts that payload in
`bff_session_state`.

The browser may retain the non-sensitive mock-only `hexdns.demoRole`. The API
client removes legacy credential keys on upgrade, strips any caller-supplied
Authorization header, and uses `credentials: "same-origin"`.

Evidence:

- `hexdns-console/server/bff-session.mjs:55-74,1696-1727` — cookie naming,
  storage boundary and cookie flags.
- `hexdns-console/server/bff-session-postgres.test.mjs:582-609,613-677` — shared
  encrypted session and refresh/step-up behavior.
- `hexdns-console/server/bff-session.test.mjs:1792-1841` — token custody and
  cookie contract.
- `services/manager-api/migrations/038_bff_encrypted_session_state.sql:1-45` —
  encrypted BFF session schema.

### 5.3 Manager API

`cmd/hexdns-manager/main.go` loads environment configuration, opens Manager
PostgreSQL, selects mock or PowerDNS provider, constructs PKI/signing/secrets/
OIDC services, recovers stale workflow/provider attempts, installs HTTP routes,
and starts HTTP or TLS. It handles `SIGHUP` reloads for configured TLS/provider
bundles while retaining a previous valid bundle on reload failure.

`internal/api/server.go` registers health/readiness/version, authentication,
zones/records, change requests, workflow scheduling/approval/execution/rollback,
Agent enrollment/desired state/health, DNS provider, topology/TSIG, DNSSEC,
secure DNS, backup/restore, support bundles, observability and ACME endpoints.
Handlers decode bounded JSON, validate domain/record/workflow rules, call store
methods, and append redacted audit events. `internal/auth`, `internal/rbac`,
`internal/identity`, and `internal/security` are the security boundary.

The implementation includes local-password auth and optional OIDC. OIDC is
provider-signed assurance plus a durable issuer/subject binding; provider role
claims do not directly grant Manager permissions. MFA/provider ceremonies and
production identity HA remain unqualified. When the on-prem Agent-delivery
fence is enabled, provider mutation handlers return explicit 409 denial codes
(`WORKFLOW_DNS_EXECUTION_AGENT_REQUIRED`, `WORKFLOW_ROLLBACK_AGENT_REQUIRED`,
`DNSSEC_AGENT_REQUIRED`, and `ACME_DNS01_AGENT_REQUIRED`) before provider or
Manager projection mutation; read-only plan/status/validation paths remain
available.

Evidence:

- `services/manager-api/cmd/hexdns-manager/main.go:32-238,240-315` — process
  startup, recovery, TLS and signal handling.
- `services/manager-api/internal/api/server.go:385-596` — middleware and route
  inventory.
- `services/manager-api/internal/auth/auth.go`, `internal/rbac/rbac.go`,
  `internal/identity/oidc.go` — authentication/authorization implementation.
- `services/manager-api/openapi/openapi.yaml` — API contract, including record,
  workflow, Agent certificate and ACME paths.

### 5.4 Agent

`cmd/hexdns-agent/main.go` supports `run`, `enroll`, `poll-once`, `render`,
`apply`, `rollback`, `cert-info`, `cert-renew`, `metrics`, `diagnostics`,
`config-dump`, `health`, and `preflight`. `run` starts an HTTP health server,
the jittered reconcile loop, and the opt-in certificate-renewal loop.

The normal reconcile path claims a Manager delivery, verifies node scope,
signature/expiry/fence requirements when enabled, renders PowerDNS/Unbound/
dnsdist files, validates the staged tree, and reports the apply/health result.
`apply.Promote` atomically swaps staged and active directories, records a
last-known-good version, and keeps `previous`; `Rollback` restores `previous`.
State is mode `0600`, saved through a temporary file and directory sync. Local
service reload/restart is disabled by default in the on-prem Compose profile.

Current limitations include plaintext sensitive Agent state inside a protected
file, no rollback-resistant/highly available fence storage, no live production
mTLS/reconnect proof, and no complete PowerDNS writer lease/promotion protocol.

Evidence:

- `services/agent/cmd/hexdns-agent/main.go:157-234` — daemon/reconcile/renewal
  lifecycle.
- `services/agent/internal/reconcile/loop.go` — polling, retry and jitter.
- `services/agent/internal/renderer/renderer.go:264-340` — generated DNS
  service configuration.
- `services/agent/internal/apply/apply.go:26-207` — promotion, LKG and rollback.
- `services/agent/internal/state/state.go:19-121` — durable local state and
  atomic save.
- `deploy/onprem/docker-compose.vm3-dns-data-plane.yml:9-61` — production
  profile selects mTLS/signing/expiry but disables activation/reload by default.

### 5.5 PowerDNS, Unbound and dnsdist

Manager's `internal/dns/powerdns.go` is an HTTP API provider. It creates/deletes
zones and uses `PATCH /servers/{server}/zones/{zone}` with `REPLACE` RRsets for
record mutations. It reads zones/RRsets and serials back from PowerDNS. It does
not write the PowerDNS PostgreSQL database directly and does not generate normal
zone files. PowerDNS itself uses gpgsql, so PowerDNS PostgreSQL is serving-state
storage, not Manager intent storage.

The current compatibility architecture therefore has competing mutation paths:
Manager direct/workflow provider calls can change PowerDNS, while Agent-rendered
service configuration is a separate, partly disabled path. The target architecture
fences normal writes through one Agent/hidden-primary gateway. The on-prem
configuration now blocks the Manager-side lanes that would otherwise compete,
including ACME and DNSSEC, but the Agent gateway, renewable writer lease,
PowerDNS enforcement, read-back and promotion protocol are still absent; no
serving writer cutover is claimed.

Unbound is used for strict-air-gap recursion/stub forwarding: internal zones are
forwarded to authoritative PowerDNS, while external names are refused in the
lab profile. dnsdist is the edge on UDP/TCP 53 and routes the client query path
to Unbound; the on-prem config also protects the PowerDNS API on port 8081 for
Manager-only access. DoT/DoH configuration is a secure-DNS foundation, not a
proven production certificate lifecycle.

Evidence:

- `services/manager-api/internal/dns/powerdns.go:59-127,180-293` — provider
  construction, TLS reload, HTTP zone/RRset operations and read-back.
- `deploy/lab/README.md:1-45,175-240` — lab routing and explicit Manager
  provider flow.
- `deploy/onprem/docker-compose.vm3-dns-data-plane.yml:63-122` — PowerDNS,
  Unbound, dnsdist ports and access boundary.
- `deploy/lab/unbound/unbound.conf`, `deploy/lab/dnsdist/dnsdist.conf` — active
  lab resolver/edge policy.

## 6. Database ownership and data model

There are two distinct databases:

### Manager PostgreSQL (control plane)

| Responsibility | Major tables/migrations | Source of truth |
| --- | --- | --- |
| Identity/RBAC/sessions | `users`, `roles`, `user_roles`, `auth_sessions`, `api_tokens`; migrations 001–002 | Manager |
| Zones and records | `zones`, `record_sets`, `record_values`; migrations 001, 003+ | Manager desired/admin state |
| Change requests and approvals | `change_requests`, `change_request_items`, `change_approvals`, immutable `change_request_events`; migrations 003–004, 020 | Manager workflow intent |
| Execution/outbox/scheduling | `workflow_executions`, `workflow_execution_outbox`, `workflow_execution_attempts`, `workflow_schedule_jobs`; migrations 003, 022, 024–025 | Manager durable coordination |
| Audit and security | `audit_events`, `security_auth_events`, `compliance_reports`, `audit_export_anchors`; migrations 001–002, 014–015 | Manager append-only evidence |
| Nodes and delivery | `nodes`, `node_roles`, enrollment/credentials, desired states, heartbeats, health, deliveries, tasks, dispositions; migrations 001, 005–006, 026–031 | Manager desired/delivery ledger |
| Signed zone generations/fences | `zone_desired_states`, `zone_change_sets`, provider mutation attempts/reconciliations, fence sequences; migrations 032–037 | Manager generation and reconciliation metadata |
| BFF identity custody | `bff_session_state`, `bff_rate_limit_state`, OIDC identity containment projection; migrations 038–041 | Encrypted server-side session/rate-limit state |
| Backup/recovery/ops | `backup_jobs`, `backup_artifacts`, `restore_jobs`, `restore_steps`, `support_bundles`, `artifact_manifests`, ops acceptance/alerts; migrations 007–008 | Manager operational records |
| Topology and transfers | site/topology/cluster/pool/TSIG/failover/replication tables; migrations 010–013 | Manager desired topology and evidence |
| DNSSEC and secure DNS | `dnssec_policies`, `dnssec_keys`, `dnssec_zone_status`, `trust_anchors`, `rollover_plans`, secure-DNS policies/certificates/listeners/probes; migrations 016–018 | Manager policy/public metadata; key lifecycle remains gated |

Foreign keys connect users/actors to audit and workflow rows, zones to record
sets/values and change items, nodes to delivery/health/certificate rows, and
topology to sites/nodes/zones. Partial unique indexes enforce idempotency,
one active claim per node/zone, one zone generation, one unresolved provider
mutation, and immutable audit/change-event history. Soft-delete is used for
zones/records; append-only triggers protect audit, delivery, change-set and
reconciliation history. The schema is normalized operationally, with desired
state, delivery, and observed/attempt projections intentionally separated.

### PowerDNS PostgreSQL

The PowerDNS database is initialized by `deploy/lab/postgres/pdns-init.sql` (and
HA variants) and is owned by PowerDNS. Manager uses the PowerDNS HTTP API, not
direct SQL. PowerDNS owns effective serving records and SOA serial behavior;
Manager stores desired generation and provider/read-back evidence.

Evidence:

- `services/manager-api/migrations/001_control_plane_foundation.sql:16-253` —
  foundation identity, zones, records, requests, audit and config applies.
- `services/manager-api/migrations/005_node_agent_control_channel.sql:31-153`
  and `027_node_desired_state_deliveries.sql:1-61` — Agent control/delivery.
- `services/manager-api/migrations/032_zone_change_sets.sql:1-71` and
  `033_zone_provider_mutation_fence.sql:1-46` — desired generations/fences.
- `services/manager-api/migrations/038_bff_encrypted_session_state.sql:1-45`
  — encrypted BFF custody.
- `deploy/lab/postgres/pdns-init.sql` — separate PowerDNS database seed.

## 7. End-to-end example: `api.example.com A 300 10.20.30.40`

The current source has two paths. The ordinary console record form persists
Manager intent; the explicit governed workflow/provider path publishes to
PowerDNS. Do not describe the first path as DNS publication.

1. **Console form** — `_app.zones.$id.tsx` validates label/value/TTL locally and
   labels the action “Manager control-plane state only.”
2. **Frontend request** — `apiRequest` sends `POST /api/v1/zones/{zone}/records`
   or `PATCH /api/v1/records/{id}`, with same-origin cookie, CSRF and
   idempotency key; it never sends a browser bearer header.
3. **Route/authentication** — `server.go` route registration wraps the handler
   in authenticated `records:write` permission middleware.
4. **Validation** — `createRecord`/`updateRecord` decode bounded JSON, load the
   zone/record, and call `validateRecordCreate`/`validateRecordUpdate`.
5. **Control-plane transaction** — `store.CreateRecord` or `store.UpdateRecord`
   writes normalized Manager rows and a redacted audit event. This is the
   authoritative desired/admin record state, not yet PowerDNS serving state.
6. **Change request** — a separate `POST /api/v1/change-requests` stores the
   proposed item and immutable event. Submit computes validation/risk and
   approval requirements.
7. **Approval** — `approveChangeRequest` checks requester/approver principal
   separation, RBAC, decision idempotency, and stores approval plus audit.
8. **Execution eligibility** — `executeChangeRequest` rechecks status, schedule,
   exact generation/hash and stale diff before creating an execution/outbox row.
9. **Provider mutation** — `executeWorkflowItem` calls the configured provider
   only when the active policy permits it. In the current PowerDNS path,
   `UpsertRecordSet` issues an HTTP `PATCH` with a complete RRset and `REPLACE`,
   never direct PostgreSQL writes. In the on-prem fenced profile this step
   terminates earlier with an explicit Agent-required 409, so no PowerDNS write
   or Manager automation projection occurs.
10. **Read-back/error handling** — provider result and read-back are recorded;
    timeouts/unknown outcomes become reconciliation-required rather than a
    false success. Final Manager persistence failure after provider success also
    becomes ambiguous.
11. **Agent alternative** — a node Agent claims signed desired state, verifies
    generation/fence/signature/expiry, renders files, validates, and promotes
    staged config. The current lab does not reload daemons automatically; this
    path is not yet the sole normal PowerDNS writer.
12. **DNS response** — after PowerDNS serving state is changed, a client asks
    dnsdist UDP/TCP 53; dnsdist routes to Unbound and Unbound reaches the
    authoritative PowerDNS backend. The lab smoke checks this path and refuses
    external recursion.
13. **Audit/status** — Manager returns execution/provider status and audit events;
    the UI refreshes authoritative Manager state and does not infer propagation
    from a mutation response alone.
14. **Rollback** — when enabled and supported, `rollbackChangeRequest` executes
    the stored inverse provider plan and records a separate rollback result;
    target recovery is forward-only rather than serial/generation rewind.

Evidence:

- `hexdns-console/src/routes/_app.zones.$id.tsx:741-825` — form and API call.
- `services/manager-api/internal/api/server.go:932-1011` — record handlers.
- `services/manager-api/internal/api/server.go:1031-1179,1182-1264` — request,
  submit, approve and reject.
- `services/manager-api/internal/api/server.go:1465-1607` — execution, outbox,
  provider call, read-back and ambiguous outcome.
- `services/manager-api/internal/api/server.go:1610-1745` — rollback.
- `services/manager-api/internal/dns/powerdns.go:280-293` — RRset PATCH.
- `scripts/dev/lab-dns-smoke.sh` and `lab-workflow-smoke.sh` — current runtime
  provider/query/workflow evidence.

## 8. Runtime and deployment topology

| Mode | Processes/containers | Truthful status |
| --- | --- | --- |
| Local mock | Vite/TanStack console with explicit mock data/role | UI walkthrough only; no Manager/DNS calls |
| Local API/lab | Manager DB, PowerDNS DB, PowerDNS Authoritative, Unbound, dnsdist, Manager migration/API; optional Agent/HA profiles | Docker lab integration and regression; lab-only credentials/keys |
| CI/integration | Unique isolated Compose project plus fresh scheduler PostgreSQL project | Current `make ci` passed; exact cleanup verified |
| On-prem template | VM1 Manager/console; VM2 Manager+PowerDNS PostgreSQL; VM3 Agent/PowerDNS/Unbound/dnsdist; VM4 step-ca/SecureCommKit placeholder | Deployment template and firewall shape, not production acceptance |
| Intended production | Same separated planes with pinned signed offline images, PKI/HSM/KMS, HA/failover, independent observer and tested DR | Not yet proven; release/GA remain NO-GO |

Important on-prem ports are Manager `8443/tcp`, console `443/tcp`, database
`5432/5433`, PowerDNS API `8081/tcp` Manager-only, and dnsdist `53/tcp`/`53/udp`.
VM4 step-ca uses `9000/tcp`; SecureCommKit calls the Manager DNS-01 API over
the approved HTTPS/mTLS boundary.

Evidence:

- `deploy/onprem/README.md:13-73` — VM roles, ports and firewall shape.
- `deploy/onprem/docker-compose.vm1-management.yml:18-147` — Manager/BFF
  images, session custody, TLS and secrets.
- `deploy/onprem/docker-compose.vm2-database.yml:8-55` — separate databases.
- `deploy/onprem/docker-compose.vm3-dns-data-plane.yml:9-133` — Agent/data plane.
- `deploy/onprem/docker-compose.vm4-trust-ca.yml:7-45` — trust/CA boundary.
- `Makefile:43-125` and `scripts/ci/ci.sh` — supported quality/startup commands.

## 9. Security model and trust boundaries

| Mechanism | Classification | Evidence/interpretation |
| --- | --- | --- |
| BFF HttpOnly/Secure/SameSite short-lived cookie | Implemented and used in secure mode | `bff-session.mjs:1696-1707`; 15-minute absolute/5-minute idle on on-prem Compose |
| Keycloak/Manager token server custody | Implemented and tested; production IdP acceptance partial | `bff-session-postgres.test.mjs`, migration 038, live OIDC evidence |
| Browser bearer/localStorage removal | Implemented and tested | `client.ts:51-78,124-148`; browser contracts |
| CSRF/origin/CSP | Implemented and tested; deployment/reverse-proxy acceptance partial | client CSRF, BFF origin checks, CSP tests |
| Manager RBAC and human/automation separation | Implemented and used | `internal/rbac`, route wrappers, workflow principal checks |
| API tokens/node credentials | Implemented with hashes/expiry/revocation; production custody partial | migrations 002/005, auth/store tests |
| mTLS/certificate validation | Implemented in bounded modes; production issuance/CA rollover unverified | Manager TLS, BFF client-auth leaf checks, Agent config guards |
| Secret encryption/redaction | Implemented in bounded paths; HSM/KMS production custody absent | `internal/secrets`, BFF encrypted state, redaction/security smokes |
| Desired-state signatures | Implemented for configured secure/on-prem profile; not universal legacy path | `internal/signing`, Agent signing, VM3 Compose |
| Audit immutability/hash chain | Implemented bounded append-only/hash evidence; external anchoring/retention partial | migrations 001/014/015, audit smokes |
| SQL safety | Parameterized store queries/migrations; no direct user SQL path found | `internal/store/*.go`, migration-only schema changes |
| Command/path safety | Implemented bounded path validation, no shell execution in normal Agent apply | Agent renderer/apply tests and on-prem hardening tests |
| Rate limiting | Implemented BFF shared peer/account/API counters; DNS abuse/rate policy partial | migrations 039/040, BFF tests, dnsdist config |
| DNSSEC key handling | Policy/metadata foundation; production signer/key custody/rollover unverified | migrations 016–017, `internal/api/dnssec.go`, target docs |
| Agent-delivery provider fence | Implemented and used in on-prem profile; Agent-only writer still absent | `internal/api/dnssec.go`, `internal/api/acme_dns01.go`, workflow fence handlers, `deploy/onprem/.env.example` |
| Backup protection | Encrypted/checksummed planning and sanitized support evidence; PITR/restore/failover unverified | backup/DR smokes and migration 007 |

Trust-boundary diagram:

```mermaid
flowchart LR
  Browser[Browser: cookie only] -->|TLS + SameSite/CSRF| BFF[BFF]
  BFF -->|encrypted session lookup| MDB[(Manager PostgreSQL)]
  BFF -->|server bearer or mTLS| Manager[Manager API]
  Manager -->|SQL/RBAC/audit| MDB
  Manager -->|restricted HTTPS/mTLS provider| PDNS[PowerDNS API]
  Agent[Agent: node identity + signed state] -->|mTLS/bearer lab| Manager
  Agent -->|local files/broker target| Services[PowerDNS / Unbound / dnsdist]
  DNS[DNS clients] -->|UDP/TCP 53| Edge[dnsdist]
  Edge --> Unbound[Unbound]
  Unbound --> PDNS
  Trust[Site PKI / SecureCommKit / HexShield] -->|cert bundle + ACME TXT API| Manager
  Trust -->|BFF/Manager/Agent cert material| BFF
```

The authoritative server, Manager API, databases, and trust plane are distinct
security domains. Do not give SecureCommKit direct PowerDNS/PostgreSQL/zone-file
access; its contract is the narrow Manager DNS-01 API.

Evidence:

- `docs/architecture/SECURITY_AND_TRUST_BOUNDARIES.md:1-250` — target trust
  decisions and explicit unverified controls.
- `docs/integrations/SECURECOMMKIT_ACME_DNS01.md:5-72` — SecureCommKit scope,
  permissions, TXT-only restrictions and redaction.
- `docs/operations/IDENTITY_INTEGRATION.md:202-246` — certificate decision,
  rotation, reload and rollback procedure.

## 10. Certificate rotation: where, why and how

Use the certificate purpose first:

1. **Application/workload HTTPS, DoT, or DoH:** SecureCommKit/HexShield or the
   approved site CA issues and installs the replacement. If DNS-01 is used,
   SecureCommKit calls HexDNS `present`, `check`, and `cleanup` for a scoped
   `_acme-challenge.*` TXT record. HexDNS never receives the workload private
   key and does not issue/revoke the certificate. In the fenced on-prem profile,
   the ACME mutation endpoints deliberately return `ACME_DNS01_AGENT_REQUIRED`
   until the Agent publication lane exists; do not bypass this with a Manager
   provider write in production.
2. **Browser-facing console/BFF server certificate:** stage a valid pair in
   `HEXDNS_CONSOLE_TLS_DIR`; validate it through the approved PKI process; send
   `docker compose -f deploy/onprem/docker-compose.vm1-management.yml kill -s SIGHUP admin-console`.
3. **BFF client certificate to Manager:** stage the matching client certificate
   and key in the same console TLS bundle; ensure Manager's client-CA overlap
   trusts it; SIGHUP `admin-console`; verify readiness and an authenticated
   Manager request before rolling other replicas.
4. **Manager server certificate/client CA:** stage files in
   `HEXDNS_MANAGER_TLS_DIR`; SIGHUP `manager-api`; verify a healthy request,
   then reload the BFF. Failed parsing retains the last valid value.
5. **Agent node identity:** enable the opt-in Agent renewal path only after the
   Manager renewal endpoint and site PKI are ready. `cert-renew` creates a CSR;
   optional key rotation generates a new in-memory key and atomically commits a
   matching pair. This is node identity, not the application certificate.

Rollback restores the prior valid pair/overlap CA and reloads the affected
processes. SIGHUP reloads material; it does not request issuance from a CA.
Production issuance, revocation, complete-chain/revocation policy, trusted time,
CA rollover, multi-replica rolling acceptance, and SecureCommKit runtime are not
proven by this repository.

Evidence:

- `docs/operations/IDENTITY_INTEGRATION.md:202-246` — authoritative decision
  matrix and commands.
- `docs/integrations/SECURECOMMKIT_ACME_DNS01.md:57-88` — DNS-01 policy/API.
- `services/agent/cmd/hexdns-agent/certificate_renewal.go` and
  `certificate_renewal_test.go` — Agent identity renewal/key rotation.
- `services/manager-api/cmd/hexdns-manager/tls_certificate_reload.go` and
  `internal/dns/powerdns.go:110-127` — transport reload behavior.

## 11. Production-readiness findings

### Critical before production

- Complete clean-target ARM64 `HDNS-T0398` with disposable daemon, independent
  image/manifest and egress evidence, offline qualification and cleanup.
- Deliver broad Dockerized browser UAT; `make test-uat` currently exits 2 by
  design.
- Complete production PKI/SecureCommKit lifecycle: issuance, renewal,
  revocation, CA rollover, trusted time, complete chain/revocation policy and
  independent mTLS/reconnect acceptance.
- Finish Agent-only normal writer cutover, renewable PowerDNS writer fencing,
  hidden-primary promotion, read-only secondaries and competing-writer proof.
- Implement independent observed-state service/quorum and forward-recovery
  reconciliation rather than relying on Manager/provider responses alone.
- Prove Manager/PowerDNS PostgreSQL HA, failover fencing, pgBackRest/WAL/PITR,
  destructive isolated restore and post-restore recovery-epoch behavior.
- Produce signed release bundles with real SBOM/provenance and air-gap tamper/
  rollback protection; the optional Docker SBOM plugin was unavailable in CI.

### Important before production

- Complete DNSSEC signing/rollover/recovery/key-custody qualification.
- Complete service reload/activation broker integration and failure recovery.
- Replace lab software keys with approved HSM/KMS/offline custody interfaces.
- Qualify multi-replica BFF/Manager rate-limit, session, identity and CA-rotation
  behavior through an independent environment.
- Set and verify dnsdist ACL/rate/abuse policy on the production edge.

### Operational and developer improvements

- Reduce or explicitly disposition the 364 Compose hardening baseline findings.
- Add production dashboards/alert routing and tested capacity/soak targets.
- Complete installer/upgrade/rollback and migration expand/contract acceptance.
- Keep the architecture guide, state file, tracker and RTM synchronized after
  every bounded slice.

Evidence:

- `docs/planning/HEXDNS_DELIVERY_TRACKER.csv` — current counts: Done 100,
  Review 172, In Progress 13, Backlog 251, Deferred 8, Blocked 1, Ready 0.
- `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/CI_CURRENT_F261E58_EVIDENCE.md`
  — current CI limitation: the active unrelated `lab_lab` network occupies the
  fixed security-smoke subnet; no security result is overclaimed.
- `docs/release/KNOWN_LIMITATIONS.md` and `docs/ga/PRODUCTION_GA_REQUIREMENTS_HexDNS_Airgap.md`
  — release/GA gates.

## 12. Technology learning roadmap

### Phase 1: DNS foundations

Learn DNS hierarchy/delegation, authoritative versus recursive/stub/forwarding
resolvers, zones, SOA serials, RR types (A, AAAA, CNAME, MX, TXT, NS, PTR, SRV,
CAA), TTL/negative caching/NXDOMAIN, UDP/TCP, AXFR/IXFR, split horizon, DNSSEC,
DoT and DoH. Apply each concept to `deploy/lab/unbound/unbound.conf`,
`deploy/lab/dnsdist/dnsdist.conf`, PowerDNS provider read-back, and
`docs/architecture/DNS_STATE_AND_LIFECYCLE.md`.

### Phase 2: Project technologies

- Go, HTTP, context, TLS and testing — `services/manager-api`, `services/agent`.
- React, TypeScript, TanStack Router/Query, Vite, Playwright — `hexdns-console`.
- PostgreSQL, SQL migrations, transactions, indexes, advisory/compare-and-set
  patterns — `services/manager-api/migrations`, `internal/store`.
- REST/OpenAPI, RBAC, OIDC/PKCE, cookies, CSRF/CSP — OpenAPI, BFF, auth/rbac.
- PowerDNS, Unbound, dnsdist — lab and on-prem configs plus `internal/dns`.
- Docker Compose, Linux service signals, TLS/PKI and ACME DNS-01 — deploy docs,
  identity integration and SecureCommKit contract.
- Observability/testing/recovery — Prometheus alerts, `scripts/dev`, backup and
  DR smokes.

### Phase 3: HexDNS concepts

Study control-plane versus data-plane ownership, desired versus serving versus
observed state, approvals and decision idempotency, append-only audit, Agent
enrollment, signed desired state, configuration rendering, validation before
activation, last-known-good rollback, air-gap bundles and backup/recovery. The
best examples are migrations 020, 024–037, Agent `reconcile`, `renderer`,
`apply`, and the scheduler/secure-Agent smokes.

## 13. Recommended code-reading order

| Step | Read | Learn | Difficulty |
| --- | --- | --- | --- |
| 1 | `Makefile`, `deploy/lab/README.md` | Supported commands and lab boundary | Beginner |
| 2 | `docs/architecture/AS_BUILT_HEXDNS_V1.md` | Vocabulary, ownership, current gaps | Beginner |
| 3 | `hexdns-console/src/lib/api/client.ts`, `server/bff-session.mjs` | Browser/BFF cookie and error boundary | Intermediate |
| 4 | `services/manager-api/cmd/hexdns-manager/main.go` | Process construction/config/TLS | Intermediate |
| 5 | `services/manager-api/internal/api/server.go` | Route/middleware/handler flow | Intermediate |
| 6 | migrations `001`, `002`, `003`, `005`, `022`, `024`, `032`, `038` | Data ownership and transactions | Intermediate |
| 7 | `internal/store/workflow_postgres.go`, `internal/dns/powerdns.go` | Approval/execution/provider boundary | Advanced |
| 8 | Agent `main.go`, `reconcile`, `renderer`, `apply`, `state` | Delivery/render/activation/LKG | Advanced |
| 9 | `deploy/lab` DNS configs and `deploy/onprem` VM Compose | Runtime topology and trust boundaries | Intermediate |
| 10 | `scripts/dev/lab-dns-smoke.sh`, `lab-workflow-smoke.sh`, `lab-agent-secure-smoke.sh` | Independent operational proof | Advanced |
| 11 | `docs/architecture/TARGET_HEXDNS_V1.md`, `MIGRATION_AND_CUTOVER_PLAN.md` | What is target-only versus implemented | Advanced |

At each step ask: who owns this state, what can fail, what is the rollback or
forward-recovery behavior, and which test proves it?

## 14. Safe hands-on exercises

| Objective | Supported commands | Expected result | Teaches |
| --- | --- | --- | --- |
| Start the lab | `make lab-up`; `make lab-down` | Containers start/stop; no production mutation | Compose topology |
| Inspect frontend API boundary | Read `client.ts`; run `make frontend-quality-all` | Browser contract passes with no bearer headers/storage tokens | BFF custody |
| Check Manager health | `curl http://127.0.0.1:8080/healthz` only when using a documented local Manager run | `status=ready` or explicit failure | Health/readiness |
| Trace DNS path | `make lab-dns-smoke` | PowerDNS, Unbound and dnsdist answers; external `REFUSED` | Authoritative/recursive/edge routing |
| Trace approval | `make lab-workflow-smoke` | Create/submit/approve/execute and DNS answer | Workflow and provider path |
| Inspect migrations | `sed`/`rg` migrations 001, 003, 022, 038 | Table groups and constraints | PostgreSQL model |
| Exercise Agent rendering | `make lab-agent-smoke` | Render/apply report with reload skipped | Desired state and LKG |
| Exercise secure Agent | `make lab-agent-secure-smoke` | Signed state, health gate, `cert-info`/`cert-renew` lab proof | Node identity and signatures |
| Observe security | `make test-security` | Redaction, hardening, audit, compliance, identity, secret scan | Security gates |
| Inspect recovery safely | `make lab-dr-drill` | Backup/checksum/restore plan; destructive restore remains disabled | DR boundaries |
| Inspect scheduler | `make lab-workflow-schedule-qa` | Fresh PostgreSQL 61-case QA | Compare-and-set/claims/recovery |

Do not run destructive restore, production certificate rotation, direct
PowerDNS SQL, or unapproved external deployment from these exercises.

## 15. Glossary

- **BFF:** Backend-for-Frontend; the server that holds upstream tokens and
  forwards browser requests.
- **Control plane:** Manager, its database, policy, workflow and audit.
- **Data plane:** PowerDNS, Unbound, dnsdist and the Agent-local service state
  that answers DNS.
- **Desired state:** Manager's approved intended configuration.
- **Serving state:** Effective RRsets/serial currently served by PowerDNS.
- **Observed state:** Independently measured serving/resolver evidence.
- **RRset:** All values for one owner name and record type; replacements must
  preserve siblings.
- **SOA serial:** Version number served by an authoritative zone.
- **DNS-01:** ACME proof by publishing a temporary TXT value below
  `_acme-challenge`.
- **mTLS:** Mutual TLS, where both client and server authenticate certificates.
- **Fencing:** Preventing an old or competing writer from mutating a zone.
- **LKG:** Last-known-good configuration kept for safe local rollback.
- **At-least-once delivery:** A delivery may be retried, so idempotency and
  durable inbox/outbox state are required.

## 16. Open questions and uncertainties

1. When will a disposable clean ARM64 Docker target and independent egress
   attestation be available for `HDNS-T0398`?
2. Which approved PKI/SecureCommKit/HexShield deployment owns production BFF,
   Manager, PowerDNS, Agent and workload issuance/renewal/revocation, and what
   is the approved CA-overlap ceremony?
3. When does the Agent-only hidden-primary writer cutover occur, and what
   enforces a non-overlapping PowerDNS lease across nodes and Manager replicas?
4. Which independent observer/quorum and production HA database design will
   record observed state and drive forward recovery?
5. What exact production UAT roles, DNS capacity targets, failover/PITR evidence,
   signed SBOM/provenance and release rollback evidence are required before GA?

These are intentionally unanswered; the repository's current code and active
configuration do not prove them.

## Appendix: important files

```text
Makefile
docs/architecture/AS_BUILT_HEXDNS_V1.md
docs/architecture/TARGET_HEXDNS_V1.md
docs/architecture/DNS_STATE_AND_LIFECYCLE.md
docs/architecture/SECURITY_AND_TRUST_BOUNDARIES.md
docs/operations/IDENTITY_INTEGRATION.md
docs/integrations/SECURECOMMKIT_ACME_DNS01.md
docs/planning/HEXDNS_DELIVERY_TRACKER.csv
docs/planning/CODEX_EXECUTION_STATE.yaml
hexdns-console/src/lib/api/client.ts
hexdns-console/server/bff-session.mjs
hexdns-console/server/bff-session-postgres.test.mjs
hexdns-console/src/routes/_app.zones.$id.tsx
services/manager-api/cmd/hexdns-manager/main.go
services/manager-api/internal/api/server.go
services/manager-api/internal/dns/powerdns.go
services/manager-api/internal/store/workflow_postgres.go
services/agent/cmd/hexdns-agent/main.go
services/agent/internal/reconcile/loop.go
services/agent/internal/renderer/renderer.go
services/agent/internal/apply/apply.go
services/agent/internal/state/state.go
services/manager-api/migrations/001_control_plane_foundation.sql
services/manager-api/migrations/003_change_workflow.sql
services/manager-api/migrations/022_durable_workflow_scheduler.sql
services/manager-api/migrations/024_workflow_execution_outbox.sql
services/manager-api/migrations/032_zone_change_sets.sql
services/manager-api/migrations/038_bff_encrypted_session_state.sql
deploy/lab/docker-compose.yml
deploy/onprem/docker-compose.vm1-management.yml
deploy/onprem/docker-compose.vm2-database.yml
deploy/onprem/docker-compose.vm3-dns-data-plane.yml
deploy/onprem/docker-compose.vm4-trust-ca.yml
scripts/ci/ci.sh
scripts/dev/lab-dns-smoke.sh
scripts/dev/lab-workflow-smoke.sh
scripts/dev/lab-agent-secure-smoke.sh
```

## Start here today

First five files:

1. `Makefile`
2. `docs/architecture/AS_BUILT_HEXDNS_V1.md`
3. `hexdns-console/src/lib/api/client.ts`
4. `hexdns-console/server/bff-session.mjs`
5. `services/manager-api/internal/api/server.go`

First three services to run:

1. `make lab-up` (lab stack)
2. `make lab-dns-smoke` (PowerDNS → Unbound → dnsdist)
3. `make lab-workflow-smoke` (approval → Manager provider → DNS)

First three DNS commands to learn:

1. `dig @127.0.0.1 -p 5300 corp.internal. SOA`
2. `dig @127.0.0.1 -p 5302 repo.corp.internal. A +tcp`
3. `dig @127.0.0.1 -p 5302 example.com. A +time=2 +tries=1`

First safe end-to-end workflow: run `make lab-workflow-smoke`, inspect the
change-request approval/execution evidence, then verify the disposable record
through dnsdist; teardown with `make lab-down`.

The five most important unresolved questions are the five listed in section 16:
clean-target ARM64 evidence, production PKI ownership/ceremony, Agent-only writer
fencing, independent observer/HA recovery design, and release/UAT/GA acceptance.
