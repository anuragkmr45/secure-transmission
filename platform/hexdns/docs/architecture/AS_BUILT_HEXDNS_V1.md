---
title: HexDNS Version 1 As-Built Architecture
status: current-sha-baseline
scope: HexDNS Version 1 at dd8d64790f7b958670e44a11031c146f7dda704d
owner_role: Principal Architect
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-16
supersedes: []
related_requirements: [TRD, FRD, NFR]
related_adrs: [ADR-0001, ADR-0002, ADR-0003, ADR-0004, ADR-0005, ADR-0006, ADR-0007]
---

# HexDNS Version 1 As-Built Architecture

## 1. Evidence boundary

This document describes executable source and active configuration at the reviewed SHA. It is not the target architecture and does not approve production readiness.

Evidence labels used here are `VERIFIED_CODE`, `VERIFIED_CONFIG`, `VERIFIED_SCHEMA`, `VERIFIED_TEST`, `VERIFIED_RUNTIME`, `DOCUMENTED_ONLY`, `PARTIAL`, `CONTRADICTED`, and `UNVERIFIED`.

After an authorized Docker Desktop restart and project-only stale cleanup, the bounded default `make ci` provides `VERIFIED_RUNTIME` for its included Dockerized unit, DNS/workflow/Agent integration, regression, HA and security smokes plus exact-project teardown. Browser UAT was explicitly skipped, and strict RC, recovery/PITR, production and GA execution remain `UNVERIFIED`.

## 2. Product boundary

HexDNS V1 contains:

- a React/TypeScript administration console;
- a Go Manager API;
- a Manager PostgreSQL control-plane database;
- a Go node Agent foundation;
- PowerDNS Authoritative backed by a separate PostgreSQL database;
- Unbound and dnsdist data-plane services;
- workflow, audit, backup, HA, DNSSEC, secure-DNS, and air-gap foundations.

SecureCommKit/HexShield runtime implementation is outside the current HexDNS program. The narrow ACME DNS-01 Manager API contract remains in scope.

## 3. As-built component graph

```mermaid
flowchart LR
    Browser[React console]
    BFF[Console BFF]
    Keycloak[Keycloak / OIDC provider]
    Manager[Go Manager API]
    ManagerDB[(Manager PostgreSQL)]
    Provider[PowerDNS HTTP API]
    PowerDNS[PowerDNS Authoritative]
    PowerDNSDB[(PowerDNS PostgreSQL)]
    Agent[Go Agent CLI and local HTTP server]
    AgentState[(staged / active / last-known-good files)]
    Client[DNS client]
    Edge[dnsdist]
    Resolver[Unbound]

    Browser -->|TLS, opaque secure cookie| BFF
    BFF <-->|authorization code, refresh, logout| Keycloak
    BFF -->|server-side bearer REST| Manager
    Manager -->|SQL transactions| ManagerDB
    Manager -->|normal direct-apply or workflow remote call| Provider
    Provider --> PowerDNS --> PowerDNSDB

    Agent -->|enroll, claim / renew, report| Manager
    Manager -->|desired state, server time and lease expiry| Agent
    Agent --> AgentState
    AgentState -. optional configured service actions .-> PowerDNS
    AgentState -.-> Resolver
    AgentState -.-> Edge

    Client -->|UDP/TCP 53| Edge
    Edge -->|AllRule resolver pool| Resolver
    Resolver -->|configured internal stub zones| PowerDNS
    Resolver -->|all other roots| Refused[REFUSED]
```

## 4. Current ownership

| State or operation | Current owner | Evidence | Classification |
|---|---|---|---|
| Users, roles, sessions, API tokens and OIDC subject bindings | Manager PostgreSQL | migrations 001, 002, 014 and 023 | `VERIFIED_SCHEMA` |
| Administrative zones and record values | Manager PostgreSQL | `zones`, `record_sets`, `record_values` | `VERIFIED_SCHEMA` |
| Workflow intent, approvals, decision-key reservations and execution history | Manager PostgreSQL | migrations 003, 004 and 020 | `VERIFIED_SCHEMA`, `VERIFIED_LAB` |
| Live authoritative RRsets | PowerDNS PostgreSQL through PowerDNS | PowerDNS provider and lab schema | `VERIFIED_CODE` |
| Routine PowerDNS record mutation | Manager compatibility path today; target is fenced Agent delivery | `/dns/apply` and workflow execution; on-prem fence policy permits only unmanaged bootstrap `create_zone` | `PARTIAL`, `VERIFIED_CODE` |
| Node daemon configuration intent | Manager node desired state | migration 005 and node APIs | `VERIFIED_SCHEMA` |
| Rendered node configuration | Agent local state directory | Agent renderer/apply packages | `VERIFIED_CODE` |
| Query routing | dnsdist and Unbound configuration files | lab and on-prem configs | `VERIFIED_CONFIG` |
| Observed authoritative state | No canonical store | health/replication projections do not form a complete observed model | `UNVERIFIED` |

## 5. Console

### 5.1 Runtime modes

The console has two explicit lanes. Development servers default to mock mode for local walkthroughs; production builds default to API mode and fail before bundling if mock authentication/data is enabled, the two mode variables conflict, or either value is invalid. Mock mode remains available only through an explicit development-server configuration. It creates no Manager bearer token and must issue zero `/api/v1/` requests. API mode does not silently substitute mock data for failed API requests.

Evidence:

- `hexdns-console/src/lib/api/config.ts:5-46`
- `hexdns-console/vite.config.ts:29-81`
- `hexdns-console/e2e/specs/mock-isolation.spec.ts:1-65`
- `hexdns-console/src/lib/api/queries.ts:27-54`

### 5.2 Authentication

API mode uses a same-origin BFF. The browser receives only an opaque short-lived session cookie; production names it `__Host-hexdns_session` and sets `HttpOnly`, `Secure`, `SameSite=Strict`, and `Path=/`. Production stores the local Manager bearer or Keycloak access/refresh/ID tokens in encrypted shared PostgreSQL BFF state keyed only by a hash of the opaque cookie. It adds only the current access credential to upstream Manager requests, strips browser-supplied `Authorization`, and requires exact-origin plus per-session CSRF proof for mutations. Login rotates the session; shared logout, refresh failure and upstream `401` revoke it across replicas. Process-local memory storage is an explicit production rollback override, not the normal path. The browser source no longer uses `hexdns.sessionToken` or any script-readable bearer store.

The opt-in OIDC path uses authorization code plus PKCE S256, one-time state/nonce, exact redirect/issuer/provider-origin checks and RS256 ID-token validation. The Manager independently validates RS256 access tokens for exact issuer, audience, authorized party and time claims, then resolves the signed issuer/subject through an explicitly provisioned active binding to an existing active HexDNS user. The username claim is not an identity-selection or authorization input. Database roles remain authoritative; provider group/role claims do not grant authorization. Local authentication and disabled OIDC remain the deployment defaults.

The BFF applies shared PostgreSQL fixed-window budgets to local login, OIDC initiation and bootstrap and a separate per-opaque-session budget to authenticated API traffic; logout remains available. Local login also consumes an independent account-derived budget. Defaults are 10 peer requests per 60 seconds, 10 account requests per five minutes, and 600 authenticated API requests per 60 seconds, with 20,000 live keys per limiter. Raw peers, accounts and opaque sessions are converted to domain-separated HMAC identifiers; expired windows are reclaimed and capacity or storage failure fails closed before credential/token forwarding. An active/retained HMAC bridge preserves one logical budget during bounded key rotation.

By default the direct socket peer is the network identity and forwarding headers are ignored. `HEXDNS_BFF_TRUSTED_PROXY_ADDRESSES` can opt in at most sixteen unique exact numeric last-hop proxy addresses. A matching proxy must overwrite `X-Forwarded-For` with exactly one bounded numeric client address on every `/api/` request; missing, malformed, chained or ambiguous values fail before Manager forwarding. Hostnames, CIDRs, broad networks, `Forwarded`, and multi-hop parsing are unsupported. No live proxy/link/HA qualification is claimed.

Evidence:

- `hexdns-console/server/bff-session.mjs`
- `hexdns-console/server/bff-session-store.mjs`
- `hexdns-console/server/oidc-client.mjs`
- `deploy/onprem/images/console-server.mjs`
- `deploy/onprem/docker-compose.vm1-management.yml`
- `hexdns-console/src/lib/api/client.ts`
- `hexdns-console/e2e/specs/bff-browser-session-contract.spec.ts`
- `hexdns-console/e2e/specs/bff-keycloak-session-security.spec.ts`
- `hexdns-console/server/bff-session.test.mjs`
- `services/manager-api/internal/identity/oidc.go`
- `services/manager-api/internal/store/oidc_binding_postgres.go`
- `services/manager-api/migrations/023_oidc_identity_bindings.sql`
- `services/manager-api/migrations/038_bff_encrypted_session_state.sql`
- `services/manager-api/migrations/039_bff_shared_rate_limits.sql`
- `services/manager-api/migrations/040_bff_account_rate_limits.sql`

Classification: `PARTIAL`, `VERIFIED_CODE`, `VERIFIED_SCHEMA`, `VERIFIED_TEST`, `VERIFIED_RUNTIME`. The bounded Keycloak/OIDC flow, durable binding, encrypted shared session/revocation custody, shared peer/account/API limits, active/retained HMAC bridge, opt-in exact trusted-proxy parser/enforcement, per-response executable CSP nonce, conservative exact-`invalid_grant` containment, its redacted post-commit event, action-specific OIDC browser reauthentication, and site-test-CA BFF-to-Manager mTLS pass. Exact source `ed86e21` passes all 41 migrations, PostgreSQL BFF 15/15, BFF/OIDC 92/92, and 143/143 browser/API/mock contracts. A separate exact-digest Keycloak 26.7.0 lab journey verifies confidential-client authentication with a random per-run secret delivered only through a private mode-`0400` BFF file, authorization code with PKCE S256, stale-write denial before Manager transport, password-only same-subject step-up, deliberate mutation retry, replacement refresh, CA-validated dedicated BFF client-certificate Manager authorization through a durable binding, encrypted least-privilege PostgreSQL custody, logout-only provider revocation, and zero browser bearer/localStorage/sessionStorage exposure. The Manager rejects the same CA-trusting request without a client certificate, and Manager/BFF private-key volumes are isolated. That journey still uses generated fixture credentials, single instances, and a browser-side laboratory BFF chain accepted with `ignoreHTTPSErrors`. Dynamic style attributes retain one isolated CSP exception. Accepted production OIDC-secret and client-certificate provisioning/rotation/revocation, CA rollover, event operations, real reverse-proxy/link/HA acceptance, database failover/load/key-rotation drill, accepted subject-verification ceremony, group/role mapping, provider MFA ceremony, local-auth/direct-Manager action reauthentication, independent broad UAT, and production acceptance do not exist.

Commit `f5d3595` additionally requires the BFF Manager client private key to be a bounded non-empty owner-only regular file opened without following a final symbolic link. Expected-red custody selection was 1/4, corrected selection is 4/4, and the full-layout BFF/OIDC unit set is 67/67. Exact reviewed source `8ebca251` passed frontend aggregate 143/143, live confidential Keycloak/Manager mTLS, complete security, and stable regression including scheduler 61/61, making the guard bounded `VERIFIED_RUNTIME` in the same-daemon/lab context. This is not clean-target offline, broader independent identity QA/UAT, or production certificate-lifecycle evidence. The site trust plane, SecureCommKit, or HexShield integration still owns issuance, delivery, renewal, revocation, and CA rollover; HexDNS ACME DNS-01 owns only an authorized proof record.

### 5.3 Record editor

At the immutable product baseline, the zone record drawer calculated risk in the browser but always called direct record CRUD in API mode. Its success message could state either "Record applied" and "Propagated" or "Submitted for approval," although the called endpoint only mutated Manager control-plane data.

The T0380 current-worktree candidate replaces that copy with Manager-created/updated/disabled outcomes, labels the browser risk value as an estimate that does not select a workflow, removes unsent reason/ticket controls, and gives edit/disable controls explicit accessible names. API-mode create/edit/disable still calls only CRUD; separately authorized publish controls remain distinct. The contract passes within the 142/142 exact same-daemon Docker aggregate; independent QA and live publication evidence remain open.

CRUD is distinct from the separate `/api/v1/dns/apply` compatibility command exposed by the same page's publish controls. CRUD requires `records:write`; direct apply requires `dns:apply`, an idempotency key and the direct-apply feature flag, and may call the configured provider. In the on-prem signed/fenced profile, direct apply is further limited to an unmanaged bootstrap `create_zone`; steady-state zone/RRset actions fail with `DIRECT_DNS_APPLY_AGENT_REQUIRED`. Workflow execution is a third path with approval and execution guards. A Manager record status of `active` is not independently verified serving-state Active.

Evidence:

- `hexdns-console/src/routes/_app.zones.$id.tsx:700-790`
- `services/manager-api/internal/api/server.go:468-471`
- `services/manager-api/internal/api/server.go:771-850`
- `services/manager-api/internal/api/server.go:2079-2157`
- `hexdns-console/e2e/specs/record-publication-truth.spec.ts`

Classification: `PARTIAL`, `VERIFIED_TEST`, `UNVERIFIED_RUNTIME`.

### 5.4 Workflow UI contract differences

The workflow UI contains the real change-request path. Current field and action differences include:

- T0369 aligns console scheduling with Manager `scheduledFor`, Approved-only timing persistence, bodyless unschedule/execute and future-time eligibility. B0015 now gives the console truthful durable-queue copy and adds an optional Manager worker; final independent endpoint QA, stable regression and real-role UAT remain open.
- approval and rejection now send `note`; focused Manager and browser contract tests cover the exact optional-body/strict-decoding boundary.
- `/requests/:id` is nested below the requests page and the parent now renders its `Outlet` outside the exact `/requests` path. Direct navigation, list-link navigation, preserved list-tab state, breadcrumb return and local unknown-ID behavior pass the maintained browser contract.
- the B0024 current-worktree candidate makes request detail fail closed across three source states: unresolved Manager collection loading, sanitized Manager collection failure with explicit retry, and an unknown ID only after a successful collection response. Each non-loaded state hides approval, rejection and rollback controls; the browser contract passes in the exact Docker aggregate.
- B0002/T0375 corrects request-detail approval/rejection copy and the maintained intercepted browser contract proves those controls emit no schedule, execute or run-due call. T0366/T0378 distinct real-role UAT passes at bounded scope; T0378 additionally records one direct PowerDNS UDP/TCP authoritative answer after the workflow execution, without claiming dnsdist/Unbound/fleet or production convergence.
- T0385 now has a current-worktree parity candidate: Manager source/OpenAPI expose canonical `type`, restrictive `scopes`, and Manager-computed effective `permissions`; the frontend strictly decodes that shape and request decision controls require the relevant permission. The full pinned Manager suite and exact Docker aggregate pass, but independent QA, custom-role/live-object scope and T0388 security evidence remain pending, so the task is not Done.
- B0016 now has a current-worktree presentation candidate: in API mode, Security & Compliance renders only Manager compliance-summary/audit-integrity fields and workflow request evidence renders only returned request metadata. Fixed scores, login/token identities, HSM/restore/export/co-signer claims and generated SHA-256/Blake3/Merkle/WORM/retention proof remain confined to explicitly labelled mock walkthrough mode. The exact Docker aggregate passes, while independent QA, production retention/anchoring and attestation remain unavailable, so B0016 is not Done.

Approval/rejection accepts a zero-byte body or `{}`, rejects whitespace-only and other malformed JSON, top-level `null`, null/non-string `note`, unknown fields and trailing values, and limits the encoded body to 32 KiB. Unknown JSON fields on other decoded Manager bodies are rejected by their existing decoders.

Authentication and route-level RBAC are evaluated before decoding; requester-principal separation remains authoritative on the server after strict decoding. A successful approval or rejection atomically inserts a principal-scoped key into `workflow_decision_keys` with the decision and audit transaction; same-principal reuse across a session and an owned API token returns a workflow-specific non-mutating conflict. This is durable conflict-only suppression, not retained response replay. Frontend convenience gating and sanitized error presentation do not replace Manager authorization.

The current scheduling implementation accepts one non-null JSON object no larger than 32 KiB with exactly one `scheduledFor` member. Empty, malformed, trailing, duplicate, unknown, wrong-type and non-object payloads fail closed. Unschedule, execute and `run-due` reject every supplied body byte. The scheduled-list `due` query may occur at most once and must be exactly `true` or `false`; empty, repeated, padded or case-variant values are invalid. Schedule and unschedule use state-conditional database updates, and scheduling atomically creates or resets a durable PostgreSQL job. The disabled-by-default Manager worker uses expiring claims, stable execution keys, per-zone order, bounded retry, terminal dead-letter state and restart reconciliation. Execution start transactionally rechecks the expected status, exact scheduled time and due condition before changing state and invoking the provider. Execution idempotency keys are globally scoped across requests and principals. A successful terminal manual execution replayed with the same key and change-request path returns the retained response without another provider call; other reuse remains conflict-only. The `run-due` compatibility batch remains conflict-only per item, rechecks each scanned item and returns per-item outcomes under an outer 200, with a failed completion audit if any item fails.

For schedule, unschedule and execute in API mode, the console does not treat a mutation response by itself as success. It performs a GET-only refresh and requires Scheduled at the same instant, Approved with no scheduled time, or Executed respectively. Status 0, 408, 5xx and contradictory 2xx envelopes enter the same reconciliation path without retrying the mutation or minting a new idempotency key. Definitive 4xx responses render bounded generic copy. Only an exact echo of the browser-generated request ID may be shown. A mismatch or failed refresh leaves only that request's mutation controls locked. These locks live in component memory and disappear on reload/restart, so they are not durable timeout recovery.

Evidence:

- `services/manager-api/internal/api/server.go:1022-1105`
- `services/manager-api/internal/api/server.go:1585-1610`
- `services/manager-api/internal/api/server.go:2918-2965`
- `services/manager-api/internal/api/server_test.go:470-625`
- `services/manager-api/internal/api/workflow_decision_security_test.go`
- `services/manager-api/internal/store/workflow_postgres.go:821-947`
- `services/manager-api/migrations/020_workflow_decision_idempotency.sql`
- `hexdns-console/e2e/specs/workflow-decision-contract.spec.ts`
- `hexdns-console/src/routes/_app.requests.tsx`
- `hexdns-console/src/routeTree.gen.ts`
- `services/manager-api/internal/api/workflow_schedule_security_test.go`
- `services/manager-api/internal/store/store.go`
- `services/manager-api/internal/store/workflow_postgres.go`
- `services/manager-api/openapi/openapi.yaml`
- `hexdns-console/src/lib/api/client.ts`
- `hexdns-console/src/routes/_app.workflows.tsx`
- `hexdns-console/e2e/specs/workflow-schedule-contract.spec.ts`

Classification: `CONTRADICTED`.

### 5.5 Source and evidence badges

The immutable baseline used one overloaded badge vocabulary for data origin, freshness and capability. It also hard-coded claims such as `Live`, `PowerDNS authoritative`, `indexed live`, `agent heartbeats live` and `hash-chained audit log`, and an unregistered route silently fell back to mock.

The T0445 current-worktree candidate separates origin (`api`, `mock`, `static`) from evidence (`observed`, `stale`, `historical`, `unverified`, `foundation`). Registered API operational routes are Unverified because the Manager response timestamp is creation time for the HTTP envelope, not an observation time for the underlying control-plane or DNS serving state. Audit is Historical; capability surfaces are Foundation; settings are Static / Foundation; unknown routes are Static / Unverified. Mock routes are Walkthrough / Unverified and do not call Manager.

Freshness classification fails closed when observation time or policy is missing/invalid, permits 60 seconds of future clock skew, treats the exact age threshold as Observed and one millisecond beyond it as Stale. Only API / Observed metadata can satisfy the candidate helper for a dependent dangerous action. That helper is not authorization and is not yet wired across mutation surfaces; Manager RBAC remains authoritative.

Evidence:

- `hexdns-console/src/components/app/sourceMetadata.ts`
- `hexdns-console/src/components/app/SourceBadge.tsx`
- `hexdns-console/e2e/specs/source-freshness.spec.ts`
- `hexdns-console/e2e/specs/mock-mode-contract.spec.ts`
- `hexdns-console/e2e/fixtures/endpointMatrix.ts`

Classification: `PARTIAL`, `VERIFIED_CODE`, `VERIFIED_TEST`, `UNVERIFIED_RUNTIME`.

## 6. Manager API

### 6.1 Process

The Manager uses Go's standard `net/http` router. Startup requires PostgreSQL, constructs the configured DNS provider, initializes optional PKI/signing/encryption facilities, and starts HTTP or TLS listeners.

Evidence:

- `services/manager-api/cmd/hexdns-manager/main.go:29-211`
- `services/manager-api/internal/api/server.go:384-570`

### 6.2 Safe defaults

Direct DNS apply, workflow execution, scheduling, rollback, topology apply, restore, PKI, desired-state signing, desired-state expiry enforcement, TSIG encryption, backup encryption, enterprise identity, MFA, DNSSEC, and secure DNS are disabled by default. Metrics are enabled and unauthenticated by default.

Evidence: `services/manager-api/internal/config/config.go:124-226`.

### 6.3 Authentication and authorization

Local passwords use bcrypt. Random bearer session/API tokens are stored as SHA-256 hashes. Manager middleware performs authoritative RBAC; frontend gates are convenience only.

Evidence:

- `services/manager-api/internal/auth/auth.go:15-135`
- `services/manager-api/internal/api/server.go:592-643`
- `services/manager-api/internal/rbac/rbac.go:3-272`

Classification: `VERIFIED_CODE`.

### 6.4 Record CRUD transaction boundary

Record CRUD validates and commits Manager database state plus audit in a Manager PostgreSQL transaction. It does not call the DNS provider.

```mermaid
sequenceDiagram
    participant UI
    participant Manager
    participant DB as Manager PostgreSQL
    participant PDNS as PowerDNS
    UI->>Manager: POST/PATCH record
    Manager->>DB: transaction: record + audit
    DB-->>Manager: committed
    Manager-->>UI: stored record
    Note over PDNS: no provider call
```

### 6.5 Direct publish

`POST /api/v1/dns/apply` reads Manager state and calls PowerDNS when the direct-apply feature flag is enabled. If signed, expiring Agent delivery fences are required, only an unmanaged bootstrap zone-create remains in this compatibility lane; normal zone/RRset provider writes are denied before planning or dispatch. The remote PowerDNS mutation and Manager audit/result cannot share one database transaction.

Classification: `VERIFIED_CODE`.

### 6.6 Workflow execution

The workflow supports draft, submission, risk, approval, quorum, scheduling, sequential multi-item execution, stale-diff blocking, and optional rollback. Scheduling and durable-job creation share one PostgreSQL transaction. When `HEXDNS_ENABLE_WORKFLOW_SCHEDULER`, workflow DNS execution, and `HEXDNS_ENABLE_WORKFLOW_SCHEDULER_WORKER` are all enabled, a resident Manager worker claims due jobs with expiring tokens, preserves per-zone order, reuses a stable execution identity, retries bounded pre-execution transient failures and reconciles restarts. Unexpired claims are never recovered by another worker. An expired claim may be retried only while the request is still the same Scheduled generation; a crash after execution entered Executing is dead-lettered for operator reconciliation rather than blindly replayed. `run-due` remains a separately authorized compatibility scanner.

The B0011 candidate adds a separate workflow provider-dispatch outbox. Execution atomically compare-and-sets the request, inserts its execution ledger and `pending` outbox payload, persists the Manager desired-state projection, and appends audit/workflow events before any provider call. The handler then marks the row `dispatching`, inserts one durable attempt record, and invokes the configured provider synchronously. Known outcomes finalize the outbox, attempt, request, and execution ledger together; PowerDNS mutation response loss and post-provider Manager finalization failure become `ambiguous`. Startup recovery fails stale `pending` rows without inventing an attempt and marks an existing stale `dispatching` attempt ambiguous without provider replay. Later bounded checkpoints add Manager issuance history, an Agent inbox, per-node monotonic generation/high-water, a renewable oldest-generation task and authorized audited Manager retry/supersede for poison quarantine. Commit `4767cbe` requires exact structured provider read-back for workflow zone/record mutation success; commit `11297e7` reuses the record verifier for compatibility direct apply and workflow rollback and persists rollback evidence. Unavailable or mismatched state remains ambiguous without replay or false success.

Commit `bb9a576` and migration 033 add a second, zone-scoped compatibility fence. Covered direct/workflow/rollback record, compatibility zone update/delete/create and ACME present/cleanup paths persist a `dispatching` reservation under the same zone-row lock used by first change-set opt-in. Complete Manager-state, zone-metadata and intended provider-state hashes bind the call; exact read-back closes success, while remote/local uncertainty leaves an unresolved `ambiguous` row and later mutations receive a conflict instead of replaying. Startup only changes stale `dispatching` to `ambiguous`. Commit `c68820b` and migrations 034–035 add authorized unresolved inventory plus one safe recovery transition: a fresh exact same-provider RRset/zone presence-or-absence observation may atomically mark the retained attempt succeeded, release the reservation and append an immutable actor/reason/idempotency decision. Commit `7bfe00b` and migration 036 route DNSSEC enable/disable through the same reservation, bind canonical DNSSEC state plus Manager zone metadata, require both provider DNSSEC status and zone-metadata read-back, and retain an exact successful response for read-only idempotent replay. Commit `c4c633c` brings governed workflow zone creation into the reservation: `RecordExecutionStart` creates the Manager zone and commits its generated UUID in the resolved outbox before dispatch, then the provider path requires exact zone-metadata read-back. Commit `88b413d` preserves the audit UUID boundary for system, direct-user and API-token actors. Mismatch, provider unavailability, persistence ambiguity and a wrong configured provider remain quarantined; there is no force-clear or mutation retry. This is still not the target asynchronous fenced delivery protocol: the Agent/PowerDNS writer does not enforce a zone generation/epoch/fencing token. Independent observer/quorum, DNSSEC key rollover/custody proof and newer-generation recovery remain absent.

Manual successful execution replay is now retained by the workflow outbox; approval/rejection response replay and scheduler batch response replay remain outside this bounded slice, and no worker heartbeat extends a long-running scheduler claim.

Evidence:

- `services/manager-api/internal/api/server.go:870-1483`
- `services/manager-api/internal/api/server.go:2219-2410`
- `services/manager-api/internal/api/workflow_scheduler.go`
- `services/manager-api/internal/store/workflow_scheduler_postgres.go`
- `services/manager-api/internal/store/workflow_postgres.go:525-1028`
- `services/manager-api/migrations/033_zone_provider_mutation_fence.sql`
- `services/manager-api/migrations/036_zone_provider_mutation_idempotency.sql`
- `services/manager-api/internal/api/dnssec_provider_fence.go`
- `services/manager-api/internal/store/zone_provider_mutation_postgres.go`
- `services/manager-api/migrations/022_durable_workflow_scheduler.sql`
- `services/manager-api/migrations/024_workflow_execution_outbox.sql`
- `services/manager-api/migrations/025_workflow_execution_attempts.sql`
- `services/manager-api/internal/api/workflow_recovery.go`
- `services/manager-api/internal/workflow/workflow.go`

### 6.7 RRset correctness boundary

#### 6.7.1 ACME record-mutation retry boundary

The compatibility ACME DNS-01 present/cleanup path now derives a bounded
provider-fence idempotency key from the operation, normalized RRset owner and
caller key. An exact successful retry returns the retained verified provider
read-back without redispatch; one stale-cleanup request can process multiple
challenge owners without reusing one durable key. This closes duplicate
provider dispatch within the synchronous compatibility lane only. The ACME
path still has no asynchronous generation/outbox, Agent-only writer cutover,
independent authoritative observation, or end-client propagation proof.

Evidence:

- `services/manager-api/internal/api/server.go:2875-2950`
- `services/manager-api/internal/api/acme_dns01_test.go:28-104`
- `services/manager-api/internal/api/acme_dns01_test.go:445-548`
- `services/manager-api/migrations/033_zone_provider_mutation_fence.sql:1-64`

Classification: `VERIFIED_CODE`, `VERIFIED_TEST`, `PARTIAL`.

The Manager schema correctly separates a record set from its values, while compatibility APIs still expose scalar values. PowerDNS mutations operate on complete RRsets. The B0010 work groups the current active Manager projection by canonical owner/type with one TTL and a sorted unique value set before whole-zone/direct upsert. Direct/workflow/rollback single-value removal sends `REPLACE` with remaining siblings or `DELETE` only when none remain; sequential same-RRset workflow items project prior successful desired mutations, and cross-zone projection is rejected. The ACME DNS-01 path continues to gather sibling TXT values before replacement. A versioned Manager-only `hexdns-dns-v1` canonicalizer produces deterministic RRset and complete-zone SHA-256 hashes with stable golden vectors for all supported record types and rejects structurally ambiguous zone snapshots. Commit `4767cbe` extends it with zone-bound present/absent RRset state and zone-metadata hashes; commit `11297e7` consumes the RRset state hash through one verifier for compatibility direct, workflow, and rollback record mutation.

Commit `29178d9` adds persisted Manager-only optimistic concurrency. Migration 032 creates the current per-zone projection and append-only change-set ledger. `GET /api/v1/zones/{id}/desired-state` returns either a deterministic unmanaged generation-zero baseline or the verified managed projection. The default-disabled `POST /api/v1/zones/{id}/change-sets` accepts at most ten complete replace/delete RRset operations, requires exact expected generation/hash and idempotency, validates CNAME, SOA and delegation invariants, then atomically records the complete result at exactly the next generation. A no-op does not increment, an exact replay returns the retained result, a stale precondition or key reuse conflicts, and stored-projection or underlying-record drift fails closed. The first real change opts the zone in and routine Manager CRUD/workflow/direct/ACME write paths are then fenced from that zone.

The change-set endpoint remains only the Manager desired-state stage of ADR-0022: it performs no PowerDNS call and creates no outbox, Agent delivery, serving serial, activation, independent observation or recovery state. Migration 033 separately serializes covered compatibility provider calls—including ACME and compatibility zone operations—with first opt-in and quarantines uncertainty. Migration 034 adds only exact same-provider success reconciliation for an ambiguous attempt, while migration 035 repairs the historical metadata-hash shape without rewriting migration 033. Migration 036 adds bounded idempotency and exact successful replay for fenced DNSSEC enable/disable. Commit `c4c633c` separately adds governed workflow zone creation to the same reservation with its generated Manager UUID committed in the workflow outbox before provider dispatch. PostgreSQL and PowerDNS still cannot commit atomically, and there is no per-zone Agent epoch/lease/fence or independently observed DNS convergence.

Evidence:

- `services/manager-api/internal/api/server.go:2146-2176`
- `services/manager-api/internal/api/server.go:2311-2490`
- `services/manager-api/internal/api/server.go:2563-2808`
- `services/manager-api/internal/api/rrset_preservation_test.go`
- `services/manager-api/internal/dns/canonical.go`
- `services/manager-api/internal/dns/canonical_test.go`
- `services/manager-api/internal/dns/powerdns.go:155-168`
- `services/manager-api/internal/api/zone_change_set.go`
- `services/manager-api/internal/store/zone_change_set.go`
- `services/manager-api/internal/store/zone_change_set_postgres.go`
- `services/manager-api/migrations/032_zone_change_sets.sql`
- `scripts/dev/lab-zone-change-set-qa.sh`

Classification: `PARTIAL`, `VERIFIED_CODE`, `VERIFIED_SCHEMA`, `VERIFIED_TEST`, `VERIFIED_POSTGRESQL`, `UNVERIFIED_SERVING_RUNTIME`.

Evidence:

- `services/manager-api/migrations/001_control_plane_foundation.sql:109-143`
- `services/manager-api/internal/api/server.go:2299-2305`
- `services/manager-api/internal/api/acme_dns01.go:471-502`

Classification: `PARTIAL` and a correctness blocker.

## 7. Agent

### 7.1 Process modes

The B0012 current-worktree candidate changes the no-command process and explicit `run` command to start the local health/preflight/metrics server and a supervised desired-state loop together. The explicit `poll-once` command remains available. The loop polls immediately, uses bounded jitter plus exponential retry, and shuts down through context cancellation on `SIGINT` or `SIGTERM`. Agent configuration now fails closed for a plain HTTP Manager URL unless the disposable-lab-only `allowInsecureHTTP=true` / `HEXDNS_AGENT_ALLOW_INSECURE_HTTP=true` compatibility flag is explicit; the default is false and the on-prem VM3 profile remains explicit HTTPS/mTLS.

Evidence:

- `services/agent/cmd/hexdns-agent/main.go:30-129`
- `services/agent/internal/service/service.go:16-38`

Classification: `PARTIAL`.

### 7.2 Reconciliation sequence

Each reconciliation first retries any locally persisted unacknowledged apply result, then claims the oldest eligible desired-state task with `POST /api/v1/agent/desired-state/claim`. HTTP `204` means the queue is currently idle. The Agent fails closed unless the response has a task ID, bounded opaque claim token, parseable Manager `serverTime` and lease expiry, positive attempt/generation, nonce and config version. Task ID, token, Manager time, expiry and attempt are transport metadata excluded from desired-state JSON and therefore from its signature. The Agent derives a conservative local monotonic deadline by subtracting `serverTime` from the Manager expiry and adding that bounded window to the local request start; missing/malformed, non-positive, excessive or response-transit-expired windows fail closed without a host-wall-clock comparison. For a complete lease, the Agent immediately starts a renewal coordinator. It calls `POST /api/v1/agent/desired-state/claim/renew` near half the remaining local lifetime, retries transient failures inside the current lease, requires the same task with both a strictly advancing Manager expiry and local deadline, and cancels validation, service actions and DNS probes only after actual local deadline expiry or an invalid renewal. The Agent then optionally verifies signature/expiry and checks exact node scope. Signed or expiry-enforced operation also requires a positive generation. For an envelope with a nonce and config version, it computes a SHA-256 over canonical desired content and atomically persists a `received` inbox entry with the generation, advancing the per-node highest-seen generation before reading disk state, rendering, validation or node mutation. Older generations, generation zero after a positive high-water and a different identity reusing the same generation fail closed. It then checks persisted and on-disk version state, renders staged configuration, validates manifests and configured services, atomically marks both the inbox entry and pending apply as `applying`, promotes files when allowed, invokes optional service actions, runs DNS probes, optionally rolls back, marks last-known-good, atomically retains completion/rejection plus its terminal report and claim token, stops renewal, and attempts Manager delivery. Manager acknowledgement is persisted before the pending outbound result is cleared; acknowledgement also removes the top-level raw claim token from retained inbox result JSON while preserving non-secret terminal evidence. The signed desired-state nonce is the stable result delivery identity. Exact terminal historical replay with the same claim token is a no-op; a late token invalidated by re-claim or the same identity with different generation, config version or canonical content hash fails closed. Completed and dry-run versions are not repeated. An interrupted received delivery resumes after restart, while an interrupted apply recovers without reactivation only when the active manifest and LKG marker both match the pending version. Uncertain disk/state combinations fail closed.

Commits `747e3a3` and `00901ab` narrow the activation-success boundary. `requireDNSProbeSuccess` defaults to true. For polled real apply, the Manager now validates, stores and signs `activationProbes` with the desired-state generation. After staged rendering but before active-file promotion or service action, the Agent requires that delivered list to contain at least one valid required probe. After promotion, every required result must pass and at least one required result must exist before last-known-good or terminal success. Restart recovery and an active-version no-op terminal delivery rerun the same signed expectations. Safe dry-run remains non-mutating and reports the probe phase as skipped. The local probe file remains for manual/periodic diagnostics; an explicit false setting remains available for bounded transport/render laboratories and does not constitute activation evidence. The expectations are API-supplied rather than derived from an approved RRset/hash/serial, answer matching permits additional answers, and the mutating Agent remains the observer.

Commit `142f0f3` and migration 037 add an opt-in per-zone control-channel fence to this sequence. For selected already-managed zones, the Manager resolves the exact zone generation/hash, assigns the zone permanently to one enrolled `auth-primary` node, advances a positive per-zone token, binds fixed initial zone/recovery epochs and the desired-state issue/expiry window into the Ed25519-signed envelope, and revalidates the node, zone projection and sequence in the final desired-state persistence transaction. The Agent requires signature and expiry enforcement plus matching primary role/scope, then persists the normal receipt and every supplied per-zone high-water before mutation. A stale/reused token, lower generation/epoch, or changed hash at the same generation fails before render or activation. This is opt-in anti-replay metadata, not PowerDNS writer-lease enforcement or cross-node promotion.

Evidence: `services/agent/cmd/hexdns-agent/main.go`, `services/agent/internal/reconcile/guard.go`.

### 7.3 Persistence and activation

The Agent stores credentials plus active/LKG/pending/attempt metadata, a per-node highest-seen desired-state generation, opt-in per-zone delivery-fence high-water state, at most one serialized unacknowledged outbound apply result, and a bounded delivery inbox under its configured state directory. The inbox retains at most 1,024 entries; each terminal result is limited to 256 KiB. At capacity, the Agent removes up to the oldest 256 Manager-acknowledged terminal entries, reduces the ledger toward 768 entries, and retains a cumulative count, last-pruned time and chained SHA-256 summary before appending the new receipt. It refuses to compact unresolved, unacknowledged, corrupt or claim-bearing evidence. `state.json` replacement uses a `0600` temporary file, file sync, atomic rename and directory sync, and does not follow an existing destination symlink. This is integrity/durability hardening, not encryption-at-rest, an authenticated audit chain, hardware-backed monotonic state or protection against privileged file rollback. Promotion moves files beneath that state directory. Polled required probes are now part of the signed desired state, but their content is operator/API supplied rather than derived from the desired RRset/hash and the Agent is not an independent non-writer observer. A passing probe therefore cannot by itself prove that the new desired content activated. No production container/systemd unit, typed activation gateway or installation into daemon `/etc` paths exists.

Classification: `PARTIAL`.

### 7.4 Bounded delivery safety and remaining gaps

The current implementation persists local pending/attempt/reconcile metadata, one outbound apply result and a bounded inbox through temporary-file `fsync`, atomic rename and directory `fsync`, and it implements a continuous jittered retry loop. Migration 026 gives Manager apply results a per-node unique delivery identity: an exact terminal replay returns the original row without another success audit, while changed content returns `409`. Migration 027 retains each newly issued Manager desired-state envelope append-only in the same transaction as latest-state replacement and audit, then requires an identified apply result to belong to the authenticated node and match the issued config version. Unknown, cross-node, mismatched and changed-replay results fail `409` and append a redacted denial audit. Commits `9fc3efd` and `6b47480` make the claim-bound path the default and purge acknowledged raw tokens from retained inbox evidence; commit `0c95da6` later removes the migration-only compatibility switch so identity-free/tokenless results are always audited `409` denials. Expansion can backfill only the single latest pre-027 envelope still provable. Commit `da94092` adds the Agent receipt side: exact delivery/config/content binding, receipt before disk/render/validation/mutation, `received -> applying -> completed|rejected` transitions, restart resumption, retained terminal results and acknowledgement time, capacity/result-size fail-closed behavior, and aggregate-only diagnostics. Migration 028 and commit `304b7ec` then add an atomic per-node Manager generation allocator, signature binding, positive immutable issuance generations, a latest projection that rejects stale concurrent replacement, and an Agent highest-seen generation persisted with the receipt before mutation. A different delivery is blocked while an earlier entry remains `received` or `applying`; an exact older terminal replay is ignored and retry requires a newly issued generation.

Migration 029 and commit `fe8ea40` add one mutable delivery task over each immutable issuance. New tasks, latest-state projection, issuance history and audit commit together. The Manager claims only the oldest eligible per-node generation, stores the SHA-256 claim-token hash rather than the raw token, uses a fixed five-minute lease, recovers expiration through deterministic backoff, and dead-letters the task after five expired attempts. Re-claim invalidates a late worker. A valid terminal result atomically marks the task delivered with the config-apply, node-state and audit transaction; exact response-loss replay returns the retained result. A reported terminal failure is acknowledged as delivered rather than retried, so poison retries cover workers that disappear before reporting. Deterministic migration backfill marks matching historical applies delivered, the latest remaining envelope pending and older unapplied envelopes superseded.

Migration 030 and commit `a1762f7` add bounded node delivery operations. `nodes:read` lists sanitized task metadata without claim material. `nodes:desired_state`, an idempotency key and a strict retained reason can retry or supersede only a current dead letter. Retry resets it to pending attempt zero; supersede skips it terminally. The task transition, exact task/node-bound append-only disposition and redacted hash-chained audit append share one PostgreSQL transaction. This is an authorized operator decision, not independent proof of prior non-activation.

Commit `7a6a469` adds node-authenticated renewal of that exact live task/token lease. Manager assigns an absolute expiry five minutes from its current UTC clock, stores and compares only the existing SHA-256 token hash, and commits expiry update plus redacted old/new-expiry audit in one transaction. The response contains no token. Commit `ff01a66` adds Manager `serverTime` to claim and renewal responses and makes the Agent derive a conservative monotonic deadline from the Manager-authored window plus local request start. It accepts deliberately far-skewed Manager timestamps when the window is valid and rejects missing/malformed, non-positive, excessive or transit-expired windows. Agent renewal starts before verification, repeats near half-life, retries transient failures within the last acknowledged local deadline, cancels an in-flight request on orderly stop and stops before terminal acknowledgement. Lease loss forces the health gate to fail and enters the configured rollback path after promotion; when rollback is disabled or fails, local serving state can remain uncertain and no successful terminal result is sent.

This is not the complete ADR-0023/ADR-0024 protocol. The implemented renewable claim remains a node delivery lease, not a PowerDNS writer lease. Commit `142f0f3` and migration 037 add a narrower opt-in per-zone generation/hash/epoch/token projection and Agent high-water: fenced envelopes require signing, expiry and primary role/scope, tokens advance monotonically for one permanently assigned node, and final persistence revalidates the current zone projection and sequence. Epochs are initialized but cannot yet transition; there is no cross-node promotion, renewable zone lease, non-overlap/hard-fence proof, gateway enforcement, general Agent-inbox repair or independent DNS read-back. Commit `0c7a428` only prevents permanent capacity exhaustion when enough terminal entries are already Manager-acknowledged; malformed state, unresolved work, unacknowledged results and ambiguous activation still block. The same-file prune and per-zone high-water are diagnostic/durable rather than authenticated, hardware monotonic or rollback-resistant. PowerDNS does not validate either the transport claim or the new fence token. Inter-host wall-clock skew is removed from the Agent deadline calculation. Commit `42353d0` additionally compares each Manager lease wall sample with process-local monotonic elapsed time; drift above five seconds latches claim/renewal unsafe, returns audited no-store `503` before store mutation, fails readiness and exposes a metric plus critical alert. Commit `bf3f717` proves a live claim remains claimed with the same attempt and claim-hash presence through one scoped Manager container restart against the same PostgreSQL primary; a competing claim gets `204`, and the original token renews. The clock guard is still sampled only on claim/renewal and resets at process restart; the restart journey does not prove UTC correctness, trusted-source health, boot accuracy, multi-Manager consistency, database failover or interrupted-migration recovery. Commit `0c95da6` permanently retires the unleased transport: the authenticated legacy GET is an audited no-store `410` tombstone, and identity-free or tokenless terminal results receive audited no-store `409` without delivery-state mutation; no configuration can restore either path. Manager must be upgraded before Agent because a new Agent intentionally rejects an older Manager response without `serverTime`. Manager node-generation and zone-token allocation are separate from final projection/ledger storage, so safe gaps are allowed. A failed accepted generation stays above the high-water and must be retried as a newer issuance. Invalid-signature or wrong-scope input is rejected before insertion rather than retained as an inbox rejection, unfenced config-only desired state remains available, signature/expiry enforcement remains optional in the default profile, generation-zero compatibility is accepted only before the first positive generation, legacy nonce-less reconciliation and manual render/apply/rollback remain outside the inbox, and the permission-restricted state file—including a raw claim token while acknowledgement is pending—is neither encrypted nor rollback-resistant. Plain HTTP is no longer an implicit Agent compatibility path: only a fixture that explicitly sets `allowInsecureHTTP=true` may use it, and that setting is not production transport evidence.

Evidence:

- Required local observation does not close ADR-0025: it is neither content-derived nor performed by an independent non-writer observer and does not establish primary read-back, secondary quorum or resolver convergence.
- `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-05/AGENT_REQUIRED_DNS_OBSERVATION_IMPLEMENTATION.md`
- `services/manager-api/migrations/027_node_desired_state_deliveries.sql:1-59`
- `services/manager-api/migrations/028_node_desired_state_generations.sql:1-88`
- `services/manager-api/migrations/029_node_desired_state_delivery_tasks.sql:1-94`
- `services/manager-api/migrations/030_node_desired_state_delivery_dispositions.sql`
- `services/manager-api/migrations/037_node_zone_delivery_fences.sql`
- `services/manager-api/internal/store/node_zone_delivery_fence_postgres.go`
- `services/manager-api/internal/api/node.go:366-422`
- `services/manager-api/internal/store/node_delivery_postgres.go`
- `services/agent/cmd/hexdns-agent/desired_state_lease.go`
- `services/manager-api/internal/api/node.go:466-492`
- `services/manager-api/internal/store/node_delivery_postgres.go:1-137`
- `services/manager-api/internal/store/node_delivery.go`
- `services/manager-api/internal/api/node_delivery_operations_test.go`
- `services/manager-api/internal/store/node_postgres.go:369-393`
- `services/manager-api/internal/store/node_postgres.go:485-535`
- `services/manager-api/internal/store/node_postgres.go:659-700`
- `services/manager-api/internal/api/node.go:536-574`
- `services/manager-api/internal/api/agent_apply_result_idempotency_test.go:75-166`
- `services/manager-api/internal/api/agent_lease_clock.go:9-115`
- `services/manager-api/internal/api/agent_lease_clock_test.go`
- `services/manager-api/internal/api/node.go:556-630`
- `services/manager-api/internal/api/ops.go:263-267`
- `services/manager-api/internal/api/ops.go:543-548`
- `services/manager-api/internal/observability/observability.go:120-132`
- `services/manager-api/internal/observability/observability.go:204-215`
- `services/agent/internal/state/inbox.go:19-245`
- `services/agent/internal/state/state.go:19-96`
- `services/agent/internal/state/inbox.go:51-198`
- `services/agent/internal/enrollment/enrollment.go:210-252`
- `services/agent/cmd/hexdns-agent/main.go:350-412`
- `services/agent/cmd/hexdns-agent/main.go:560-578`
- `services/agent/cmd/hexdns-agent/main.go:741-807`
- `services/agent/cmd/hexdns-agent/main_test.go:369-542`
- `services/agent/internal/diagnostics/diagnostics.go:37-99`
- `scripts/dev/lab-service-health-smoke.sh:306-316`

Classification: `PARTIAL`, `VERIFIED_CODE`, `VERIFIED_SCHEMA`, `VERIFIED_TEST`, `VERIFIED_LAB`, `VERIFIED_ACKNOWLEDGED_INBOX_CAPACITY_RECOVERY`, `VERIFIED_PROCESS_LOCAL_CLOCK_JUMP_GUARD`, `VERIFIED_CONTROL_CHANNEL_ZONE_FENCE`, `UNVERIFIED_TRUSTED_TIME`, `UNVERIFIED_MULTI_MANAGER_TIME`, `UNVERIFIED_GENERAL_AGENT_INBOX_REPAIR`, `UNVERIFIED_POWERDNS_WRITER_FENCING`, `UNVERIFIED_DNS_PUBLICATION`.

## 8. DNS data plane

### 8.1 Query path

The active lab/on-prem pattern is client to dnsdist to Unbound. dnsdist applies an `AllRule` to the resolver pool. Unbound forwards configured internal stub zones to PowerDNS and refuses the root for other names.

Evidence:

- `deploy/lab/dnsdist/dnsdist.conf:1-23`
- `deploy/lab/unbound/unbound.conf:1-34`

### 8.2 PowerDNS write path

Manager uses the PowerDNS API for create/replace/delete and DNSSEC operations. The current lab and on-prem default is HTTP, while the provider supports explicitly configured CA-validated HTTPS with an optional client certificate/key pair. First-party Manager runtime does not write the PowerDNS PostgreSQL tables directly and does not deploy zone files for record mutation. The Manager can rebuild and atomically swap its outbound PowerDNS HTTPS client on `SIGHUP`, retaining the last valid client after an invalid replacement; external PKI still owns the certificate lifecycle and production rotation remains unqualified.

Evidence: `services/manager-api/internal/dns/powerdns.go:59-127`; `services/manager-api/internal/dns/powerdns_test.go:99-141`; `services/manager-api/cmd/hexdns-manager/main.go:287-311`; `deploy/onprem/docker-compose.vm1-management.yml:34-48`.

### 8.3 HA foundation

The HA lab models separate primary/secondary PowerDNS databases, TSIG transfer, resolver pairs and edge pairs. It is not production Manager/database HA, writer fencing, or automatic network failover.

Classification: `PARTIAL`.

## 9. Databases

Manager PostgreSQL owns control-plane intent and history. PowerDNS PostgreSQL owns effective served RRsets. The 23 Manager migrations define 74 tables, including normalized DNS, workflow, node, topology, identity/security, backup, DNSSEC and secure-DNS foundations.

The migration runner applies each ordered SQL file in a transaction and records it in `schema_migrations`. Down migrations, migration leader election, advisory locking, and production online-migration orchestration were not found.

Evidence: `services/manager-api/internal/migrate/migrate.go:19-87`.

## 10. Backup and restore

Backup creates a portable JSON-plus-documents tar archive with checksums and optional AES-GCM encryption. It includes compact restore-safety artifacts for zone desired-state generation/hash and node desired-state generation/fence epoch/token metadata. It is not a PostgreSQL physical/WAL backup. Restore execution is disabled by default. When explicitly enabled, the current restore API performs only a non-destructive rehearsal that verifies the archive checksum and every manifest artifact, then reports a replay-safety preflight as `passed` or `blocked`; control-plane database replacement, PITR, post-restore reconciliation, and service restart remain blocked.

Evidence:

- `services/manager-api/internal/api/backup.go:33-124`
- `services/manager-api/internal/backup/backup.go:176-199`

Classification: `PARTIAL`.

## 11. Security boundaries

Implemented foundations include local auth, server RBAC, hashed bearer secrets, append-only audit triggers, an audit hash chain, optional TLS/mTLS, optional desired-state signing, optional AES-GCM secret/backup encryption, redaction helpers, and command/path safety.

Material gaps include no accepted OIDC subject-verification/recovery ceremony, no provider-confirmed refresh-token reuse detection, no production Keycloak/Manager/PostgreSQL/HA qualification beyond the bounded lab lifecycle, no qualified production OIDC-secret or BFF client-certificate issuance/rotation/revocation/CA-rollover procedure, a remaining dynamic-style CSP exception, no adaptive BFF abuse control, no accepted provider MFA ceremony or local-auth/direct-Manager action reauthentication, optional rather than universally enforced Agent mTLS/signing/expiry, no general Manager API or dnsdist rate limiter, no production KMS/HSM integration, database TLS disabled in examples, and unauthenticated metrics by default.

### 11.1 Certificate lifecycles and ownership

Three certificate lifecycles are separate in the current repository:

Heartbeat certificate metadata is fail-closed at the API boundary: bearer payloads and old-overlap TLS peers cannot rewrite the active node fingerprint; only a TLS peer fingerprint matching the current Manager identity is persisted. This protects the renewed active identity while the bounded overlap remains available for response-loss recovery.

1. **Application/workload certificates:** HexDNS exposes scoped ACME DNS-01 TXT present/check/cleanup endpoints. The external SecureCommKit/cert-manager-style adapter and private CA perform the ACME order and certificate issuance. HexDNS does not receive or rotate the workload certificate/private key. The current DNS-01 path directly synchronizes PowerDNS and must later move through the common Agent writer.
2. **Agent identity certificate:** `hexdns-agent cert-renew` creates a CSR using the configured local ECDSA key and calls `POST /api/v1/agent/certificates/renew`. The `HEXDNS_AGENT_CERTIFICATE_RENEWAL_ENABLED` loop performs the same check immediately at Agent startup and at a bounded interval, renewing only when `ExpiresWithin` reports the configured window. `HEXDNS_AGENT_CERTIFICATE_KEY_ROTATION_ENABLED` additionally generates a replacement ECDSA key in memory and commits it atomically with the issued certificate, preserving the current key when issuance, validation, reconnect, or metadata persistence fails. Production runtime profiles require both renewal and key rotation; raw lab-compatible defaults may leave them off. The B0013 candidate binds CSR Common Name and complete DNS SANs to the requested/authenticated hostname and denies extra Subject, DNS/IP, email or URI identities. The Agent validates certificate/key/CA consistency, client-auth use and validity, writes an immutable mode-0600 certificate-plus-CA generation, and atomically switches a validated `node-identity.current` pointer without following generation symlinks. A missing pointer remains compatible with the older `node-identity.pem` bundle, and explicit direct paths retain journaled compatibility behavior. For HTTPS `mtls`/`auto` operation, it performs a bounded authenticated heartbeat with the new identity and restores the previous identity if that probe fails; HTTP/bearer lab mode skips the probe. Migration 021 retains the previously active fingerprint for a default 15-minute bounded retry window when Manager commit succeeds but the response/storage path fails. A fresh human `nodes:write` operator can call `POST /api/v1/nodes/{id}/certificates/revoke` to retire a retained previous fingerprint early; the active fingerprint cannot be revoked and the action is audited. A renewal/check/storage error leaves the current identity in place and is retried on the next interval. Live production reconnect evidence, overlap cleanup runtime proof, CA rollover, key-custody and independent production rotation acceptance remain open. Workload/application certificates remain outside this Agent path and belong to SecureCommKit/HexShield or the approved site trust plane.
3. **Manager/console/DNS transport certificates:** Manager and console consume certificate/key files. The on-prem development script regenerates a development CA/bundle. Manager server, Manager client-CA trust, browser-facing console certificates, and the Manager outbound PowerDNS HTTPS bundle can reload complete replacements on `SIGHUP`, retaining the last valid value when reload fails. The BFF can also reload its complete outbound Manager CA/client certificate/key bundle on `SIGHUP`. Production issuance, overlap, revocation, CA rollover, custody, trusted-time and rolling-acceptance qualification remain external or unproven.

Evidence:

- `services/agent/cmd/hexdns-agent/main.go:443-469`
- `services/agent/internal/mtls/mtls.go:90-125`
- `services/manager-api/internal/api/node.go:455-489`
- `services/manager-api/internal/pki/pki.go:105-154`
- `services/manager-api/internal/api/acme_dns01.go:471-502`
- `docs/integrations/SECURECOMMKIT_ADAPTER_CONTRACT.md:446-463`
- `deploy/onprem/README.md:226-241`

Classification: Agent renewal, CSR identity binding, generation-pointer activation, bounded post-activation reconnect probing, renewal-time and interval-based expired/revoked-overlap cleanup, bounded old-fingerprint retry overlap, human-authorized overlap retirement, live lab PostgreSQL migration/application, and DNS-01 integration are `PARTIAL` current-worktree candidates. Cleanup and overlap retirement are source-tested but have no independent production runtime evidence; live TLS reconnect, reconnect-before-retirement and CA rollover are unverified; workload certificate issuance remains external, while bounded transport certificate/trust reload is source-tested and still lacks production acceptance.

For the BFF-to-Manager client credential specifically, commit `fac09fa` now parses the local X.509 leaf and private key, proves their correspondence, and rejects not-yet-valid or expired credentials before serving requests. The current BFF transport reload path atomically validates a replacement CA/client bundle on `SIGHUP` and retains the previous bundle on failure; the Manager client-CA trust pool and outbound PowerDNS HTTPS bundle now have the same last-valid-value reload boundary. Complete-chain/revocation policy, issuance/renewal, trusted-time operations, rolling restart/rollback, CA rollover, and production acceptance remain unimplemented or unqualified.

## 12. Consistency and reconciliation gaps

The bounded workflow provider outbox is implemented, but repository searches still found no:

- common asynchronous Agent-only deployment dispatcher across every DNS mutation path;
- per-zone Agent generation/epoch/fence high-water and cross-writer stale/downgrade rejection beyond the current node-wide generation guard;
- Agent inbox retention policy plus corrupt/unresolved-state repair and Agent-local dead-letter operations beyond automatic acknowledged-terminal capacity compaction;
- deployment-level per-zone generation ordering;
- desired or observed RRset hashes;
- monotonic zone generation;
- writer lease, zone epoch or fencing token;
- canonical observed-state store;
- drift event/classification model;
- poison-task disposition for the provider outbox;
- independent read-only observer.

The remote provider call and Manager PostgreSQL commit are not atomic. The workflow path preserves pre-dispatch intent, requires exact synchronous structured provider read-back, and classifies unavailable or mismatched post-dispatch state as ambiguous without replay. Because the same Manager reads the same provider endpoint, it still cannot establish independent convergence or repair live DNS state. Direct apply, ACME DNS-01, and rollback remain outside this outbox/read-back path.

## 13. Packaging and quality system

Current packaging correction: `services/agent/Dockerfile` and the opt-in VM3 Agent shadow profile now exist. The image runs non-root with a read-only root filesystem and health check, but this is only packaging/shadow evidence. Both the packaged image and VM3 profile select an explicit production Agent startup policy that requires HTTPS, mTLS, and signed/expiring desired state; live production handshake/reconnect, the typed activation broker, effective daemon read-back, independent serving-continuity proof, and signed release provenance remain open. The older baseline sentence below that says no Agent Dockerfile exists is historical and is superseded by this checkpoint.

Go build/test/lint targets are Dockerized. Supported frontend build, lint, Playwright preparation, and exact-contract targets delegate to the T0395 frozen-lock Docker runner. `package.json` pins Bun 1.3.5 and Playwright 1.60.0, while the complete `bun.lock`, digest/platform checks, approved-local-image contract, exact reviewed contexts, bounded artifact handling, and internal no-pull Manager/PostgreSQL fixture have source, static, and bounded runtime acceptance. At reviewed source `11297e71226c0657d481e8ae8dfd77e3eb32fd13` and exact source fingerprint `6130387c7b7e407df4c5701bfce29e29bf7e1e4a0fff8d2bd3d780ee12ac9bb5`, the current supporting same-daemon `linux/arm64` path passed `make frontend-quality-image` and `make frontend-quality-all`: all 31 migrations on fresh PostgreSQL, current Manager image, client/server build, lint across 181 files with zero errors and 16 warnings, Chromium preparation, all 142 discovered/expected/executed API/mock contracts with zero skipped/flaky/unexpected results, artifact scans, unchanged-source verification, and exact cleanup. The retained local record is `.hexdns-airgap-work/frontend-quality-evidence/t0395-11297e71-852.json` with SHA-256 `204ec314f5b9f5c2deac8a5b44852a12e9ea936edcf7a60c0ee515d0d8809803`; the Manager image is `sha256:3fca8127b5e92b4e577408ba4ab87381b7bd079e488f75939ac7f8e9aa0029da` and the quality image is `sha256:1bc1bec30b81f4bc05ce13b5f07386341b2dae3c6937e6caf0168d70058266ed`. The BFF bearer-free browser and Keycloak secure-session-cookie contracts remained green. T0398 adds 27/27 focused tests plus a real exact five-role ID-only source export that self-verifies against manifest SHA-256 `6ff103331eafa328f370a1b6eb13ebcf6a7f89565d549ca919209e794741bce9`; target tooling provides Docker-free out-of-band-digest verification, local-Unix-socket clean-context import, target-local approvals, and a one-shot aggregate gated by externally issued, independently hashed public-egress-denial evidence. No initially empty disposable target has imported and executed that closure using that external evidence, so T0398 remains Blocked and the passing same-daemon run is neither clean-target artifact-import evidence nor cold-cache mirror/rebuild proof. The production console image remains a separate mutable-install path, and the repository still has no Agent Dockerfile. Those artifacts and browser runs are unsigned local evidence, not clean release candidates. The broader Compose inventory retains floating third-party tags and many services without non-root users, read-only filesystems, dropped capabilities, no-new-privileges, resource limits, or log limits.

No hosted repository CI workflow exists. The complete default local `make ci` command passed its enumerated static, Go unit, integration, regression, HA and security-smoke layers with clean teardown, and independent QA passed its CI lifecycle failure drills. Some bounded browser UAT journeys have passed, but no broad browser UAT, strict release-candidate, recovery/PITR or production release pass exists at this source baseline.

## 14. Current maturity statement

HexDNS V1 is a substantial lab/UAT implementation with real control-plane, provider, Agent-rendering, DNS-data-plane, security, backup, HA and browser-test foundations. It is not production GA. Source existence, test definitions, Compose validation, and historical reports do not prove current production behavior.

The target architecture, migration consequences, and implementation work are defined separately and must not be represented as current behavior.
