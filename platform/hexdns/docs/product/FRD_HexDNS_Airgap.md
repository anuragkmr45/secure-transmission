---
title: HexDNS Airgap Functional Requirements Document
status: draft-current-sha-review
scope: HexDNS Version 1
owner_role: Product Manager and QA Lead
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-17
supersedes: []
related_requirements: [FRD]
related_adrs: [ADR-0020, ADR-0021, ADR-0022, ADR-0023, ADR-0024, ADR-0025, ADR-0026, ADR-0027, ADR-0028, ADR-0029, ADR-0030, ADR-0031]
---

# HexDNS Airgap Functional Requirements Document

Document version: `0.1-draft`  
Product basis: `v0.22.0-rc3`  
Readiness statement: current-SHA UAT/demo readiness is `UNVERIFIED`; historical `v0.22.0-rc3` evidence reported internal UAT/demo readiness; not production GA
Owner: Product + QA  
Required reviewers: Frontend, Backend, Agent, Security, DNS Admin, UAT Lead

## 1. Purpose

This FRD defines exact functional behavior for HexDNS Airgap. It connects user actions to fields, validations, API endpoints, UI states, RBAC, audit, idempotency, and evidence. It is intentionally more detailed than the PRD and more behavior-focused than the TRD.

### 1.1 Current-SHA contract correction

Current UI/backend differences are tracked as product defects, not accepted requirements. T0389 froze the actor target, and T0385 aligns Manager source/OpenAPI/frontend on canonical `type`, restrictive `scopes`, and effective `permissions`; the full pinned Manager suite and exact same-daemon Docker browser aggregate pass. Independent security/role UAT remains pending. B0024 corrects request-detail loading/API-error/unknown-ID conflation in that aggregate. Approval/rejection decision bodies use the exact `note` contract in Manager and both workflow/request-detail browser tests; the former parent-route shadow is corrected. B0002/T0375 corrects request-detail approval/rejection copy, and B0001/T0369 corrects intercepted scheduling/execute field, state, body, due-transition and copy parity. Record CRUD is control-plane persistence and must not be presented as live DNS activation. Target lifecycle terms are Draft, Submitted, Approved, Queued, Applying, Verifying, Active, Failed, Rolled Back and Drifted, with durable evidence defining every transition.

## 2. Functional Conventions

| Attribute | Requirement |
|---|---|
| Stable ID | Every functional requirement uses an `FRD-*` ID. |
| Status | Implementation/evidence label: `VERIFIED_CODE`, `VERIFIED_TEST`, `VERIFIED_RUNTIME`, `PARTIAL`, `CONTRADICTED`, `UNVERIFIED`, `FOUNDATION`, `LAB_ONLY`, `DRY_RUN`, `PRODUCTION_GAP`, or `FUTURE`. Historical test reports never establish current-SHA runtime status. |
| RBAC | Frontend hides/disables obvious restricted actions; backend remains authoritative. |
| Idempotency | Mutating API calls shall send `Idempotency-Key` where required by contract. |
| Audit | State-changing actions shall generate audit evidence where backend supports it. |
| Secrets | UI, APIs, diagnostics, support bundles, and E2E logs shall not expose raw secrets. |
| API mode | Core API-backed pages shall call Manager API and shall not silently use mock data. |
| Mock mode | Mock data may be used only when mock mode or clearly labeled fallback/foundation state applies. |

## 3. API And Page Coverage Summary

| Area | Pages | Primary endpoints |
|---|---|---|
| Auth | `/login`, topbar | `/api/v1/auth/login`, `/api/v1/auth/me`, `/api/v1/auth/logout` |
| DNS | `/dns-ops`, `/zones`, `/zones/:id`, `/records/search` | `/api/v1/zones`, `/api/v1/zones/{id}`, `/api/v1/zones/{id}/records`, `/api/v1/records/search` |
| Workflow | `/workflows`, `/requests`, `/requests/:id` | `/api/v1/change-requests/*` |
| Nodes | `/fleet`, `/nodes`, `/nodes/:id` | `/api/v1/nodes/*`, `/api/v1/agent/*` |
| HA/TSIG | `/topology` | `/api/v1/topology/*`, `/api/v1/zones/{id}/replication-*` |
| Backup/support | `/backup-dr`, `/backups` | `/api/v1/backups/*`, `/api/v1/restores/plan`, `/api/v1/support-bundles/*` |
| Security/audit | `/security-compliance`, `/security`, `/audit`, `/integrations` | `/api/v1/security/*`, `/api/v1/audit/*` |
| Ops | `/ops`, `/overview`, `/release-uat` | `/api/v1/ops/*`, `/api/v1/version` |
| DNSSEC | `/dnssec` | `/api/v1/zones/{id}/dnssec/*` |
| Secure DNS | `/secure-dns` | `/api/v1/secure-dns/*` |

## 4. Functional Requirements

| ID | Function | Fields / Inputs | Validation and behavior | RBAC | API / Evidence | Status |
|---|---|---|---|---|---|---|
| FRD-AUTH-001 | API-mode login | Username, password | Submit through the same-origin BFF; show validation errors; do not log credentials. The browser receives only the opaque session cookie and server-side custody follows FRD-MAT-010. | Public login | `POST /api/v1/auth/login`; E2E and security tests | PARTIAL |
| FRD-AUTH-002 | Current user session | Existing auth session | Load identity after login. `type` identifies actor kind; `scopes` only narrows a credential; `permissions` is the Manager-computed effective role/scope intersection used by fine-grained UI convenience gates. Missing/malformed projection fails closed; Manager RBAC remains authoritative. | Authenticated | `GET /api/v1/auth/me`; T0389 contract; T0385 actor browser contract | PARTIAL, VERIFIED_CODE, VERIFIED_TEST, VERIFIED_RUNTIME; the pinned Manager suite and exact Docker actor/permission contracts pass. T0388 independent security, custom-role/live-object scope and role UAT remain open. |
| FRD-AUTH-003 | Logout | Current session | Clear frontend session and call logout where available; redirect to login. | Authenticated | `/api/v1/auth/logout`; E2E logout | VERIFIED_CODE, UNVERIFIED_RUNTIME |
| FRD-AUTH-004 | Mock-mode demo login | Non-sensitive walkthrough username/password, role selector | Development servers may run explicit mock mode without Manager traffic or a Manager token; role selector is absent from API mode; persistent source state shows mock. Production builds default API and reject mock, conflicting or invalid mode configuration with value-redacted errors. | Demo mode | T0443 `mock-isolation.spec.ts`, build negative matrix and production-bundle inspection | PARTIAL, VERIFIED_CODE, VERIFIED_TEST, VERIFIED_RUNTIME; the exact same-daemon Docker aggregate passes mode isolation and production build guards. Independent QA/UAT remains open. |
| FRD-AUTH-005 | Password change foundation | Current password, new password | Enforce policy in API; UI surfaces policy where exposed; errors for invalid policy. | Authenticated user | `/api/v1/auth/change-password` | PARTIAL |
| FRD-DNS-001 | List zones | Filters/search if present | Fetch zones in API mode; show loading/empty/error; no silent mock fallback. | DNS Admin, DNS Operator, Auditor | `GET /api/v1/zones`; current-SHA E2E required | VERIFIED_CODE, UNVERIFIED_RUNTIME |
| FRD-DNS-002 | Create zone | Zone name, kind/type, owner/site where present, reason/ticket if required | Validate DNS name format; require idempotency; refresh list; show conflict/validation errors. | DNS Admin, Platform Admin | `POST /api/v1/zones`; mutation E2E | VERIFIED_CODE, LAB_ONLY, UNVERIFIED_RUNTIME |
| FRD-DNS-003 | View zone detail | Zone ID | Fetch Manager zone and record state; distinguish desired/control-plane data from observed serving serial/state. | DNS Admin, DNS Operator, Auditor | `GET /api/v1/zones/{id}`, `GET /api/v1/zones/{id}/records` | PARTIAL, UNVERIFIED_RUNTIME |
| FRD-DNS-004 | Persist one Manager record value (current compatibility API) | Name, type, TTL, scalar `value` | Validate scalar fields and CNAME conflict; require idempotency header. The endpoint changes Manager state only and must not claim workflow creation, publication or propagation. Target complete-RRset draft behavior is FRD-MAT-003. | DNS Admin | `POST /api/v1/zones/{id}/records` | PARTIAL, VERIFIED_TEST, UNVERIFIED_RUNTIME |
| FRD-DNS-005 | Edit one Manager record value (current compatibility API) | Record ID, optional name/type/TTL/scalar `value` | Update Manager state only; preserve sibling values in Manager; never claim serving-state activation. Target behavior uses expected generation and complete RRset. | DNS Admin | `PATCH /api/v1/records/{id}` | PARTIAL, VERIFIED_TEST, UNVERIFIED_RUNTIME |
| FRD-DNS-006 | Disable one Manager record value (current compatibility API) | Record ID, confirmation | Require confirmation and idempotency header; describe the result as Manager state only. The UI must not claim that a change request was submitted or that DNS was withdrawn. | DNS Admin | `DELETE /api/v1/records/{id}` | PARTIAL, VERIFIED_TEST, UNVERIFIED_RUNTIME |
| FRD-DNS-007 | Search records | Query, zone/type filters where present | Fetch API result; show empty state when no match; no fragile fixture dependency. | DNS roles, Auditor | `GET /api/v1/records/search` | VERIFIED_CODE, UNVERIFIED_RUNTIME |
| FRD-DNS-008 | DNS provider health | None or provider filter | Show provider health status without enabling direct apply. | Platform Admin, DNS Admin | `/api/v1/dns/provider/health` | PARTIAL |
| FRD-WF-001 | List change requests | Status, owner, risk filters where present | Fetch requests; show loading/empty/error; badge state. | Workflow roles | `GET /api/v1/change-requests` | VERIFIED_CODE, UNVERIFIED_RUNTIME |
| FRD-WF-002 | Create change request | Title, description/reason, ticket, zone, operation, payload | Validate required fields; send idempotency key; create draft request. | App Owner, DNS Admin | `POST /api/v1/change-requests`; current-SHA E2E required | VERIFIED_CODE, UNVERIFIED_RUNTIME |
| FRD-WF-003 | Submit request | Request ID | Submit draft; require idempotency; update state; audit. | Request owner, DNS Admin | `POST /api/v1/change-requests/{id}/submit`; current-SHA E2E required | VERIFIED_CODE, UNVERIFIED_RUNTIME |
| FRD-WF-004 | View request detail | Request ID | Show source-backed status, diff, risk, approval quorum, schedule, recovery and audit metadata. | Workflow roles, Auditor | `GET /api/v1/change-requests/{id}`, diff endpoint | PARTIAL, VERIFIED_TEST, VERIFIED_RUNTIME; direct/list navigation, list-state preservation, and distinct loading/sanitized failure/unknown-ID states pass the exact Docker aggregate. Live object scope and independent role UAT remain open. |
| FRD-WF-005 | Approve/reject request | Request ID and optional JSON object containing optional string `note` | Send idempotency; permit a zero-byte omitted body or `{}` as an empty note; reject whitespace-only input, `null`, a null/non-string `note`, `reason`, unknown fields, malformed JSON and extra JSON values without state/audit mutation; limit the encoded body to 32 KiB and return 413 above it; update approval state and show quorum; never imply execution. Manager and all four console call sites pass focused exact-body tests. Approval/rejection additionally reserve a key per authenticated principal in the decision transaction and reject reuse without another decision; this is conflict-only suppression, not response replay. Both workflow and request-detail pages have routed browser coverage, and B0002/T0375 proves truthful request-detail action copy with zero schedule/execute/run-due calls. T0366/T0378 distinct real-API role UAT passes at bounded scope; broad role and production acceptance remain open. | DNS Admin, Platform Admin | approve/reject endpoints and exact-body/security contract tests | PARTIAL, VERIFIED_TEST, VERIFIED_LAB, BOUNDED_UAT |
| FRD-WF-006 | Schedule/unschedule request | Request ID, one bounded JSON object containing exactly one RFC3339 `scheduledFor`; unschedule accepts zero body bytes | Validate future time, Approved state and idempotency; invalid bodies fail closed. Schedule and unschedule use state-conditional database transitions. Scheduling atomically persists timing/history and creates or resets a durable job without an inline provider call. When scheduler, DNS-execution and worker flags are enabled, Manager claims due jobs with expiring tokens, stable identity, per-zone order, bounded retry and restart/dead-letter reconciliation; otherwise operators may use `run-due` or separate due execute. The optional `due` query is one exact boolean. Console success still requires GET-observed exact state and its uncertain-outcome lock is not reload durable. | DNS Admin | strict contract, isolated PostgreSQL migration/backfill, lease/restart and browser tests | PARTIAL, VERIFIED_TEST, VERIFIED_CONFIG, VERIFIED_LAB, BOUNDED_UAT; T0370/T0371/T0372 acceptance is Done at bounded scope; claim heartbeat, retained replay and production operation remain open |
| FRD-WF-007 | Execute request | Request ID and separate confirmation; execute and `run-due` accept zero body bytes | Execute remains separate from approval and scheduling and requires `dns:apply`, idempotency, the execution flag and eligible state. Execution start atomically rechecks status, exact scheduled time and due eligibility while globally reserving the execution key; a successful terminal manual retry with the same key and request path replays the retained response without another provider call, while other reuse is a conflict. The durable worker calls this same guarded path with a stable job identity. `run-due` remains a compatibility scanner with per-item outcomes and conflict-only reuse. Ambiguous post-start crashes are dead-lettered rather than replayed. Quorum/stale checks remain conditional, approval/scheduler response replay and claim heartbeat remain open, and mock-provider evidence does not prove DNS publication. | DNS Admin, DNS Operator where allowed | execute/run-due strict-body, CAS, retained-success-replay, lease/restart, partial-batch and browser reconciliation tests | PARTIAL, VERIFIED_TEST, VERIFIED_LAB |
| FRD-WF-008 | Rollback request | Request ID, rollback confirmation | Require rollback plan and dangerous confirmation; execution disabled outside allowed env. | DNS Admin, DNS Operator where allowed | rollback endpoint; rollback smoke | LAB_ONLY |
| FRD-NODE-001 | List nodes | Site/role/status filters where present | Fetch nodes; show heartbeat, role, health, service status. | Platform Admin, DNS Admin, DNS Operator, Auditor | `GET /api/v1/nodes` | VERIFIED_CODE, LAB_ONLY, UNVERIFIED_RUNTIME |
| FRD-NODE-002 | View node detail | Node ID | Show desired-state, health, config applies, service health. | Fleet roles | node detail endpoints | VERIFIED_CODE, LAB_ONLY, UNVERIFIED_RUNTIME |
| FRD-NODE-003 | Create enrollment token | Allowed roles, allowed site, expiry | Require role/site/expiry; display token one time only; do not persist in UI logs. | Platform Admin, DNS Admin if allowed | `POST /api/v1/nodes/enrollment-tokens` | PARTIAL, UNVERIFIED_RUNTIME |
| FRD-NODE-004 | Disable node | Node ID, hostname confirmation | Require confirmation; do not disable important lab nodes in tests; audit. | Platform Admin | `POST /api/v1/nodes/{id}/disable` | PARTIAL, UNVERIFIED_RUNTIME |
| FRD-NODE-005 | Supervised Agent desired-state processing candidate | Stored node credential by default; optional mTLS/signature/expiry configuration; bounded poll/retry/jitter settings; required signed desired-state DNS observation defaults on for real apply | No-command/`run` mode continuously claims, optionally verifies, checks version/disk recovery state, renders staged files and validates before active-file promotion/service action. Manager validates, persists and signs `activationProbes`; real apply requires a delivered list containing a required probe and withholds LKG/terminal success unless every required probe passes. Restart recovery and active-version no-op acknowledgement repeat the signed expectations. Safe dry-run remains non-mutating and reports probes skipped. `poll-once` remains available. Expectations are API-supplied, subset-matched and observed by the mutating Agent, not content-derived independent read-back or target convergence proof. | Agent auth | `/api/v1/agent/desired-state/claim`; `hexdns-agent run`; `hexdns-agent poll-once` | PARTIAL, VERIFIED_CODE, VERIFIED_TEST, VERIFIED_POSTGRESQL, VERIFIED_LAB, UNVERIFIED_RUNTIME |
| FRD-HA-001 | View topology | Sites, nodes, pools, roles | Show hidden primary, authoritative secondaries, resolvers, dnsdist edge, DC1/DC2 concepts. | Topology roles | `GET /api/v1/topology`, topology docs | DRY_RUN, UNVERIFIED_RUNTIME |
| FRD-HA-002 | Validate topology | Inventory/topology input where exposed | Non-destructive validation; show warnings/failures and remediation. | Platform Admin, DNS Admin | `POST /api/v1/topology/validate` | DRY_RUN, UNVERIFIED_RUNTIME |
| FRD-HA-003 | Plan topology | Topology version/input | Generate safe plan; no production apply by default. | Platform Admin, DNS Admin | `POST /api/v1/topology/plan` | DRY_RUN, UNVERIFIED_RUNTIME |
| FRD-HA-004 | View replication status | Zone/site filters | Show SOA/serial, status, SLO, history where available. | DNS roles, Auditor | replication endpoints | LAB_ONLY, UNVERIFIED_RUNTIME |
| FRD-TSIG-001 | Show TSIG custody | TSIG key metadata only | Show custody/encryption status; never render raw TSIG secret. | DNS Admin, Security, Auditor | custody endpoint, no-secret tests | PARTIAL, UNVERIFIED_RUNTIME |
| FRD-TSIG-002 | Run replication check | Zone/topology context | Send idempotency if persisted; show result/status. | DNS Admin, DNS Operator | replication check endpoints | LAB_ONLY, UNVERIFIED_RUNTIME |
| FRD-TSIG-003 | Generate TSIG rotation plan | Key metadata | Dry-run/safe plan only unless future execution is enabled. | DNS Admin, Security | TSIG rotation plan surfaces | PARTIAL |
| FRD-BACKUP-001 | List supplemental exports | Optional status/filter | Show portable-export format, encryption metadata and verification state. | Platform Admin, DNS Admin, Auditor | `GET /api/v1/backups` | PARTIAL, UNVERIFIED_RUNTIME |
| FRD-BACKUP-002 | Create supplemental portable export | Label/reason if exposed | Send idempotency; create portable JSON-plus-docs archive; record encryption metadata; do not include keys; never label it pgBackRest/WAL/PITR recovery proof. | Platform Admin, DNS Admin | `POST /api/v1/backups` | PARTIAL |
| FRD-BACKUP-003 | Verify supplemental export | Backup ID | Send idempotency; report checksum/manifest result without implying restorable database coverage. | Platform Admin, DNS Admin | `POST /api/v1/backups/{id}/verify` | VERIFIED_CODE, UNVERIFIED_RUNTIME |
| FRD-BACKUP-004 | Create restore plan and rehearsal | Backup ID, target plan mode | Always return `CanExecute=false`; blocked database replacement and restart steps must be visible. The current enable flag only permits a non-destructive dry-run rehearsal that verifies the archive checksum and every manifest artifact. | Platform Admin | `POST /api/v1/restores/plan`, `POST /api/v1/restores` | DRY_RUN, PRODUCTION_GAP |
| FRD-SUPPORT-001 | Create support bundle | Scope/options where exposed | Send idempotency; redact secrets; exclude encryption keys. | Platform Admin, DNS Admin, Support | `POST /api/v1/support-bundles`; current-SHA smoke required | VERIFIED_CODE, UNVERIFIED_RUNTIME |
| FRD-OPS-001 | View ops status | None | Show source-backed health, readiness, alerts, metrics and latest plans where available. | Operational roles, Auditor | `/api/v1/ops/status`, metrics/alerts | PARTIAL, UNVERIFIED_RUNTIME |
| FRD-OPS-002 | Run acceptance check | Scope/profile where exposed | Send idempotency; show result and artifact summary. | Platform Admin, DNS Admin, DNS Operator | `/api/v1/ops/acceptance/run` | LAB_ONLY, UNVERIFIED_RUNTIME |
| FRD-OPS-003 | Diagnostics | Scope where exposed | Show diagnostics without secrets; support bundle preferred for evidence. | Operational roles | `/api/v1/ops/diagnostics` | PARTIAL |
| FRD-OPS-004 | Metrics exposure | Bind/auth policy | Disclose that Manager metrics are enabled, unauthenticated and not local-only by binary default; production requires authenticated or management-local exposure. | Platform Admin, Security | `/metrics`, Manager metrics configuration | PARTIAL, PRODUCTION_GAP |
| FRD-SEC-001 | View compliance summary | None | Show source-backed password/session/token/audit/export/TSIG/identity posture and gaps. | Platform Admin, Auditor, Security | `/api/v1/security/compliance/summary` | PARTIAL, VERIFIED_CODE, VERIFIED_TEST, VERIFIED_RUNTIME; B0016 passes the exact Docker browser aggregate. Independent QA and production attestation remain open. |
| FRD-SEC-002 | Run compliance report | Report scope | Send idempotency; show source-backed report metadata; no secrets. | Platform Admin, Security | `/api/v1/security/compliance/report` | VERIFIED_CODE, VERIFIED_TEST, UNVERIFIED_RUNTIME; API mode labels this a report snapshot rather than a downloadable bundle |
| FRD-SEC-003 | Audit integrity status | None | Show hash-chain status and legacy/unverifiable notices. | Platform Admin, Auditor | audit integrity endpoints | VERIFIED_CODE, VERIFIED_TEST, UNVERIFIED_RUNTIME; B0016 renders returned status/counts/message without fixed verification evidence |
| FRD-SEC-004 | Audit export/anchor | Export/anchor scope | Local/offline export/anchor; no external SaaS dependency; redact credentials. | Platform Admin, Auditor where allowed | audit export/anchor endpoints | PARTIAL, UNVERIFIED_RUNTIME |
| FRD-SEC-005 | Break-glass status | None | Show disabled/default state and active warning if enabled. | Platform Admin, Security, Auditor | break-glass status endpoint | PARTIAL |
| FRD-IDENTITY-001 | Identity provider list and bounded OIDC login | Provider configuration plus browser login transaction | Keep providers disabled by default; when OIDC is explicitly enabled, use authorization code/PKCE, keep access/refresh/ID tokens behind the BFF and require an explicit durable issuer/subject binding while Manager RBAC remains authoritative. | Platform Admin, Security | identity provider/binding endpoints, BFF OIDC routes, Manager JWT verifier and migration 023 | PARTIAL, VERIFIED_CODE, VERIFIED_SCHEMA, VERIFIED_TEST; live provider and accepted production identity lifecycle remain open |
| FRD-IDENTITY-002 | Group mapping validate | Provider/groups/role mapping | Validate mapping without external dependency in tests. | Platform Admin, Security | group mapping endpoint | FOUNDATION |
| FRD-DNSSEC-001 | DNSSEC status | Zone ID | Show disabled/foundation or supported status honestly; no private keys. | DNS Admin, Auditor | `GET /api/v1/zones/{id}/dnssec` | FOUNDATION |
| FRD-DNSSEC-002 | DNSSEC plan/validate/trust anchor | Zone ID, policy where exposed | Non-destructive plan/validate; trust anchor export if available. | DNS Admin | DNSSEC endpoints | FOUNDATION |
| FRD-SDNS-001 | Secure DNS status | None | Show listener/certificate/foundation status; no private cert key. | DNS Admin, Security | `/api/v1/secure-dns/status` | FOUNDATION |
| FRD-SDNS-002 | Secure DNS listener plan/validate | Listener name, protocol, bind, port, cert ref | Validate configuration; disabled by default; DoQ honest unsupported if applicable. | DNS Admin, Security | secure DNS endpoints | FOUNDATION |
| FRD-UI-001 | Source badges | Mode/source/evidence freshness | Show API/mock/static/historical/unverified/stale/foundation state from explicit metadata; unknown and invalid metadata fails closed; no silent fallback or invented evidence in API mode. | All roles | T0445 focused classifier, API/mock source assertions and certified-route crawlers | PARTIAL, VERIFIED_CODE, VERIFIED_TEST, VERIFIED_RUNTIME; the source/evidence checks and route crawlers pass in the 142/142 exact Docker aggregate. Canonical Manager observation timestamps/freshness policy and independent QA/UAT remain open. |
| FRD-UI-002 | Forbidden state | Route and role | Direct access to disallowed route shows forbidden panel and backend remains authoritative. | All roles | Current-SHA role E2E | VERIFIED_CODE, UNVERIFIED_RUNTIME |
| FRD-API-001 | Error handling | 400/401/403/404/408/409/422/429/5xx/network/timeout and contradictory 2xx envelopes | Show bounded structured state without raw backend text, stack traces or secrets. Only an exact, format-safe echo of the browser-generated request ID may render. For schedule/unschedule/execute, even a normal 200 requires a GET-observed exact Manager state; status 0, 408, 5xx and contradictory 2xx outcomes enter GET-only reconciliation without mutation retry, while definitive 4xx responses render sanitized non-retrying copy. The affected request stays locked until exact state is observed, but this lock is in-memory and does not survive reload/restart. T0370 browser evidence is accepted at bounded scope; other pages/status combinations and durable restart recovery remain partial. | All roles | Route crawler, decision E2E and workflow scheduling contract | PARTIAL, VERIFIED_TEST, BOUNDED_UAT |
| FRD-API-002 | Mutation idempotency | Mutation method/path, authenticated scope, stable key, canonical request identity and retained outcome | Most current APIs validate header presence/length and record the key only. Approval/rejection reserve it per authenticated principal. Workflow execution reserves its key globally, only in the atomic execution-start transaction after eligibility checks; reuse returns `CHANGE_REQUEST_EXECUTION_IDEMPOTENCY_CONFLICT` without another provider call or state transition. Both mechanisms are conflict-only and do not replay the original result. Browser reconciliation never retries a schedule/unschedule/execute mutation and is not durable across reload/restart. T0446 still owns canonical hashing, method/path binding, retained redacted responses, expiry, endpoint-wide coverage and restart/timeout-after-commit replay. | All mutation roles | Header, conflict, concurrency, timeout, restart and replay tests | PARTIAL |

### 4.1 HexDNS V1 architecture-maturity functional requirements

| ID | Required functional behavior | Decision | Tracker | Current status |
|---|---|---|---|---|
| FRD-MAT-001 | Manager records approved immutable intent and deployment coordination; a node-scoped fenced Agent is the only normal logical writer after cutover. Central Manager/operator identities have no PowerDNS credential, and signed expiring break glass executes only through the same exclusive node-local gateway. | ADR-0020 | HDNS-E007 / HDNS-S010 | PRODUCTION_GAP |
| FRD-MAT-002 | Each deployment identifies zone owner and hidden primary; secondaries reject ordinary writes and receive scoped NOTIFY/AXFR/IXFR; recursive and authoritative ingress remain separate. | ADR-0021 | HDNS-E007 / HDNS-S010 | PRODUCTION_GAP |
| FRD-MAT-003 | APIs accept canonical complete RRsets/zone change sets with canonicalizer version, expected zone generation/hash, new zone generation/hash and per-RRset hashes; stale writes return `409`, canonical no-ops do not increment, and sibling values are preserved. Consistency-required multi-RRset serving changes remain disabled until the supported PowerDNS/PostgreSQL profile proves the required atomicity. | ADR-0022 | HDNS-E003 / HDNS-S006 | PARTIAL; commit `29178d9` implements the default-disabled Manager persistence/API, exact generation/hash, stale `409`, no-op/replay, complete projection and live PostgreSQL concurrency/drift boundary. Approval linkage, outbox/Agent consumption, PowerDNS serving atomicity, serial/observation and recovery remain PRODUCTION_GAP. |
| FRD-MAT-004 | Approval transaction creates desired state, deployment ledger and outbox atomically; Agent inbox deduplicates at-least-once delivery with per-zone order, retry/backoff and dead-letter state. | ADR-0023 | HDNS-E005 / HDNS-S008 | PRODUCTION_GAP |
| FRD-MAT-005 | Every deploy message carries node/zone scope, generation, zone epoch, writer lease/fencing token, expiry and signature; Agent persists highest seen and rejects replay/downgrade/stale writers. | ADR-0024 | HDNS-E006 / HDNS-S009 | PRODUCTION_GAP |
| FRD-MAT-006 | Desired and observed records are distinct. Transitions to Verifying/Active require effective primary evidence through DNS/read-only projection, required-secondary quorum and resolver probes from an independent non-writer; disagreements become Degraded/Drifted. | ADR-0025 | HDNS-E008 / HDNS-S011 | PRODUCTION_GAP |
| FRD-MAT-007 | Ordinary recovery selects last independently verified content and creates a newer zone deployment generation and effective serial under a valid fence; zone epoch changes only with writer ownership and recovery epoch only with restore/recovery-authority invalidation. Old work remains rejected. | ADR-0026 | HDNS-E009 / HDNS-S012 | PRODUCTION_GAP |
| FRD-MAT-008 | Agent runs continuously with jitter in a non-root supervised container, persists inbox/highest-seen/LKG state, and activates effective daemon configuration through service-specific non-root typed gateways with no Docker socket, arbitrary shell or raw provider key. | ADR-0027 | HDNS-E006 / HDNS-S009 | PRODUCTION_GAP |
| FRD-MAT-009 | Human record publication follows policy workflow. ACME DNS-01 uses a separate principal/endpoint policy restricted to authorized zones, `_acme-challenge` owner names and TXT presentation/check/cleanup with TTL/audit controls. | ADR-0028 | HDNS-E004 / HDNS-S007 | PARTIAL |
| FRD-MAT-010 | Browser talks to a BFF using Secure/HttpOnly/SameSite cookies; OAuth and Manager credentials remain server-side; state-changing requests require CSRF defense; CSP, exact CORS, rotation, revocation, rate-limit, provider-assurance, and step-up rules fail closed. | ADR-0029 | HDNS-E010 / HDNS-S013 | PARTIAL: encrypted shared token custody, durable binding, abuse controls, trusted-proxy parsing, nonce CSP, exact configured ACR/AMR plus signed authentication-age enforcement at BFF and Manager, and BFF Manager-certificate leaf-purpose validation pass exact aggregate `t0395-d7d0be60-97603` with PostgreSQL BFF 14/14, BFF/OIDC 85/85, and browser contracts 143/143. Live Keycloak run `b0008-live-oidc-d7d0be60-98281` proves bounded login, refresh without assurance-deadline extension, independently assurance-checked Manager authorization over a non-CA explicit-`clientAuth` leaf, logout, and browser token isolation. Provider MFA-ceremony acceptance, action-specific step-up, complete local chain/revocation policy, production credential lifecycle, database/proxy/HA qualification, and broader independent acceptance remain PRODUCTION_GAP. |
| FRD-MAT-011 | pgBackRest/WAL/PITR is primary DR; restore executes in isolation, creates a new recovery epoch, reconciles Manager and PowerDNS state, verifies serving paths and records timed RTO/RPO evidence. | ADR-0030 | HDNS-E011 / HDNS-S014 | PRODUCTION_GAP |
| FRD-MAT-012 | Time gates signing; candidate PowerDNS/HSM custody exposes pinned-profile qualification and blocks production when experimental PKCS#11 is unqualified; Agent renewal binds CSR, atomically stages cert+CA, proves reconnect during overlap, then retires the old identity. | ADR-0031 | HDNS-E011 / HDNS-S014 | PRODUCTION_GAP |

## 5. Page-by-Page Functional Requirements

| Page | Functional requirement | Required states | UAT status |
|---|---|---|---|
| Login | API login and mock login are separate and explicit. | Loading, error, invalid credentials, mock role selector, secure-session gap. | PARTIAL, UNVERIFIED |
| Overview | Aggregate source-backed ops, alert, export, request, and node status. | Loading, empty, error, API source. | UNVERIFIED |
| DNS Operations | Summarize zones, records, recent workflow, search. | Loading, empty, error, guarded actions. | UNVERIFIED |
| Zones | List/create Manager zone state and navigate to detail without implying provider publication. | Validation, conflict, success refresh. | PARTIAL, UNVERIFIED |
| Zone Detail | Persist Manager record values without claiming workflow/publication. | CNAME conflict, TTL validation, disable confirm. | PARTIAL, VERIFIED_TEST, UNVERIFIED_RUNTIME |
| Records Search | Search and filter Manager records. | Empty result, API error, no silent mock. | UNVERIFIED |
| Workflows | Create/manage requests using exact backend/OpenAPI fields. | Draft/submitted/approved/rejected/scheduled/guarded. | CONTRADICTED |
| Request Detail | Separate approval, scheduling and execution; show source-backed evidence only. | Stale diff, guarded execute, forward recovery plan. | CONTRADICTED |
| Fleet/Nodes | Show node cards/table, health, enrollment, one-shot/continuous processing mode. | One-time token, confirmation, forbidden. | PARTIAL, UNVERIFIED |
| Topology | Show HA, replication, TSIG, SLO, validation. | Dry-run, foundation, redacted secrets. | DRY_RUN, UNVERIFIED |
| Security/Compliance | Show source-backed compliance and security status. | Foundation identity, session/metrics gaps, break-glass default. | PARTIAL, UNVERIFIED |
| Audit | Show source-backed integrity, export and local anchor without fabricated WORM/Merkle claims. | Local/offline anchor, read-only auditor behavior. | PARTIAL, VERIFIED_CODE, VERIFIED_TEST, VERIFIED_RUNTIME; B0016 passes the exact Docker presentation aggregate, while independent QA and production anchoring remain open |
| Backup/DR | Supplemental export, verify, restore planning/rehearsal, support bundle. | `CanExecute=false`, encryption warning, artifact rehearsal, support redaction. | PARTIAL, UNVERIFIED |
| Ops | Health, metrics exposure, alerts, acceptance runs. | Alert status, evidence freshness, diagnostics. | PARTIAL, UNVERIFIED |
| Release/UAT | Readiness, limitations, demo status. | Historical versus current-SHA evidence. | UNVERIFIED |
| DNSSEC | DNSSEC status, plan, validate, trust anchor. | Disabled/foundation, no private key. | FOUNDATION |
| Secure DNS | Secure listener/cert status and validation. | Disabled/foundation, no cert private key. | FOUNDATION |
| Integrations | Identity provider inventory plus bounded disabled-by-default OIDC login. | OIDC BFF/Manager and durable subject-binding paths are source/schema-tested; LDAP, enterprise mapping, MFA, live provider and accepted lifecycle remain open. | PARTIAL |
| Settings | System/version/notices foundation. | Restricted to Platform Admin. | PARTIAL |

## 6. Field-Level Validation Expectations

| Flow | Required fields | Validation |
|---|---|---|
| Zone create | Name, type/kind where exposed, owner/site if configured | Valid DNS zone name, uniqueness/conflict, required reason if workflow-backed |
| Record create/edit | Zone, name, type, TTL, values, owner/reason/ticket if exposed | Type-specific value validation, positive TTL, CNAME conflict warning, no empty values |
| Change request | Title, reason, zone, operation, payload, optional ticket | Required title/reason, valid payload, diff available, risk computed |
| Approval/rejection | Request ID, comment where required | Actor cannot approve own request if policy says no; quorum shown |
| Enrollment token | Allowed role(s), site, expiry | Future expiry, role/site valid, token displayed once |
| Backup | Label/reason where exposed | Idempotency, encryption mode recorded, no key export |
| Restore plan | Backup ID, target mode | Warn if encrypted key needed; execution disabled by default |
| Secure DNS listener | Protocol, bind, port, cert reference | Port valid, cert path/reference only, no private key inline |
| DNSSEC plan | Zone ID, policy if exposed | No private key exposure; unsupported status must be honest |

## 7. State Transition Requirements

| Object | Valid transition examples | Guardrails |
|---|---|---|
| Change/deployment | Draft -> Submitted -> Approved -> Queued -> Applying -> Verifying -> Active; exceptional Failed, Rolled Back and Drifted states | Quorum, expected generation, durable delivery, fencing, independent verification; recovery creates a newer generation |
| Node | enrolled -> active -> degraded -> disabled | Disable confirmation, health gates, certificate/signed-state checks |
| Supplemental export | created -> verified -> restore-plan-created -> restore-rehearsed | Current restore is rehearsal-only and never replaces database state; production DR uses FRD-MAT-011 |
| Topology plan | draft -> validated -> planned -> simulated/accepted | Production apply disabled by default and requires plan/gates |
| Audit export/anchor | export-created -> anchored -> verifiable | Local/offline anchor foundation; no raw secrets |

## 8. Open Functional Gaps

| Gap | Impact | Related GA gate |
|---|---|---|
| Production restore execution not complete | DR workflow cannot be production-certified. | GA-RESTORE |
| Production service reload not validated | DNS config apply cannot be certified on real hosts. | GA-DNS, GA-HA |
| Enterprise identity runtime incomplete | AD/IdP/MFA enterprise use is not GA-ready. | GA-IDENTITY |
| DNSSEC signing/rollover not complete | DNSSEC cannot be sold as production-ready. | GA-DNSSEC |
| Secure DNS live listeners not proven | DoT/DoH cannot be GA-claimed. | GA-SDNS |
| Production HA orchestration dry-run only | Controlled failover/rollout not product-executable. | GA-HA |
| Advanced editors partial | Some admin tasks still require future UI/API work. | GA-UX |

## 9. Approval

| Role | Name | Status | Date |
|---|---|---|---|
| Product Owner | TBD | Draft | TBD |
| QA Lead | TBD | Draft | TBD |
| Frontend Lead | TBD | Draft | TBD |
| Backend Lead | TBD | Draft | TBD |
| Security Lead | TBD | Draft | TBD |
| DNS Admin Representative | TBD | Draft | TBD |
# HEXDNS-IAM-USER-PROVISIONING Addendum

Functional requirements:

- Expose `GET/POST /api/v1/security/users`, `GET/PATCH /api/v1/security/users/{id}`, `PUT /api/v1/security/users/{id}/roles`, `POST /enable`, `POST /disable`, and `GET /api/v1/security/roles`.
- Require `security:read` for reads and `security:write` plus a human principal and `Idempotency-Key` for mutations.
- Drive the console Security Users tab from the API-backed directory and drive the Roles tab from the backend role catalog.
- Provide create, edit, role replacement, enable, and disable flows with confirmations for Platform Admin elevation and user disable.
- Keep reset-password, unlock, local auth, LDAP/OIDC login, durable OIDC bindings, API-token, workflow, Agent, and lab behavior backward compatible.

# HEXDNS-QUERY-VOLUME-PLAN-001 Addendum

`FRD-QV-001` operational telemetry requirements:

- Expose bounded `GET /api/v1/ops/dns/query-volume`, `/response-codes`, `/cache`, and `/data-quality` routes under `ops:read`.
- Construct PromQL only from fixed Manager templates and allowlisted scope filters.
- Render `/overview` from API data with range/site/plane controls and explicit GOOD, PARTIAL, STALE, UNAVAILABLE, and measured-zero behavior.
- Keep recursive client demand and authoritative workload separate.
- Keep DNS serving independent of Prometheus, Manager, exporter, Grafana, and future analytics storage.

`FRD-QV-002`: Per-zone, QTYPE, transport, and other detailed breakdowns remain disabled until Product, Security/Privacy, and performance owners approve their exact dimensions, access policy, retention, and failure budget.
