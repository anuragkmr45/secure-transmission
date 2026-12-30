---
title: HexDNS Airgap Technical Requirements Document
status: draft-current-sha-review
scope: HexDNS Version 1
owner_role: Principal Architect and Tech Lead
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-17
supersedes: [docs/technical/02_TRD_Technical_Requirements.md]
related_requirements: [TRD]
related_adrs: [ADR-0020, ADR-0021, ADR-0022, ADR-0023, ADR-0024, ADR-0025, ADR-0026, ADR-0027, ADR-0028, ADR-0029, ADR-0030, ADR-0031]
---

# HexDNS Airgap Technical Requirements Document

Document version: `0.1-draft`  
Product basis: `v0.22.0-rc3`  
Readiness statement: current-SHA UAT/demo readiness is `UNVERIFIED`; historical `v0.22.0-rc3` evidence reported internal UAT/demo readiness; not production GA
Owner: Engineering Lead  
Required reviewers: Architecture, Backend, Frontend, Agent, Security, SRE, Release/Installer

## 1. Purpose

This TRD defines technical requirements for the architecture, APIs, data model, DNS engines, agent, HA topology, security, backup, observability, installer, testing, and operations of HexDNS Airgap. The bounded current-baseline default CI and cleanup now pass, and fixed route/method parity is 190/190. Browser UAT, strict RC, recovery/PITR, broader contract defects and production gates remain open; current-SHA readiness is `UNVERIFIED`, and the product is not production GA.

### 1.1 As-built and target separation

The current as-built architecture is maintained in `docs/architecture/AS_BUILT_HEXDNS_V1.md`. At the reviewed baseline, Manager direct apply and workflow execution call the PowerDNS API and Agent desired-state processing was explicit `poll-once`. B0012 adds process-level continuous reconciliation and local version-based restart guards. B0011 adds a workflow-only provider-dispatch outbox, fail-closed ambiguous-outcome recovery, an Agent inbox/high-water with acknowledged-terminal capacity compaction, a per-node renewable desired-state queue with bounded expiry retry/dead-letter quarantine, and a privileged audited retry/supersede surface. Claim and renewal responses carry Manager time so the Agent derives a conservative monotonic deadline without inter-host wall-clock comparison. Commit `42353d0` adds a latched process-local Manager wall-versus-monotonic jump guard: divergence above five seconds denies claim/renewal before queue mutation and degrades readiness, metric and alert state with a redacted audit. The guard resets on Manager restart, samples only claim/renewal and is not external trusted time or multi-Manager consensus. Capacity compaction does not repair corrupt, unresolved, unacknowledged or ambiguous Agent state. Commit `142f0f3`/migration 037 add an opt-in signed per-zone generation/hash/initial-epoch/token projection and Agent-local high-water with stale/replay rejection, but the transport claim and new token are not a renewable PowerDNS writer lease or gateway fence. Commits `4767cbe`/`11297e7` add exact same-provider read-back for Manager workflow/direct/rollback records, while `bb9a576`/`c68820b` add a Manager compatibility reservation and only exact same-provider success reconciliation. Independent observed-state reconciliation and common Agent-only delivery for compatibility zone/ACME/manual paths remain absent. The target architecture is an in-place V1 evolution: Manager owns approved intent and coordination; a node-scoped fenced Agent is the only normal hidden-primary writer after cutover; PowerDNS owns effective serial; an independent observer records serving evidence; recovery creates a newer forward generation.

## 2. System Context

```text
User browser
  -> HexDNS Admin Console (React/Vite)
      -> Manager API
          -> PostgreSQL
          -> PowerDNS Authoritative provider/lab
          -> Unbound resolver config/rendering
          -> dnsdist edge config/rendering
          -> Node agents
          -> Backup/support/offline bundle tooling
          -> Metrics, alerts, diagnostics, audit, security/compliance

HA model:
  DC1/DC2
    hidden primary
    authoritative secondaries
    resolver pools
    dnsdist edge pools
    TSIG-secured AXFR/IXFR
```

## 3. Architecture Requirements

| ID | Requirement | Owner | Priority | Verification | Acceptance criteria | Status | Evidence |
|---|---|---|---|---|---|---|---|
| TRD-ARCH-001 | The system shall run without public SaaS runtime dependency. | Architecture | P0 | Architecture/doc review, lab smokes | Manager, console, DNS services, DB, and scripts operate locally in lab. | PARTIAL, LAB_ONLY, VERIFIED_RUNTIME | Current-SHA backend/DNS lab runs locally; console/browser and offline-install proof remain absent |
| TRD-ARCH-002 | The Manager API shall be the control-plane authority. | Backend | P0 | OpenAPI, backend tests | Frontend and agents use Manager APIs for state, auth, workflow, and health. | VERIFIED_CODE, PARTIAL | Manager route/code inventory; direct provider writers remain |
| TRD-ARCH-003 | PostgreSQL shall persist control-plane state. | Backend | P0 | Migration/test review | Zones, records, workflow, nodes, audit, backup, topology, security, DNSSEC, secure DNS data have migrations. | VERIFIED_CODE, LAB_ONLY, VERIFIED_RUNTIME | Current-SHA lab smokes apply Manager migrations repeatedly; production migration/upgrade recovery remains unproven |
| TRD-ARCH-004 | DNS engines shall remain bounded behind provider/renderer interfaces. | DNS Platform | P0 | Code review, provider smokes | PowerDNS/Unbound/dnsdist integration does not leak direct engine assumptions into all APIs. | PARTIAL, VERIFIED_RUNTIME | Current-SHA provider apply/delete and PowerDNS/Unbound/dnsdist paths pass in the lab |
| TRD-ARCH-005 | Production-destructive operations shall be disabled by default and environment overrides shall be explicit. | Security/Ops | P0 | Config and Compose review, smokes | Binary/on-prem writer flags default false; lab overrides are disclosed; current restore is disabled by default and enabled mode is non-destructive rehearsal-only. | PARTIAL | Base lab enables direct apply/workflow execution/rollback |
| TRD-ARCH-006 | The frontend shall support explicit API/mock modes with exact Manager contracts and truthful source/evidence labels. | Frontend | P0 | E2E, production-build negative matrix and schema contract | API mode calls `/api/v1`; mock mode is explicit development configuration with zero Manager traffic/token; production bundles default API and reject mock, conflicting or invalid mode values; source origin is separate from observed/stale/historical/unverified/foundation evidence; actor/workflow fields and action copy match backend behavior. | PARTIAL, VERIFIED_CODE, VERIFIED_TEST, VERIFIED_RUNTIME | T0443/T0445 and the broader browser contracts pass in the 142/142 exact same-daemon Docker aggregate. Manager canonical observation metadata, independent QA/security/UAT and broader schema deviations remain open. |

## 4. API Requirements

| ID | Requirement | Owner | Priority | Verification | Acceptance criteria | Status |
|---|---|---|---|---|---|---|
| TRD-API-001 | OpenAPI shall describe every fixed public Manager route/method and exact request/response schema. | Backend | P0 | Complete route/schema/version parity validator | Zero missing routes; body optionality, frontend fields, and the documented root-version propagation contract match runtime/build behavior. | PARTIAL, CONTRADICTED; fixed routes are 188/188 including the bounded Manager zone desired-state and change-set operations, and T0390 source, T0393 bounded artifact, T0391 public/fleet/browser, and T0392 stable-regression parity pass their recorded scopes, while Dockerized broad browser quality and broader schema/frontend deviations remain |
| TRD-API-002 | Auth APIs shall include bootstrap, login, logout, me, API token lifecycle, password change, auth-event retrieval, reset, and unlock routes. | Backend/Security | P0 | Complete route/schema parity and security tests | Every implemented fixed route is documented; endpoints are RBAC/audit-aware where mutating. Actor `type`, restrictive `scopes`, and effective `permissions` have distinct exact semantics; Manager routes never trust the projection. | PARTIAL, VERIFIED_CODE, VERIFIED_TEST, VERIFIED_RUNTIME; the full pinned Manager suite and exact Docker actor/permission contracts pass, while T0388 independent security/custom-role/live-scope QA remain open. |
| TRD-API-003 | DNS APIs shall distinguish Manager control-plane CRUD, guarded legacy provider writes, and target governed deployment. | Backend/DNS | P0 | Contract/RRset/provider tests | Record CRUD persists Manager record/audit state only and never claims change-request creation, provider invocation, publication, propagation or serving activation. Guarded `/dns/apply` is a separate compatibility provider command; workflow execution is separate again. Complete-RRset deployment preserves siblings, and target Active requires independent evidence. | PARTIAL, VERIFIED_SCHEMA, VERIFIED_TEST, VERIFIED_POSTGRESQL, CONTRADICTED; T0384 freezes the truthful CRUD boundary. B0010 preserves siblings and commit `29178d9` adds default-disabled Manager generation/hash concurrency and immutable complete-RRset change sets. Approval linkage, live PowerDNS publication/serial, Agent-only writing and independent Active evidence remain open. |
| TRD-API-004 | Workflow APIs shall support exact request lifecycle, diff, approval, schedule, distinct execute and forward-recovery plan. | Backend | P0 | Exact OpenAPI/frontend/backend, concurrency, failure and lifecycle tests | Approval/rejection keeps its strict optional-note and principal-scoped decision-key contract. Schedule accepts exactly one non-null object, bounded to 32 KiB, containing exactly one RFC3339 `scheduledFor`; invalid input fails closed. Unschedule, execute and `run-due` reject every supplied body byte. Schedule/unschedule are conditional on Approved/Scheduled, and schedule atomically creates/resets a durable job. The optional Manager worker uses expiring claims, stable execution identity, per-zone order, bounded retry, dead-letter state, restart reconciliation and migration backfill. Execution start atomically rechecks status/time/due before provider invocation. `run-due` remains a compatibility scanner. Browser success requires GET-observed exact state. | PARTIAL, VERIFIED_TEST, VERIFIED_LAB, VERIFIED_CONFIG; the B0015 source and fresh-PostgreSQL candidate covers durable dispatch, lease recovery and backfill, but independent QA/regression/UAT remains pending. T0446 replay, claim heartbeat, loading/error presentation, quorum/stale enforcement, DNS publication and forward recovery remain open. |
| TRD-API-005 | Node APIs shall support enrollment, desired state, heartbeat, health, config apply and service health while distinguishing compatibility one-shot behavior, the process-level continuous candidate and target hardened operation. | Backend/Agent | P0 | Agent contract/runtime tests | B0012 adds tested no-command/`run` continuous polling, bounded retry/jitter, atomic state and version-based restart/duplicate guards; `poll-once` remains explicit. B0011 now claims the oldest per-node task through a five-minute lease, renews an exact live node/task/token claim near half-life, retains terminal acknowledgement across restart, returns idle on `204`, exposes authorized sanitized dead-letter inventory plus audited retry/supersede, purges acknowledged raw claim material, and compacts only acknowledged terminal history at the 1,024-entry Agent limit. Claim and renewal responses include Manager time; Agent converts the Manager-authored window into a conservative monotonic deadline and rejects missing/malformed, non-positive, excessive or transit-expired windows. Renewal uses hash-only Manager token retention and redacted audit. Commit `42353d0` adds a latched process-local Manager wall-versus-monotonic jump guard: divergence above five seconds returns no-store `503 AGENT_LEASE_TIME_UNSAFE` before store mutation, emits a redacted denial audit, fails readiness, clears `hexdns_agent_lease_clock_safe` and activates critical `AgentLeaseClockUnsafe`. It is traffic-sampled, resets on restart and does not provide external trusted time or multi-Manager agreement. Commit `0c95da6` permanently retires unleased polling plus identity-free/tokenless results: the authenticated GET is an audited no-store `410` tombstone, results always require delivery identity and claim token, and no shipped or Manager configuration restores the compatibility path. Commit `0c7a428` retains a cumulative count/time/chained digest for compaction and refuses unresolved, unacknowledged or malformed evidence; it is not general repair. Manager-first rolling upgrade is required because a new Agent fails closed against an old response without `serverTime`. Bearer default and optional signing remain; TRD-MAT-008 defines the still-unmet hardened container/gateway/fencing target. | PARTIAL, VERIFIED_CODE, VERIFIED_TEST, VERIFIED_POSTGRESQL, VERIFIED_LAB, UNVERIFIED_RUNTIME |
| TRD-API-006 | Topology APIs shall support sites, topology, validate, plan, health, pools, and guarded apply. | Backend/HA | P0 | HA/deployment smokes | Planning and validation work; production apply is gated. | DRY_RUN, LAB_ONLY, VERIFIED_RUNTIME |
| TRD-API-007 | Replication/TSIG APIs shall expose status, history, SLO, custody, rotation due, and safe checks. | Backend/DNS | P0 | TSIG/IXFR smokes | Lab AXFR/IXFR/TSIG proof exists and secrets are redacted. | LAB_ONLY, UNVERIFIED_RUNTIME |
| TRD-API-008 | Backup/support APIs shall expose supplemental export, verify, manifest, download metadata, restore planning/rehearsal, and support bundle flows. | Backend/Ops | P0 | Archive/restore contract and support smokes | Export is labelled portable JSON-plus-docs and now carries compact restore-safety metadata for desired-state generation/hash and delivery-fence epoch/token preflight. Restore always reports `CanExecute=false`; enabling the flag runs a dry-run archive checksum, manifest-artifact and replay-safety metadata rehearsal only. | PARTIAL, DRY_RUN |
| TRD-API-009 | Security APIs shall expose password/session/token/break-glass/audit/compliance/identity foundation. | Backend/Security | P0 | Security smokes | Security/compliance endpoints exist; identity runtime is foundation. | PARTIAL, VERIFIED_RUNTIME |
| TRD-API-010 | DNSSEC APIs shall expose zone status, plan, enable/disable guard, validate, and trust anchor. | Backend/DNS | P1 | DNSSEC smoke | Honest foundation/unsupported/supported states; no private key exposure. | FOUNDATION |
| TRD-API-011 | Secure DNS APIs shall expose policies, listeners, validation, certificates/status. | Backend/DNS | P1 | Secure DNS smoke | Disabled-by-default foundation; no private key logging. | FOUNDATION |
| TRD-API-012 | Mutating APIs shall require idempotency where specified. | Backend | P0 | E2E mutation, concurrency, timeout and restart contract | Browser sends generated idempotency keys. Approval/rejection reserve them per principal. Workflow execution reserves them globally only in the atomic execution-start transaction after eligibility checks; reuse conflicts without provider/state mutation. Browser reconciliation never retries an uncertain schedule/unschedule/execute request. These are conflict-only controls: canonical request identity, retained response replay, expiry, endpoint-wide coverage and reload/restart/timeout-after-commit semantics remain T0446. | PARTIAL |

As-built addendum for `TRD-API-005`: commits `747e3a3`/`00901ab` default real Agent apply to required signed desired-state DNS observation. Manager validates, persists and signs `activationProbes`; after staged rendering but before active-file promotion/service action, validation requires the delivered list to contain at least one valid required probe. Every required result must pass before last-known-good or terminal success, including restart recovery and active-version no-op acknowledgement; dry-run remains non-mutating and reports the probe phase as skipped. Expectations are supplied through the API rather than derived from the approved RRset/hash/serial, matching permits extra answers, and the mutating Agent performs the observation. This does not satisfy the content-derived independent observation required by `TRD-MAT-006` or the production container/typed activation gateway required by `TRD-MAT-008`.

### 4.1 HexDNS V1 architecture-maturity technical requirements

| ID | Technical requirement | Decision | Tracker | Current status |
|---|---|---|---|---|
| TRD-MAT-001 | Manager transactionally stores approved intent and coordination. A node-scoped fenced Agent becomes the only normal logical hidden-primary writer; central Manager/operator PowerDNS access is removed after canary, and signed expiring break glass uses the same exclusive node-local gateway. | ADR-0020 | HDNS-E007 / HDNS-S010 | PRODUCTION_GAP |
| TRD-MAT-002 | Production uses explicit zone ownership, hidden writable primary, read-only secondaries, scoped TSIG NOTIFY/AXFR/IXFR, management-local PowerDNS API, and separate recursive/authoritative ingress and health. | ADR-0021 | HDNS-E007 / HDNS-S010 | PRODUCTION_GAP |
| TRD-MAT-003 | One zone-scoped deployment generation orders canonical RRset/change-set intent. Representation includes canonicalizer/schema version, all siblings, expected/new zone generation/hash and per-RRset hashes; stale writes are `409`, canonical no-ops allocate nothing, and consistency-required multi-RRset serving changes are gated on proven provider atomicity. | ADR-0022 | HDNS-E003 / HDNS-S006 | PARTIAL; commit `29178d9` implements Manager persistence/API plus live PostgreSQL concurrency, no-op/replay, immutability and drift checks. Migration 033 closes the covered first-opt-in remote-call race, and migrations 034–035 permit only exact same-provider success reconciliation plus historical metadata-hash repair. Cross-component Agent/observer use, serving atomicity and forward recovery remain PRODUCTION_GAP. |
| TRD-MAT-004 | A single database transaction creates desired state, deployment ledger and outbox. Dispatcher and durable Agent inbox implement at-least-once delivery, idempotency-result retention, per-zone ordering, claim expiry, backoff/jitter and dead letter. | ADR-0023 | HDNS-E005 / HDNS-S008 | PARTIAL; bounded workflow outbox/attempt, node issuance/task/result/inbox ledgers, leases, replay/dead-letter handling, Manager compatibility reservation, exact same-provider ambiguous-success reconciliation and fenced DNSSEC enable/disable replay pass current 37-migration PostgreSQL/regression/security tests. Migration 037 adds opt-in signed per-zone control-channel ordering/high-water. A common PowerDNS-enforced renewable writer lease, independent observation, DNSSEC lifecycle/rollover, multi-Manager failover and forward recovery remain PRODUCTION_GAP. |
| TRD-MAT-005 | Signed deploy envelopes carry protocol/schema/canonicalizer versions, node/zone scope, generation, zone epoch, writer lease/fencing token, recovery epoch and expiry; Agent persists highest seen and rejects replay/downgrade. | ADR-0024 | HDNS-E006 / HDNS-S009 | PARTIAL; commit `142f0f3` binds selected managed zone generation/hash, initial epochs, same-node monotonic token and envelope window into signed desired state, and the Agent persists per-zone high-water before mutation. Signature/expiry are required for fenced envelopes. Unfenced delivery, rollback-resistant storage, renewable lease/gateway enforcement, epoch transition/promotion, multi-Manager failover and forward recovery remain PRODUCTION_GAP. |
| TRD-MAT-006 | Desired, deployment-attempt and observed-state stores are separate. An independent non-writer records effective primary hash/serial via DNS/read-only projection (not a native writer-capable API key), secondary quorum, resolver probes, drift class and convergence state. | ADR-0025 | HDNS-E008 / HDNS-S011 | PRODUCTION_GAP |
| TRD-MAT-007 | Forward recovery selects last independently verified content and creates a newer zone deployment generation and effective serial under a valid fence. Zone epoch changes only on ownership transfer and recovery epoch only on restore/recovery-authority invalidation; inverse provider rollback and old-generation activation are forbidden. | ADR-0026 | HDNS-E009 / HDNS-S012 | PRODUCTION_GAP |
| TRD-MAT-008 | Agent is a non-root continuous container with jittered polling and durable state; per-service volumes plus typed non-root Unix-socket activation gateways provide fixed validation/reload/status/own-child restart without a Docker socket, arbitrary shell or raw PowerDNS key. | ADR-0027 | HDNS-E006 / HDNS-S009 | PRODUCTION_GAP |
| TRD-MAT-009 | Human workflow and machine automation use separate authorization/state paths. ACME DNS-01 retains its narrow endpoints but enforces principal/zone/owner/type/TTL scope, idempotent check/cleanup and audit. | ADR-0028 | HDNS-E004 / HDNS-S007 | PARTIAL |
| TRD-MAT-010 | Console uses a BFF session boundary with Secure/HttpOnly/SameSite cookies, CSRF, CSP, exact CORS, rotation/revocation, rate limit, provider-signed authentication assurance, and action-specific step-up; backend RBAC remains authoritative. | ADR-0029 | HDNS-E010 / HDNS-S013 | PARTIAL provider-signed BFF session-establishment and Manager access-token assurance; provider-ceremony proof, action-specific step-up, and production acceptance remain PRODUCTION_GAP. |
| TRD-MAT-011 | Production DR uses pgBackRest repositories, WAL archiving/PITR, isolated restore, recovery epoch and post-restore DNS reconciliation; PostgreSQL uses TLS, migration/runtime role separation, HA and stale-primary fencing. | ADR-0030 | HDNS-E011 / HDNS-S014 | PRODUCTION_GAP |
| TRD-MAT-012 | Trusted time gates signing; candidate PowerDNS online signer uses non-exportable HSM custody only after exact experimental-PKCS#11 profile qualification. Agent PKI binds CSR, atomically stages cert+CA and retires old fingerprint after reconnect; no key enters ordinary state/evidence. | ADR-0031 | HDNS-E011 / HDNS-S014 | PRODUCTION_GAP |

## 5. Data And Migration Requirements

| ID | Requirement | Owner | Priority | Verification | Acceptance criteria | Status |
|---|---|---|---|---|---|---|
| TRD-DATA-001 | Migrations shall be ordered, committed, and included in validation. | Backend | P0 | `make test`, `make rc-validate` | Migration suite applies in lab/test. | VERIFIED_CODE, UNVERIFIED_RUNTIME |
| TRD-DATA-002 | Audit rows shall support hash-chain integrity. | Backend/Security | P0 | audit integrity smoke | Current and legacy audit rows are handled correctly. | PARTIAL, VERIFIED_RUNTIME |
| TRD-DATA-003 | Backup metadata shall include encryption mode/status without keys. | Backup | P0 | encrypted backup smoke | Metadata records encryption safely. | PARTIAL, UNVERIFIED_RUNTIME |
| TRD-DATA-004 | Deployment/topology planning state shall remain non-destructive by default. | HA/Ops | P0 | deployment smokes | Plans/simulations persist safely and do not execute remote changes. | DRY_RUN, UNVERIFIED_RUNTIME |
| TRD-DATA-005 | DNSSEC and secure DNS models shall not store private keys in API-visible fields. | DNS/Security | P0 | scans/review | Public responses omit key material. | FOUNDATION |

## 6. Component Requirements

| ID | Component | Requirement | Verification | Status |
|---|---|---|---|---|
| TRD-COMP-001 | Admin Console | Shall integrate with exact Manager/OpenAPI contracts, preserve explicit mock mode, and render only source-backed state/evidence. Schedule/unschedule/execute API-mode outcomes require GET-observed exact state; fixed sanitized copy replaces backend messages; only an exact safe echo of the browser-generated request ID may render. Per-request reconciliation locks are in-memory, not durable. | Contract and Playwright API/mock E2E | PARTIAL, VERIFIED_TEST, BOUNDED_UAT; T0370 QA, T0371 regression and T0372/T0378 real-role UAT are Done at bounded scope. T0378 adds one direct PowerDNS authoritative UDP/TCP observation. B0009/T0388 actor security closure, T0446 durability, dnsdist/Unbound/fleet observation and production acceptance remain open. |
| TRD-COMP-002 | Manager API | Shall enforce auth/RBAC/audit for protected mutations. | backend tests, security smokes | PARTIAL, VERIFIED_RUNTIME |
| TRD-COMP-003 | PostgreSQL | Shall persist state and support audit-chain transactional serialization. | `make rc-validate` | VERIFIED_CODE, UNVERIFIED_RUNTIME |
| TRD-COMP-004 | PowerDNS Authoritative | Shall support lab DNS and TSIG AXFR/IXFR proof. | lab DNS/TSIG/IXFR smokes | PARTIAL, LAB_ONLY, VERIFIED_RUNTIME |
| TRD-COMP-005 | Unbound | Shall support lab resolver path and trust-anchor rendering foundation. | lab DNS/DNSSEC smokes | PARTIAL, LAB_ONLY, VERIFIED_RUNTIME |
| TRD-COMP-006 | dnsdist | Shall support lab edge path and secure listener rendering foundation. | lab HA/secure DNS smokes | PARTIAL, LAB_ONLY, VERIFIED_RUNTIME |
| TRD-COMP-007 | Node Agent | CLI enrolls and retains `poll-once`; no-command/`run` modes continuously reconcile with cancellation and local restart guards. After staged rendering but before active-file promotion/service action, real apply defaults to validation of at least one required local DNS probe and withholds LKG/terminal success unless all required results pass; restart/no-op recovery repeats the observation and safe dry-run reports it skipped. Opt-in signed per-zone delivery metadata advances a durable Agent-local anti-replay high-water before mutation. Target hardened packaging, mandatory signed identity for all delivery, PowerDNS writer-gateway enforcement, content-derived independent read-back and typed activation remain TRD-MAT-008/TRD-MAT-006. | Agent contract/runtime/restart/service-health smokes plus migration-037 zone-fence tests | PARTIAL, VERIFIED_CODE, VERIFIED_SCHEMA, VERIFIED_TEST, VERIFIED_POSTGRESQL, VERIFIED_LAB, UNVERIFIED_RUNTIME |
| TRD-COMP-008 | Backup tooling | Shall create/verify backups and support encrypted archive mode. | backup/encrypted backup smokes | PARTIAL |
| TRD-COMP-009 | Support bundle tooling | Shall collect diagnostics and redact secrets. | support/secret scans | VERIFIED_CODE, UNVERIFIED_RUNTIME |
| TRD-COMP-010 | Offline/release tooling | Shall create and verify RC/offline bundles. | rc-bundle/rc-validate | PARTIAL |

## 7. Security Requirements

For `TRD-SEC-001`/`TRD-MAT-010`, commit `f5d3595` adds descriptor-based, no-final-symlink, owner-only, regular/non-empty/64-KiB-bounded custody for the configured BFF Manager client private key. Expected-red custody was 1/4; corrected custody is 4/4 and full-layout BFF/OIDC units are 67/67. Exact reviewed source `8ebca251` passed the 41-migration frontend aggregate, live confidential Keycloak/Manager mTLS lifecycle, complete security, and stable regression including scheduler 61/61, so `HDNS-B0028` is accepted at this bounded startup-custody scope. Local PEM/pair/chain/lifetime validation, revocation, CA rollover, clean-target offline qualification, broader independent identity QA/UAT, and production acceptance remain absent. The current source also has a bounded, validated BFF outbound CA/client-certificate/key `SIGHUP` reload that retains the previous bundle on failure; this is source-tested transport handling, not production certificate lifecycle acceptance. Production certificate lifecycle is a HexShield trust-plane responsibility, not a HexDNS DNS-record rotation function.

For the same controls, commit `fac09fa` adds local X.509/private-key parsing, exact-pair proof, and current validity-window enforcement. Expected-red is 0/2; corrected focused coverage is 6/6 and complete BFF/OIDC coverage is 69/69. Exact aggregate, live mTLS identity, complete security, and scheduler regression 61/61 pass, so `HDNS-B0029` is accepted at startup current-pair scope. Commit `d7d0be6` separately requires that current certificate to be a non-CA leaf containing explicit TLS `clientAuth`; three wrong-purpose cases were 0/3, final focused Manager mTLS coverage is 9/9, complete BFF/OIDC is 85/85, and aggregate `t0395-d7d0be60-97603`, live run `b0008-live-oidc-d7d0be60-98281`, complete security, and scheduler regression 61/61 pass. This closes `HDNS-B0032` only at leaf-purpose scope. Complete local chain/revocation policy, exclusive-EKU minimization, trusted-time operations, issuance/renewal/rolling rotation, and CA rollover remain absent or unqualified and stay owned by the approved trust plane; the bounded BFF outbound bundle reload is implemented but does not qualify those production lifecycle controls.

Commits `6814b92` and `f8df639` add exact provider-signed ACR/AMR and authentication-age enforcement to `TRD-SEC-001`/`TRD-SEC-006`/`TRD-MAT-010`, including a direct regression proving refresh cannot extend the original assurance deadline. Expected-red was 0/12; final targeted coverage is 13/13 and complete BFF/OIDC coverage is 82/82. Exact aggregate `t0395-f8df6393-55100`, live Keycloak run `b0008-live-oidc-f8df6393-55733`, complete security, and scheduler regression 61/61 pass, so `HDNS-B0030` is accepted only at provider-signed session-establishment scope. Commit `05b005e` separately closes `HDNS-B0031` at bounded Manager access-token assurance scope after 0/4 and 4/21 expected-red checkpoints; final new focused coverage is 39/39, aggregate `t0395-a2818ef2-81368`, live run `b0008-live-oidc-a2818ef2-81993`, complete security, and scheduler regression 61/61 pass. Provider MFA-ceremony mapping, action-specific step-up, broader independent UAT, and production acceptance remain open.

| ID | Requirement | Verification | Status |
|---|---|---|---|
| TRD-SEC-001 | Local auth shall remain functional while browser sessions are protected by TRD-MAT-010. API mode uses a same-origin BFF and opaque production Secure/HttpOnly/SameSite=Strict cookie; local Manager and Keycloak access/refresh/ID tokens remain server-side. | Exact Docker BFF/OIDC/session/CSRF/actor/binding/rate-limit/CSP/assurance contracts plus live provider, fullstack, durable-session, and independent security tests | PARTIAL, VERIFIED_CODE, VERIFIED_SCHEMA, VERIFIED_TEST, VERIFIED_RUNTIME; exact source `d7d0be6` passes all 41 migrations, PostgreSQL BFF 14/14, complete BFF/OIDC 85/85, and browser/API/mock contracts 143/143 in `t0395-d7d0be60-97603`. Live Keycloak run `b0008-live-oidc-d7d0be60-98281` covers confidential authorization code/PKCE, durable binding, exact signed ACR/AMR/authentication age at BFF and Manager, refresh without assurance extension, Manager mTLS authorization with a non-CA explicit-`clientAuth` leaf, encrypted least-privilege custody, logout/revocation, and browser isolation. Provider MFA-ceremony acceptance, action-specific step-up, complete local chain/revocation policy, production credential lifecycle, database/proxy/HA qualification, and broader independent acceptance remain open. |
| TRD-SEC-002 | RBAC shall protect all manager mutations server-side. | tests/review | PARTIAL, VERIFIED_RUNTIME |
| TRD-SEC-003 | Password, session, API token, lockout, and break-glass policies shall be configurable. | security smokes | PARTIAL, VERIFIED_RUNTIME |
| TRD-SEC-004 | Audit hash-chain verification and export shall exist. | audit smokes | PARTIAL, VERIFIED_RUNTIME |
| TRD-SEC-005 | Raw secrets shall be redacted in UI/API/support/metrics/logs. | secret scans/E2E | PARTIAL, VERIFIED_RUNTIME |
| TRD-SEC-006 | LDAP, OIDC and MFA shall remain disabled by default. OIDC may be enabled only with the bounded BFF/Manager contract, explicit issuer/subject binding, and configured signed authentication-assurance policy; LDAP and HexDNS-owned MFA remain foundations. | identity configuration, BFF/OIDC/Manager binding/assurance tests and live-provider acceptance | PARTIAL, VERIFIED_CODE, VERIFIED_SCHEMA, VERIFIED_TEST, VERIFIED_RUNTIME; bounded signed ACR/AMR/authentication-age enforcement passes independently for BFF session establishment and Manager access-token authentication, but production Manager/PostgreSQL/proxy/HA integration, accepted linking ceremony, LDAP, enterprise group/role mapping, provider MFA ceremony, action-specific step-up, and broader independent acceptance remain open. |
| TRD-SEC-007 | Backup encryption shall support AES-GCM/file-key/dev-auto foundations without exposing keys. | encrypted backup smoke | PARTIAL |
| TRD-SEC-008 | TSIG key custody shall expose status without raw secrets. | TSIG custody smokes | PARTIAL |

## 8. DNS And HA Technical Requirements

| ID | Requirement | Verification | Status |
|---|---|---|---|
| TRD-DNS-001 | Lab DNS shall answer internal zones and refuse external recursion where expected. | lab DNS smoke | LAB_ONLY, VERIFIED_RUNTIME |
| TRD-DNS-002 | Legacy PowerDNS provider operations shall be labelled lab/break-glass and must preserve complete RRsets. | RRset/provider tests and lab DNS smoke | PARTIAL, VERIFIED_TEST, VERIFIED_POSTGRESQL, LAB_ONLY; B0010 groups siblings and projects same-workflow mutations, commit `29178d9` adds separate Manager generation concurrency, migration 033 closes the covered first-opt-in remote-call race, and migrations 034–035 allow only exact same-provider success reconciliation plus metadata repair. Unified Agent-only writing and independent serving QA remain absent. |
| TRD-DNS-003 | TSIG AXFR shall be proven in HA lab. | TSIG transfer smoke | LAB_ONLY |
| TRD-DNS-004 | IXFR shall be proven honestly or documented. | IXFR smoke | LAB_ONLY |
| TRD-DNS-005 | Hidden-primary and secondary topology shall be modeled. | HA smokes/docs | DRY_RUN, LAB_ONLY, VERIFIED_RUNTIME |
| TRD-DNS-006 | Production topology apply shall require validated plan/gates and remain disabled by default. | deployment smokes | DRY_RUN |
| TRD-DNSSEC-001 | DNSSEC shall be disabled by default and modeled without private key leakage. | DNSSEC smoke | FOUNDATION |
| TRD-SDNS-001 | Secure DNS transports shall be disabled by default and render/validate safely. | secure DNS smoke | FOUNDATION |

## 9. Operations And Installer Requirements

| ID | Requirement | Verification | Status |
|---|---|---|---|
| TRD-OPS-001 | Observability metrics, alerts, dashboards, diagnostics, and acceptance checks shall exist for UAT. | observability/acceptance smokes | PARTIAL, VERIFIED_RUNTIME |
| TRD-OPS-002 | Production retention and alert routing shall be defined before GA. | future ops review | PRODUCTION_GAP |
| TRD-OPS-003 | Installer scripts shall be dry-run and non-destructive by default. | installer smokes | DRY_RUN |
| TRD-OPS-004 | Production installer execution shall be implemented and certified before GA. | future GA gate | PRODUCTION_GAP |
| TRD-OPS-005 | Production upgrade/rollback shall be implemented or runbook-approved before GA. | future drill | PRODUCTION_GAP |
| TRD-OPS-006 | Production restore execution shall be implemented and certified before GA. | future DR drill | PRODUCTION_GAP |

## 10. Verification Requirements

| ID | Requirement | Current evidence | Status |
|---|---|---|---|
| TRD-TEST-001 | Core backend validation shall pass at the exact release SHA before tagging. | Current-SHA default CI backend/unit/integration/regression layers pass; strict RC tagging gate unrun | PARTIAL, VERIFIED_RUNTIME |
| TRD-TEST-002 | Frontend build, lint, an available unit or contract suite, and Playwright preparation shall pass at the reviewed SHA through frozen, pinned Docker tooling without host Node, npm, Bun, or Chromium; fullstack remains a separate integration gate. | T0395 implements a complete frozen Bun lock, digest/platform-pinned approved quality-image contract, Docker-only supported Make paths, bounded artifact handling, and an internal no-pull fixture. Exact reviewed source `11297e71226c0657d481e8ae8dfd77e3eb32fd13` passed all 31 migrations, client/SSR builds, lint over 181 files with zero errors and 16 warnings, scans, 142/142 exact contracts and zero-resource cleanup as `t0395-11297e71-852`; retained JSON SHA-256 is `204ec314f5b9f5c2deac8a5b44852a12e9ea936edcf7a60c0ee515d0d8809803`. T0398 focused transfer/qualification tests pass 27/27 and the real five-image `linux/arm64` source export self-verifies, but no initially empty local-Unix-socket daemon has imported and executed the artifact set using externally issued, independently hashed public-egress-denial evidence. Fullstack, clean-daemon execution, and offline mirror/rebuild qualification remain unrun | PARTIAL, VERIFIED_CODE, VERIFIED_TEST, VERIFIED_RUNTIME, UNVERIFIED_RUNTIME |
| TRD-TEST-003 | Playwright API, mock, role, mutation, route, no-secret and exact frontend/backend contract tests shall pass from a pinned browser image whose package/browser identity matches the frozen lock. | T0395 passed all 142 exact API/mock cases from the lock-matched pinned browser image with zero skipped/flaky/unexpected results, including opaque BFF-session and Keycloak browser-bearer-free cases; T0392 passed its bounded host subset with explicit opposite-project guards and a run-owned secret scan. Broad UAT, SSR/unknown-role fail-closed presentation, broader schema/body parity, and multi-browser coverage remain open | PARTIAL, VERIFIED_CODE, VERIFIED_TEST, VERIFIED_RUNTIME, UNVERIFIED_RUNTIME |
| TRD-TEST-004 | Lab DNS, HA, TSIG, IXFR, export/support, observability, security and compliance smokes shall pass at the reviewed SHA for UAT. | Current-SHA DNS, workflow, Agent, service-health, HA, security, audit, compliance and identity layers pass; TSIG/IXFR/export/support/full observability remain unrun | PARTIAL, VERIFIED_RUNTIME |
| TRD-TEST-005 | Performance, scale, soak, and chaos tests shall be added before GA. | not present | PRODUCTION_GAP |
| TRD-TEST-006 | Production install/upgrade/restore/reload tests shall be added before GA. | not present | PRODUCTION_GAP |

## 11. Constraints

- Runtime must preserve air-gap assumptions: no SaaS control plane and no public telemetry.
- Host port 53 must not be required for default lab.
- Direct DNS apply, workflow execution, restore execution, topology apply, and service reload must remain disabled or guarded by default outside explicit lab/dev configuration.
- Secrets, tokens, keys, TSIG raw material, DB passwords, and certificate private keys must not be logged or bundled.
- UAT evidence must not be represented as production GA proof.

## 12. Open Technical Decisions

| Decision ID | Question | Owner | Blocks |
|---|---|---|---|
| TRD-DEC-001 | Which production runtime is supported first: compose, systemd, package, or manual? | Architecture/SRE | Installer GA |
| TRD-DEC-002 | What production reload command matrix is supported? | Agent/Ops | DNS apply GA |
| TRD-DEC-003 | What key custody mechanism is required: file-key, offline escrow, HSM/KMS path, or customer-managed? | Security/Ops | Backup/TSIG GA |
| TRD-DEC-004 | Which identity integration is required first: LDAP, AD, FreeIPA, OIDC, MFA? | Security | Enterprise GA |
| TRD-DEC-005 | Is DNSSEC signing required for GA? | Product/Security/DNS | DNSSEC GA |
| TRD-DEC-006 | Are live DoT/DoH listeners required for GA? | Product/Security/DNS | Secure DNS GA |
| TRD-DEC-007 | What scale/performance profile defines GA? | SRE/Product | Performance GA |

## 13. Approval

| Role | Name | Status | Date |
|---|---|---|---|
| Engineering Lead | TBD | Draft | TBD |
| Architecture Lead | TBD | Draft | TBD |
| Backend Lead | TBD | Draft | TBD |
| Frontend Lead | TBD | Draft | TBD |
| Agent Lead | TBD | Draft | TBD |
| Security Lead | TBD | Draft | TBD |
| SRE/Ops Lead | TBD | Draft | TBD |
# HEXDNS-IAM-USER-PROVISIONING Addendum

Technical requirements:

- Add only additive schema in migration `093_user_provisioning_iam.sql`: user `version`, provisioning metadata, and `iam_provisioning_operations`.
- Reuse `oidc_identity_bindings` for issuer/subject linkage.
- Extend Seed and PostgreSQL stores with list, profile update, role replacement, and status operations.
- Enforce role canonicalization, optimistic `expectedVersion`, human-principal mutation gates, final-active-Platform-Admin protection, and idempotency replay compatibility.
- Keep Keycloak admin provisioning disabled unless explicitly configured and independently qualified; upstream roles are never HexDNS authorization grants.

# HEXDNS-QUERY-VOLUME-PLAN-001 Addendum

`TRD-QV-001` collection requirements:

- Normalize dnsdist, cumulative Unbound `stats_noreset`, and PowerDNS counters with 15-second Prometheus collection and recording rules in `deploy/observability/prometheus`.
- Use the recursive client-facing dnsdist listener as the canonical accepted-message count; do not sum recursive and authoritative planes.
- Bound Manager queries to fixed templates, 1,441 points/series, 30,000 points and 1 MiB/response, 10 concurrent requests, five-second timeout, 15-second cache, and 30 requests/minute/principal with burst 10.
- Permit only bounded operational labels and reject arbitrary PromQL/filter material.
- Run the optional four-VM observability lane on VM1 with management-only VM3 scrapes and mTLS Manager-to-Prometheus access.
- Add no Manager migration for Option A. Any approved dnstap aggregates use a separate database and migration chain.

`TRD-QV-002`: Manager exposes fixed-template Prometheus queries through the existing operations namespace, enforces `ops:read`, bounded request/response cost, sanitized provider errors, principal-scoped caching/rate limits, and an explicit quality envelope.
