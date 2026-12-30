---
title: HexDNS Airgap Product Requirements Document
status: draft-current-sha-review
scope: HexDNS Version 1
owner_role: Product Manager
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-17
supersedes: [docs/product/01_PRD_BRD.md]
related_requirements: [PRD-FUNC, PRD-JRN]
related_adrs: [ADR-0020, ADR-0021, ADR-0022, ADR-0023, ADR-0024, ADR-0025, ADR-0026, ADR-0027, ADR-0028, ADR-0029, ADR-0030, ADR-0031]
---

# HexDNS Airgap Product Requirements Document

Document version: `0.1-draft`  
Product basis: `v0.22.0-rc3`  
Readiness statement: current-SHA UAT/demo readiness is `UNVERIFIED`; historical `v0.22.0-rc3` evidence reported internal UAT/demo readiness; not production GA
Owner: Product Owner  
Required reviewers: Product, UX/Frontend, Backend, QA, DNS Admin, Platform Admin, Security

## 1. Purpose

This PRD defines what HexDNS Airgap must do for users, which personas it serves, which journeys are in scope, how UAT differs from production GA, and what acceptance criteria apply. It does not define every field-level behavior; those details are in the FRD. It does not define architecture; those details are in the TRD.

### 1.1 Current and target behavior

At the reviewed SHA, the zone record editor stores Manager control-plane records but does not automatically create a workflow request or publish to PowerDNS. Direct apply and workflow execution are separate guarded Manager-to-PowerDNS paths. The target V1 behavior is that ordinary human edits create drafts, all governed publication follows one explicit lifecycle, and only a fenced node Agent normally mutates serving state after cutover. The UI must not claim approval, propagation, verification, or Active state without corresponding Manager and DNS evidence.

## 2. Product Vision

HexDNS Airgap gives on-prem and air-gapped platform teams a safer way to manage internal DNS through workflow, role-based access, audit evidence, HA visibility, backup/support tooling, and operational diagnostics without depending on public cloud control planes or external telemetry.

Example user outcome: an App Owner requests `repo.corp.internal. -> 10.20.4.11`; a DNS Admin reviews the risk and diff; an approver approves; a DNS Operator executes in a guarded lab/dev path; the system records audit evidence and exposes rollback planning.

## 3. Personas

| Persona | Goals | Key pages | Primary needs |
|---|---|---|---|
| Platform Admin | Administer control plane and readiness | Overview, Security, Backup, Release/UAT, Settings | Full visibility, policy surfaces, evidence, UAT readiness |
| DNS Admin | Manage zones, records, workflows, HA | DNS Operations, Zones, Workflows, Topology | Safe DNS changes, approval, replication proof |
| DNS Operator | Monitor, execute safe actions, troubleshoot | Overview, Fleet, Topology, Ops | Health, alerts, guarded execution, rollback |
| Auditor | Review evidence without changing state | Audit, Security/Compliance, Backup, Ops | Read-only audit, compliance, bundle evidence |
| App Owner | Request and track DNS records | Workflows, Requests | Simple request journey and status visibility |
| Security Reviewer | Validate secrets, identity, audit, compliance | Security, Audit, Integrations | Redaction, hash chain, policy, limitations |
| Infrastructure Operator | Validate install, HA, failover, offline bundles | Release/UAT, Topology, Ops | Dry-run plans, runbooks, bundle evidence |
| UAT Evaluator | Exercise journeys and provide feedback | All assigned pages | Clear readiness labels and feedback capture |

## 4. Product Scope

### 4.1 In Scope For v0.22.0-rc3 UAT

- Real API-mode browser operation for core pages.
- Mock mode for demo and role training.
- DNS zone/record viewing and lab-safe operations.
- Workflow, approval, rollback planning, and audit evidence.
- Node/fleet health and desired-state visibility.
- HA topology and TSIG AXFR/IXFR lab proof.
- Backup create/verify, restore plan, support bundle, encrypted backup smoke.
- Observability, diagnostics, alerts, acceptance runs.
- Security/compliance foundations, local auth, sessions, tokens, audit integrity.
- DNSSEC, secure DNS, enterprise identity as foundation/limited surfaces.
- Historical Playwright E2E reports; current-SHA certification requires rerun after contract defects are corrected.

### 4.2 Out Of Scope For Production Claim

- Production installer execution.
- Production restore execution.
- Production service reload validation.
- Enterprise LDAP runtime and production MFA; production Keycloak/Manager/PostgreSQL/HA qualification beyond the bounded live lab lifecycle, accepted subject-linking/recovery lifecycle and enterprise claim mapping.
- DNSSEC production signing and rollover.
- Live production DoT/DoH secure listener proof.
- Production HA orchestration.
- Performance/scale/chaos certification.
- Legal-complete SBOM/license release attestation.

## 5. User Journeys

| Journey ID | Journey | Primary role | UAT result |
|---|---|---|---|
| PRD-JRN-001 | Login and view command center status. | All roles | PARTIAL, UNVERIFIED |
| PRD-JRN-002 | App Owner submits DNS record request. | App Owner | PARTIAL, UNVERIFIED |
| PRD-JRN-003 | DNS Admin reviews DNS request diff/risk. | DNS Admin | PARTIAL, UNVERIFIED |
| PRD-JRN-004 | Approver approves or rejects request. | DNS Admin/Platform Admin | PARTIAL, VERIFIED_TEST; real-role UAT remains open |
| PRD-JRN-005 | Operator executes a separately confirmed guarded DNS change in lab/dev; approval alone never implies execution. | DNS Operator/DNS Admin | CONTRADICTED |
| PRD-JRN-006 | Operator reviews a source-backed forward-recovery plan. | DNS Operator/DNS Admin | PARTIAL, UNVERIFIED |
| PRD-JRN-007 | Operator verifies node and service health; the current-worktree Agent continuously reconciles but production packaging, effective activation and independent freshness evidence remain absent. | DNS Operator | PARTIAL, VERIFIED_TEST, UNVERIFIED_RUNTIME |
| PRD-JRN-008 | DNS Admin reviews HA topology and TSIG replication. | DNS Admin | LAB_ONLY, UNVERIFIED |
| PRD-JRN-009 | Platform Admin creates supplemental portable export/support evidence. | Platform Admin | PARTIAL, UNVERIFIED |
| PRD-JRN-010 | Auditor reviews source-backed audit integrity and compliance summary. | Auditor | PARTIAL, VERIFIED_TEST; B0016 passes the exact same-daemon Docker aggregate; independent UAT and production attestation remain open |
| PRD-JRN-011 | UAT Evaluator runs the current-SHA Release/UAT checklist. | UAT Evaluator | UNVERIFIED |

## 6. Product Requirements

| ID | Requirement | Owner | Priority | Verification method | Acceptance criteria | Status | Evidence |
|---|---|---|---|---|---|---|---|
| PRD-FUNC-001 | Users shall authenticate with the Manager API in API mode without exposing browser bearer credentials to script-readable storage. | Product | P0 | Fullstack, contract, session-security, and Playwright login tests | Login reaches `/overview`; actor fields match the API; target sessions use the BFF boundary in PRD-MAT-010. | PARTIAL, VERIFIED_CODE, VERIFIED_SCHEMA, VERIFIED_TEST, VERIFIED_RUNTIME | API mode uses an opaque `HttpOnly`/`Secure`/`SameSite=Strict`, short-lived cookie and encrypted shared PostgreSQL custody for Manager and Keycloak tokens. Exact Docker run `t0395-d7d0be60-97603` passes all 41 migrations, PostgreSQL BFF 14/14, complete BFF/OIDC 85/85, and browser/API/mock contracts 143/143 with zero skipped, flaky, or unexpected outcomes. Live Keycloak run `b0008-live-oidc-d7d0be60-98281` verifies confidential authorization code/PKCE, signed ACR/AMR/authentication-age enforcement independently at BFF session establishment and Manager access-token authentication, refresh without assurance-deadline extension, CA-validated mTLS Manager authorization using a non-CA leaf with explicit `clientAuth`, least-privilege encrypted custody, logout/revocation, and zero browser token exposure. The identity provider still owns the MFA ceremony and the external trust plane owns certificate lifecycle. Action-specific step-up, complete local chain/revocation policy, production OIDC/client-certificate lifecycle, database failover/load/live-key-rotation, protected proxy/HA, broader independent QA/UAT, and production acceptance remain open. |
| PRD-FUNC-002 | Users shall be able to operate in explicit mock mode for demo/training. | Product | P0 | Playwright mock tests and production-build negative matrix | Mock mode works without Manager API, creates no Manager token, displays mock badge/source state, and is rejected by production builds. | PARTIAL, VERIFIED_CODE, VERIFIED_TEST, VERIFIED_RUNTIME | T0443 mode isolation and production-build guards pass within the 142/142 exact same-daemon Docker aggregate. Independent QA/UAT and release acceptance remain open. |
| PRD-FUNC-003 | The overview shall summarize source-backed ops status, alerts, requests, supplemental exports, and node health. | DNS Operator | P0 | Page API contract E2E | Browser observes API calls and renders no invented operational or compliance evidence. | UNVERIFIED | Historical E2E only |
| PRD-FUNC-004 | Users shall view DNS zones and record counts. | DNS Admin | P0 | Lab DNS smoke, E2E route | Zones page calls `/api/v1/zones` and renders zone state. | PARTIAL, LAB_ONLY, VERIFIED_RUNTIME | Current default CI proves the bounded Manager/provider/DNS lab path; zones-page browser rendering remains unrun |
| PRD-FUNC-005 | Authorized users shall create a DNS zone where UI exposes that action. | DNS Admin | P0 | Mutation E2E | Create zone submits required fields with idempotency key and refreshes list or reports validation. | VERIFIED_CODE, LAB_ONLY, UNVERIFIED_RUNTIME | Historical Playwright mutation tests |
| PRD-FUNC-006 | Users shall search DNS records across zones. | DNS Admin | P0 | E2E route/API tests | Records search calls `/api/v1/records/search` and displays empty/error/loading states. | VERIFIED_CODE, UNVERIFIED_RUNTIME | Historical E2E; current-SHA run absent |
| PRD-FUNC-007 | Authorized users shall create governed record drafts and shall see Manager-persisted, queued, applying, verified, active, failed, and drifted states accurately. | DNS Admin | P0 | Contract, mutation, workflow, RRset, and DNS verification tests | Manager-only CRUD never claims approval, authoritative propagation, or Active state; complete RRsets are preserved. | PARTIAL, VERIFIED_SCHEMA, VERIFIED_TEST, VERIFIED_POSTGRESQL, UNVERIFIED_SERVING_RUNTIME | T0380 gives bounded truthful CRUD copy. B0010 preserves sibling values in compatibility direct/workflow/rollback projections; commit `29178d9` persists a default-disabled Manager zone generation/hash and immutable complete-RRset change-set lane with stale/no-op/replay/drift PostgreSQL QA. Governed approval-to-change-set linkage, Agent delivery, PowerDNS publication/serial, observed deployment states and production writer cutover remain open. |
| PRD-FUNC-008 | App Owners shall submit DNS change requests. | App Owner | P0 | Exact contract and workflow E2E | Request form captures fields accepted by Manager and submits the exact request schema. | PARTIAL, UNVERIFIED_RUNTIME | Request creation code exists; current-SHA contract E2E absent |
| PRD-FUNC-009 | DNS Admins shall review diff, risk, and approval state. | DNS Admin | P0 | Workflow smoke | Request detail shows source-backed diff, risk, and approval status without unsupported execution evidence. | PARTIAL, VERIFIED_TEST, VERIFIED_RUNTIME | Direct/list routing, preserved list state, truthful decision copy, and distinct loading/failure/unknown-ID states pass the exact same-daemon Docker aggregate. Live object-level scope, independent role QA/UAT and serving-state evidence remain open. |
| PRD-FUNC-010 | Authorized approvers shall approve or reject requests without implying execution. | DNS Admin | P0 | Exact OpenAPI/frontend/backend decision-contract E2E | A zero-byte body may be omitted or `{}` sent; when present its only field is optional string `note`. Whitespace-only input, top-level `null`, null/non-string `note`, `reason`, unknown fields, malformed JSON and extra JSON values fail closed without state/audit mutation; encoded bodies above 32 KiB return 413. Approval records audit/quorum but never calls execute. | PARTIAL, VERIFIED_TEST, BOUNDED_UAT | Manager and all four console decision call sites pass focused exact-body tests. Workflow-page and request-detail browser dispatch are verified; B0002/T0375 proves truthful approval/rejection copy and zero schedule/execute/run-due calls. T0366/T0378 distinct real-API role UAT passes at bounded scope; broad role and production acceptance remain open. |
| PRD-FUNC-011 | Execution shall be a distinct confirmed action, remain guarded and disabled by default outside lab/dev, and never be inferred from a toast or provider response. | Product/Security | P0 | Config, contract, lifecycle, and DNS evidence tests | Scheduling accepts one strict bounded object containing future `scheduledFor`; unschedule, execute and `run-due` accept zero body bytes. Scheduling atomically stores timing plus a durable job but performs no inline provider call. A separately gated Manager worker may claim due jobs using expiring tokens, stable identity, per-zone order, bounded retry and restart/dead-letter reconciliation. Execution start still atomically rechecks state/time/due and reserves a conflict-only key. Console success requires GET-observed exact state and never retries uncertain mutations. No approval or scheduling response alone claims publication. | PARTIAL, VERIFIED_TEST, VERIFIED_CONFIG, VERIFIED_LAB, BOUNDED_UAT | B0015 implementation and the 59-case PostgreSQL/mock-provider QA cover durable dispatch, backfill and lease recovery. T0370/T0371/T0372/T0378 acceptance is Done at bounded scope; T0378 adds one direct PowerDNS authoritative UDP/TCP answer for the workflow-applied A record. Claim heartbeat, T0446 retained replay, Agent-only publication, dnsdist/Unbound/fleet observation, production and GA remain open. |
| PRD-FUNC-012 | Forward-recovery plans shall be visible before any recovery action. | DNS Operator | P0 | Recovery-plan smoke | A source-backed plan identifies a newer recovery generation and dangerous actions require confirmation. | PARTIAL, LAB_ONLY, UNVERIFIED_RUNTIME | Historical rollback smoke; target forward recovery is absent |
| PRD-FUNC-013 | Users shall view node and Agent status while distinguishing one-shot self-report from continuous supervised reconciliation and independent evidence. | DNS Operator | P0 | Agent runtime, restart, outage, and E2E tests | Fleet shows current processing mode, identity/signature enforcement, active generation, observed state, and evidence freshness. | PARTIAL, VERIFIED_TEST, LAB_ONLY, UNVERIFIED_RUNTIME | B0012 adds and tests the process-level continuous loop, cancellation, atomic local state and version-based duplicate/restart guard while retaining `poll-once`. Bearer and optional-signature defaults remain; Fleet/browser parity, qualified container runtime, independent outage/restart QA, effective daemon read-back and cryptographic generation/inbox/fencing evidence are absent. |
| PRD-FUNC-014 | Authorized admins shall create enrollment tokens and disable nodes where exposed. | Platform Admin | P1 | E2E role/mutation tests | High-risk actions are gated by role and confirmation. | PARTIAL, UNVERIFIED_RUNTIME | Historical role tests; current-SHA run absent |
| PRD-FUNC-015 | Users shall view HA topology, site, role, and pool concepts. | DNS Admin | P0 | HA smoke, E2E | Topology page shows hidden primary, secondaries, resolvers, edge concepts. | DRY_RUN, LAB_ONLY, VERIFIED_RUNTIME | Current bounded two-site HA DNS/topology smoke passed; browser topology view and production orchestration remain unverified |
| PRD-FUNC-016 | Users shall view TSIG custody and replication without raw secret exposure. | Security Reviewer | P0 | Secret scan, E2E no-secret | TSIG metadata/status is visible; raw secrets are not rendered. | PARTIAL, VERIFIED_RUNTIME | Current repository secret and API log-redaction smokes passed; TSIG browser rendering and complete custody boundaries remain unrun |
| PRD-FUNC-017 | Users shall view AXFR/IXFR replication and SLO evidence in lab. | DNS Admin | P0 | Replication smokes | Replication/IXFR smokes pass in HA lab. | LAB_ONLY, UNVERIFIED_RUNTIME | Historical HA smokes |
| PRD-FUNC-018 | Users shall create and verify supplemental portable JSON/document exports without representing them as physical PostgreSQL/PITR backups. | Platform Admin | P0 | Export smoke and archive inspection | UI labels the artifact as supplemental and shows encryption/checksum metadata. | PARTIAL, UNVERIFIED | Current archive is portable JSON-plus-docs |
| PRD-FUNC-019 | Users shall create restore plans while the product clearly states that database restore execution is not implemented. | Platform Admin | P0 | Restore-plan contract test | Plan remains `CanExecute=false`; enabling the current flag creates a non-destructive dry-run rehearsal that verifies the archive checksum and manifest artifacts only. | DRY_RUN, PRODUCTION_GAP | Restore replacement/restart steps are blocked |
| PRD-FUNC-020 | Users shall create support bundles with redaction. | Support/Ops | P0 | Support bundle smoke, scans | Support bundle metadata and redaction checks pass; keys are excluded. | VERIFIED_CODE, UNVERIFIED_RUNTIME | Historical `make support-bundle-smoke`; current-SHA run absent |
| PRD-FUNC-021 | Users shall view audit integrity and export/anchor foundation. | Auditor | P0 | Audit smokes | Audit integrity status, export, and local anchor foundation exist. | PARTIAL, VERIFIED_TEST, VERIFIED_RUNTIME | Current audit-integrity smoke and the exact Docker browser aggregate pass. B0016 removes generated cryptographic/Merkle/retention proof from API-mode workflow evidence; independent QA and production anchoring remain open. |
| PRD-FUNC-022 | Users shall view compliance summary and security posture. | Security Reviewer | P0 | Compliance smoke | Compliance summary includes password/session/token/audit/backup/identity posture. | PARTIAL, VERIFIED_CODE, VERIFIED_TEST, VERIFIED_RUNTIME | Current compliance/security backend smokes and the exact Docker browser aggregate pass. B0016 renders only emitted Manager fields and explicit non-evidence boundaries in API mode; independent QA and production attestation remain open. |
| PRD-FUNC-023 | DNSSEC shall be exposed as disabled-by-default foundation. | DNS Admin | P1 | DNSSEC smoke | DNSSEC status/plan/validate/trust anchor surfaces exist and do not claim signing proof. | FOUNDATION | `make lab-dnssec-smoke` |
| PRD-FUNC-024 | Secure DNS shall be exposed as disabled-by-default foundation. | DNS Admin | P1 | Secure DNS smoke | DoT/DoH/DoQ status is honest; classic DNS remains working. | FOUNDATION | `make lab-secure-dns-smoke` |
| PRD-FUNC-025 | Enterprise identity shall remain disabled by default; the bounded OIDC path shall keep OAuth tokens server-side and preserve Manager authorization. | Security Reviewer | P1 | Identity configuration, BFF/OIDC/Manager tests and live-provider acceptance | OIDC requires explicit configuration and durable issuer/subject binding, the browser receives only a secure session cookie, Manager roles remain authoritative, and LDAP/MFA stay disabled foundations. | PARTIAL, VERIFIED_CODE, VERIFIED_SCHEMA, VERIFIED_TEST, VERIFIED_RUNTIME | Bounded authorization code/PKCE/state/nonce, encrypted server-side token custody, audited subject binding, abuse limits, provider-signed ACR/AMR/authentication-age enforcement at both BFF and Manager, and BFF Manager-certificate leaf-purpose validation pass exact run `t0395-d7d0be60-97603` with BFF/OIDC 85/85 and browser contracts 143/143. Live run `b0008-live-oidc-d7d0be60-98281` proves login, refresh without assurance extension, Manager mTLS authorization with separate Manager assurance enforcement and an explicit non-CA `clientAuth` leaf, logout, and browser token isolation at bounded lab scope. The fixture remains single-instance with generated credentials and a browser-side laboratory chain exception. Production credential lifecycle, complete local chain/revocation policy, proxy/HA, linking/recovery ceremony, database failover/load/key rotation, LDAP, group/role mapping, provider MFA-ceremony acceptance, action-specific step-up, and broader independent acceptance remain open. |
| PRD-UX-001 | The UI shall preserve clear source/mode/evidence badges. | UX | P0 | E2E source and evidence assertions | API, mock, static, historical, unverified, stale and foundation states are visible and never silently misleading. | PARTIAL, VERIFIED_CODE, VERIFIED_TEST, VERIFIED_RUNTIME | T0445 source/evidence classification and route crawls pass within the 142/142 exact same-daemon Docker aggregate. Manager per-value observation/freshness metadata and independent QA/UAT remain open. |
| PRD-UX-002 | Pages shall provide loading, empty, error, forbidden, conflict and outcome-uncertain states for core workflows. | UX/QA | P0 | E2E route crawler and mutation reconciliation tests | Core pages do not crash or expose backend text. Schedule/unschedule/execute keep only the affected request disabled until a read-only refresh observes the exact expected state; status 0, 408, 5xx and contradictory 2xx are never presented as ordinary failure or success. Definitive 4xx responses use sanitized copy. | PARTIAL, VERIFIED_TEST, VERIFIED_RUNTIME, BOUNDED_UAT | T0370/B0024 browser contracts and T0372/T0378 real-role UAT pass at bounded scope. Reconciliation locks remain in-memory; durable replay/reload recovery and broad role/production UAT remain open. |
| PRD-UX-003 | Dangerous actions shall require confirmation. | Product/Security | P0 | E2E mutation tests | Delete, disable, execute, forward-recovery, and restore-related actions are confirmed or guarded. | PARTIAL, UNVERIFIED_RUNTIME | Historical E2E; restore execution is absent |
| PRD-UX-004 | Role-restricted routes shall show a premium forbidden state instead of blank pages. | UX | P0 | Role E2E | Disallowed direct navigation renders forbidden panel. | VERIFIED_CODE, UNVERIFIED_RUNTIME | Historical E2E role matrix |
| PRD-UX-005 | The UI shall remain usable for non-technical UAT users. | Product | P1 | UAT training review | Training manual and route layout support guided tasks. | DOCUMENTED_ONLY, UNVERIFIED_RUNTIME | User manual exists; current-SHA user evaluation absent |
| PRD-UX-006 | Foundation surfaces shall not imply production readiness. | Product | P0 | Documentation and UI review | DNSSEC, secure DNS, identity, release, and HA planning surfaces use foundation/readiness language. | PARTIAL | Frontend reports exist; misleading workflow evidence remains |
| PRD-ROLE-001 | Platform Admin shall have full section visibility. | Product/Security | P0 | Role E2E | Platform Admin sees all major sections. | VERIFIED_CODE, UNVERIFIED_RUNTIME | Historical role E2E |
| PRD-ROLE-002 | DNS Admin shall see DNS, workflow, fleet, topology, backup, and ops, with limited security/admin. | Product/Security | P0 | Role E2E | Expected sidebar/page access is enforced. | VERIFIED_CODE, UNVERIFIED_RUNTIME | Historical role E2E |
| PRD-ROLE-003 | Auditor shall have read-oriented evidence views and no mutation authority. | Product/Security | P0 | Role E2E, backend RBAC | Auditor mutations are hidden/disabled or blocked by backend. | PARTIAL, UNVERIFIED_RUNTIME | Historical role E2E and current RBAC code |
| PRD-ROLE-004 | App Owner shall use request-focused surfaces and remain restricted from admin operations. | Product/Security | P0 | Role E2E | App Owner sees workflow/request surfaces and restricted pages show forbidden state. | VERIFIED_CODE, UNVERIFIED_RUNTIME | Historical role E2E |
| PRD-SAFE-001 | Exposed mutating UI actions shall use durable idempotency semantics, not merely transmit a header. | Backend/Frontend | P0 | Duplicate-delivery and replay-response tests | Reusing a key returns the retained result and never repeats a mutation; browser includes the key. | PARTIAL | Approval/rejection reserve keys per principal; manual workflow execution atomically reserves a global key at start and replays a retained successful terminal response for the same request without another provider call. B0015 scheduler jobs preserve one stable execution key across lease expiry and refuse ambiguous post-start replay. Approval/rejection and scheduler response replay, browser reconciliation, and production acceptance remain open. |
| PRD-SAFE-002 | UI and support evidence shall not render raw secrets. | Security | P0 | Secret scan and rendered no-secret E2E | No private keys, bearer tokens, TSIG raw secrets, DB passwords, enrollment tokens or arbitrary server-supplied identifiers/messages outside allowed one-time dialog. | PARTIAL, VERIFIED_TEST, VERIFIED_RUNTIME | Repository/log scans, decision store-log redaction, generic decision 500 rendering, T0395 no-secret rendering and retained-artifact scans passed. T0370 suppresses arbitrary backend messages and renders a request ID only when it is a format-safe exact echo of the browser-generated value. The current 142/142 aggregate keeps the opaque BFF and Keycloak browser-bearer-free cases green; broad session/support/retry and production boundaries remain open. |
| PRD-SAFE-003 | Backend RBAC shall remain authoritative even where frontend hides actions. | Security | P0 | Backend/API tests, E2E role review | Forbidden actions are blocked server-side and hidden/disabled where obvious. | PARTIAL, VERIFIED_TEST, VERIFIED_RUNTIME | The full pinned Manager suite and 142/142 exact Docker browser aggregate pass with Manager-computed effective permissions and permission-scoped fetch/action checks. B0009/T0388 independent security closure, custom-role/live-object scope, T0473 SSR/unknown-role rendering and broad role UAT remain open. |

### 6.1 HexDNS V1 architecture-maturity product requirements

| ID | Product outcome and acceptance criterion | Decision | Tracker | Current status |
|---|---|---|---|---|
| PRD-MAT-001 | Users submit intent to Manager; after cutover only the authorized fenced Agent performs normal logical serving-state mutation. Break glass uses the same exclusive node-local gateway; the Manager/operator never regains direct provider access. | ADR-0020 | HDNS-E007 / HDNS-S010 | PRODUCTION_GAP |
| PRD-MAT-002 | Operators see per-zone owner, hidden primary, read-only secondaries, resolver/edge separation, and transfer/propagation evidence. | ADR-0021 | HDNS-E007 / HDNS-S010 | PRODUCTION_GAP |
| PRD-MAT-003 | Record editing operates on complete canonical RRsets and one zone-scoped deployment generation; stale expected generation/hash returns conflict, canonical no-op does not increment, and consistency-required multi-RRset publication stays disabled until serving atomicity is proven. | ADR-0022 | HDNS-E003 / HDNS-S006 | PARTIAL sibling-preservation candidate; PRODUCTION_GAP |
| PRD-MAT-004 | Every approved deployment has a durable ordered delivery record, retry state, deduplication result, dead-letter outcome, and operator-visible evidence. | ADR-0023 | HDNS-E005 / HDNS-S008 | PRODUCTION_GAP |
| PRD-MAT-005 | Operators can see epoch/lease/fencing state; replayed, downgraded, expired, wrong-node, and stale-writer actions are rejected and audited. | ADR-0024 | HDNS-E006 / HDNS-S009 | PRODUCTION_GAP |
| PRD-MAT-006 | Human and deployment lifecycles are distinct; deployment states include Queued, Applying, Verifying, Converging, Active, Degraded, Drifted, Failed, DeadLetter and Superseded. Active requires independent primary, secondary-quorum and resolver-path evidence; recovery is a linked newer deployment, never a `RolledBack` state. | ADR-0025 | HDNS-E008 / HDNS-S011 | PRODUCTION_GAP |
| PRD-MAT-007 | Recovery creates a newer forward generation from last independently verified content and displays recovery evidence; it never restores an old generation as current. | ADR-0026 | HDNS-E009 / HDNS-S012 | PRODUCTION_GAP |
| PRD-MAT-008 | Fleet surfaces show a continuously supervised containerized Agent, durable local state, safe restart and service-specific typed activation-gateway health; no Docker socket, raw provider key or arbitrary-command path is permitted. | ADR-0027 | HDNS-E006 / HDNS-S009 | PRODUCTION_GAP |
| PRD-MAT-009 | Human publication uses approval policy; ACME DNS-01 uses a distinct policy-preapproved lane restricted to authorized `_acme-challenge` TXT RRsets with cleanup and audit. | ADR-0028 | HDNS-E004 / HDNS-S007 | PARTIAL |
| PRD-MAT-010 | Browser authentication uses a BFF and Secure/HttpOnly/SameSite session cookie with CSRF, CSP, exact CORS, rotation, logout revocation, rate limits, provider-signed authentication assurance, and action-specific step-up behavior. | ADR-0029 | HDNS-E010 / HDNS-S013 | PARTIAL provider-signed BFF and Manager access-token assurance; provider-ceremony proof, action-specific step-up, and production acceptance remain PRODUCTION_GAP |
| PRD-MAT-011 | Backup/DR surfaces distinguish supplemental exports from pgBackRest/WAL/PITR backups and expose executable isolated restore, recovery epoch and post-restore reconciliation evidence. | ADR-0030 | HDNS-E011 / HDNS-S014 | PRODUCTION_GAP |
| PRD-MAT-012 | Security/DNSSEC surfaces show trusted time, non-exportable custody and experimental-PKCS#11 qualification/blocking status; Agent identity surfaces show bound CSR, atomic staging, overlap, reconnect and retirement/revocation without private material. | ADR-0031 | HDNS-E011 / HDNS-S014 | PRODUCTION_GAP |

## 7. Acceptance Criteria

| Acceptance ID | Criteria | Current result |
|---|---|---|
| PRD-AC-001 | `make frontend-build`, `make frontend-lint`, `make fullstack-smoke`, and `make rc-validate` pass at the reviewed SHA; the supported release-quality frontend path uses frozen dependencies and pinned Docker tooling without host Node, npm, Bun, or Chromium. | PARTIAL, VERIFIED_CODE, VERIFIED_TEST, VERIFIED_RUNTIME, UNVERIFIED_RUNTIME; the current supporting T0395 same-daemon run passed the bounded frozen-lock, approved-image, no-host-fallback build/lint/Chromium/exact-contract path with 142/142 tests, zero skips/flaky/unexpected results, and exact cleanup. T0398 has 27/27 focused transfer/qualification tests and a real five-image source export/self-verification pass, but its initially empty local-Unix-socket target import/execution/cleanup using externally issued, independently hashed public-egress-denial evidence is Blocked; current fullstack, strict RC, offline mirror/rebuild qualification, and broad UAT remain unrun |
| PRD-AC-002 | `make e2e-all`, `make lab-e2e-smoke`, and `make lab-e2e-full-contract` pass at the reviewed SHA after contract repair through the pinned Docker browser runner. | PARTIAL, VERIFIED_CODE, VERIFIED_TEST, VERIFIED_RUNTIME; T0395 passed its exact 136-test API/mock contract and T0392 passed its bounded host subset with explicit project guards, but the broader named suites and broad UAT are not proven by those bounded runs |
| PRD-AC-003 | No raw secrets are found in frontend rendered pages or release scans at the reviewed SHA. | PARTIAL, VERIFIED_RUNTIME; the bounded T0392 run-owned browser scan and unsigned bundle scan passed, while broad browser/UAT and signed release-candidate scans remain open |
| PRD-AC-004 | UAT docs and user training disclose production gaps. | DOCUMENTED_ONLY |
| PRD-AC-005 | Production GA is not claimed. | DOCUMENTED_ONLY |

## 8. UAT Scenarios

1. Platform Admin logs in, reviews Overview, Security/Compliance, Backup/DR, Release/UAT, and Settings.
2. App Owner submits a DNS record request for `repo.corp.internal.`.
3. DNS Admin reviews diff/risk and approves or rejects.
4. DNS Operator checks guarded execute and rollback states.
5. DNS Admin reviews HA topology, TSIG custody, and replication status.
6. Auditor reviews audit integrity, compliance summary, and support bundle evidence.
7. Security Reviewer confirms no secrets are exposed in UI or support outputs.
8. Infrastructure Operator reviews installer/HA dry-run status and production gaps.

## 9. Open Product Decisions

| Decision ID | Question | Owner | Impact |
|---|---|---|---|
| PRD-DEC-001 | Which advanced editors are required before pilot: topology apply, identity providers, TSIG key rotation, secure DNS, DNSSEC? | Product Owner | Pilot scope |
| PRD-DEC-002 | Should DNSSEC and secure DNS remain foundations for GA or become GA-blocking? | Product + Security | GA scope |
| PRD-DEC-003 | Is real multi-role browser login required before external UAT? | Product + Security | UAT realism |
| PRD-DEC-004 | What customer feedback workflow will be used during UAT? | UAT Lead | RTM updates |
| PRD-DEC-005 | Which personas are primary for first pilot? | Product Owner | Prioritization |

## 10. Approval

### Current identity candidate qualification

For `PRD-FUNC-001`, `PRD-FUNC-025`, and `PRD-MAT-010`, commit `f5d3595` adds a fail-closed BFF Manager-client-key filesystem guard. Expected-red custody selection was 1/4; corrected selection is 4/4 and the complete full-layout BFF/OIDC unit set is 67/67. Exact reviewed source `8ebca251` passed the 41-migration frontend aggregate, live confidential Keycloak/Manager mTLS lifecycle, complete security, and stable regression including scheduler 61/61, closing `HDNS-B0028` at bounded internal startup-custody scope. Broader independent identity QA/UAT, clean-target offline qualification, and production certificate lifecycle acceptance remain pending. The approved HexShield/site trust plane owns application/workload certificate issuance and rotation; HexDNS manages only authorized DNS-01 proof records and consumes staged credentials.

Commit `fac09fa` adds the next bounded `PRD-FUNC-001`/`PRD-FUNC-025`/`PRD-MAT-010` guard: the BFF locally parses the Manager client certificate and private key, proves correspondence, and rejects a certificate outside its validity window before serving. Expected-red is 0/2; corrected focused coverage is 6/6 and complete BFF/OIDC coverage is 69/69. Current-source aggregate, live Keycloak/Manager mTLS, complete security, and scheduler regression 61/61 pass, closing `HDNS-B0029` only at startup current-pair validation scope. Chain/EKU policy, revocation, hot reload, trusted-time operations, issuance/renewal/rolling rotation, and CA rollover remain pending and externally owned.

Commits `6814b92` and `f8df639` add the bounded provider-signed assurance guard for the same requirements. Expected-red was 0/12; final targeted coverage is 13/13 and complete BFF/OIDC coverage is 82/82. Aggregate `t0395-f8df6393-55100`, live Keycloak run `b0008-live-oidc-f8df6393-55733`, complete security, and scheduler regression 61/61 pass, closing `HDNS-B0030` only for session-establishment assurance. At that checkpoint, direct Manager assurance remained separately tracked by `HDNS-B0031`; the provider's MFA ceremony, action-specific step-up, and independent production acceptance remain open.

Commit `05b005e` adds authoritative Manager access-token assurance for the same requirements before identity binding and RBAC. Expected-red checkpoints were 0/4 and 4/21; final new focused coverage is 39/39. Aggregate `t0395-a2818ef2-81368`, live Keycloak run `b0008-live-oidc-a2818ef2-81993`, complete security, and scheduler regression 61/61 pass, closing `HDNS-B0031` only for bounded direct Manager assurance. The provider's MFA ceremony, action-specific step-up, broader independent UAT, and production acceptance remain open.

Commit `d7d0be6` adds the next BFF-to-Manager startup guard for the same requirements: the current exact credential pair must use a non-CA leaf containing explicit TLS `clientAuth`. The three wrong-purpose cases were 0/3 before correction; focused Manager mTLS coverage is now 9/9 and complete BFF/OIDC coverage is 85/85. Aggregate `t0395-d7d0be60-97603`, live run `b0008-live-oidc-d7d0be60-98281`, complete security, and scheduler regression `t0370-d7d0be60-1784328271-3052` at 61/61 pass, closing `HDNS-B0032` only for bounded leaf-purpose validation. Complete local chain/revocation policy, hot reload, trusted-time qualification, production issuance/rolling rotation/CA rollover, broader independent UAT, and production acceptance remain open and externally owned.

| Role | Name | Status | Date |
|---|---|---|---|
| Product Owner | TBD | Draft | TBD |
| UX/Frontend Lead | TBD | Draft | TBD |
| Backend Lead | TBD | Draft | TBD |
| QA/UAT Lead | TBD | Draft | TBD |
| DNS Admin Representative | TBD | Draft | TBD |
| Platform Admin Representative | TBD | Draft | TBD |
# HEXDNS-IAM-USER-PROVISIONING Addendum

HexDNS V1 shall let authorized Platform Admins provision and administer human HexDNS users from the Security console and Manager API without creating a competing `/users` or `/iam/users` namespace. The accepted role names are `Platform Admin`, `DNS Admin`, `DNS Operator`, `Auditor`, and `App Owner`. Local authentication remains default; external LDAP/OIDC identity maps to existing active HexDNS users and HexDNS database roles remain authoritative.

The product must protect against unknown roles, duplicate roles, role injection, self-escalation, self-disable, and disabling or de-admining the final active Platform Admin. User responses must not expose password hashes, temporary passwords after input handling, provider administrative credentials, upstream raw errors, or tokens.

# HEXDNS-QUERY-VOLUME-PLAN-001 Addendum

`PRD-QV-001`: HexDNS shall present **DNS Queries Received** on `/overview` from site-local operational counters, not mock data. Authorized operators can select time range, site, and recursive or authoritative plane and see current QPS, estimated range total, average/peak QPS, response outcomes, resolver cache ratio, freshness, and reporting coverage. Missing, partial, stale, unavailable, and measured-zero states must remain distinct.

Per-zone/QTYPE analytics are not part of the initial product slice. They require explicit Product and privacy approval. Raw QNAME and client-address retention is disabled.
