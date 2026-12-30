---
title: HexDNS Airgap Business Requirements Document
status: draft-current-sha-review
scope: HexDNS Version 1
owner_role: Product Manager
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-13
supersedes: [docs/product/01_PRD_BRD.md]
related_requirements: [BRD-BIZ]
related_adrs: [ADR-0020, ADR-0021, ADR-0022, ADR-0023, ADR-0024, ADR-0025, ADR-0026, ADR-0027, ADR-0028, ADR-0029, ADR-0030, ADR-0031]
---

# HexDNS Airgap Business Requirements Document

Document version: `0.1-draft`  
Product basis: `v0.22.0-rc3`  
Readiness statement: current-SHA UAT/demo readiness is `UNVERIFIED`; historical `v0.22.0-rc3` evidence reported internal UAT/demo readiness; not production GA
Owner: Product Owner  
Required reviewers: Business Sponsor, Platform Operations, Security, Compliance/Legal, DNS Operations, UAT Lead

## 1. Purpose

This Business Requirements Document defines the business need, stakeholders, scope, success criteria, transition needs, and production-readiness expectations for HexDNS Airgap. It is written for stakeholders deciding whether the product should proceed through internal UAT, controlled pilot, and eventual production GA.

This BRD does not define API payloads, database schema, or implementation design. Those details belong in the PRD, FRD, NFR, TRD, Production GA Requirements, and RTM.

### 1.1 Current-SHA review note

This is a HexDNS Version 1 in-place architecture improvement, not a separate Version 2 product. Current code has multiple Manager-to-PowerDNS write paths. The B0012 current-worktree candidate adds process-level continuous Agent reconciliation and local restart/duplicate guards while retaining `poll-once`, but hardened packaging, signed durable delivery/fencing and effective daemon activation remain target requirements. Agent-only normal writing, complete deployment reconciliation, physical PostgreSQL backup/PITR, production restore, production HA, and hardened offline release evidence are also target rather than current capabilities. HexShield and general application-access implementation are outside this BRD's current delivery scope; the narrow ACME DNS-01 Manager contract remains in scope.

## 2. Executive Summary

HexDNS Airgap is an on-premises and air-gapped DNS management platform for organizations that need safer control of internal DNS without relying on public SaaS or cloud services at runtime. It combines an Admin Console, Manager API, PostgreSQL persistence, PowerDNS Authoritative, Unbound resolver, dnsdist edge, node agents, workflow approvals, HA topology modeling, TSIG-secured AXFR/IXFR lab proof, backup/support tooling, observability, security/compliance foundations, and Playwright browser E2E certification.

Historical `v0.22.0-rc3` reports described the release as ready for internal UAT and demo with documented limitations. The reviewed SHA is 19 commits after that tag. Its bounded default Docker CI now passes backend, lab DNS, HA, and security-smoke layers with exact-project cleanup, while browser UAT was explicitly skipped and strict release, recovery/PITR, production, and GA gates remain unrun. Current-SHA UAT readiness is therefore still `UNVERIFIED`. The product is not production GA. Production gaps also include one fenced normal writer, complete RRset semantics, durable delivery and reconciliation, hardened/package-qualified Agent operation, secure browser sessions, executable database restore/PITR, trusted time, installer/reload/HA proof, key custody, scale/chaos evidence, and legal/SBOM completion.

## 3. Business Problem

Internal DNS often controls access to repositories, registries, applications, package mirrors, identity systems, and platform services. Manual or weakly governed DNS changes can cause outages, security exposure, stale records, or undocumented drift. Air-gapped environments add constraints: no SaaS control plane, no public telemetry, limited external package access, and strict support evidence handling.

Example business impact:

- `repo.corp.internal.` must reliably resolve to the internal repository service, such as `10.20.4.11`.
- `registry.corp.internal.` must remain resolvable during site failover.
- DNS changes must be reviewed, auditable, reversible, and safe to roll out.
- Support bundles must help operators troubleshoot without leaking secrets.

## 4. Business Objectives

| Objective ID | Objective | Success measure | Status |
|---|---|---|---|
| BRD-OBJ-001 | Centralize internal DNS management for air-gapped environments. | UAT users can view zones, records, workflow, nodes, topology, backup, audit, and ops status in one console. | PARTIAL, LAB_ONLY, VERIFIED_RUNTIME; browser UAT unrun |
| BRD-OBJ-002 | Reduce unsafe manual DNS changes. | Governed human DNS changes use workflow, approval, durable idempotency, independent verification, audit, and forward recovery. | CONTRADICTED |
| BRD-OBJ-003 | Improve DNS operational resilience. | HA topology, TSIG AXFR/IXFR, replication status, failover behavior, and SLO views are proven at the reviewed SHA. | PARTIAL, LAB_ONLY, VERIFIED_RUNTIME; production failover/fencing absent |
| BRD-OBJ-004 | Preserve air-gap operating assumptions. | Runtime design avoids SaaS/cloud dependencies and includes offline bundle/support tooling. | PARTIAL, LAB_ONLY, VERIFIED_RUNTIME; one unsigned download-capable reviewed-worktree bundle passed, but signed cold-cache offline release proof is unrun |
| BRD-OBJ-005 | Provide compliance and audit evidence. | Audit hash-chain, export/anchor foundation, secret scanning, compliance summary, and support redaction are proven at the reviewed SHA. | PARTIAL, VERIFIED_RUNTIME; browser/support/release boundaries unrun |
| BRD-OBJ-006 | Prepare a path to production GA. | Production gap register and next slices identify required GA blockers. | DOCUMENTED_ONLY |

## 5. Stakeholders

| Stakeholder | Business concern | Decision ownership |
|---|---|---|
| Product Owner | Scope, priority, UAT success, release readiness | Product scope and acceptance |
| Platform Admin | Control-plane administration and operator safety | Admin workflows and security posture |
| DNS Admin | Zone, record, workflow, HA, replication operations | DNS behavior and workflow usability |
| DNS Operator | Day-to-day monitoring, execution, rollback, node health | Operational usability and runbooks |
| App Owner | Safe record requests and request tracking | Request workflow usability |
| Auditor | Read-only evidence, audit integrity, support bundle review | Audit and evidence sufficiency |
| Security Team | RBAC, secrets, identity, key custody, audit, compliance | Security readiness and GA blockers |
| SRE/Infrastructure | Install, HA, reload, restore, monitoring, scale | Production operations acceptance |
| Release/Installer Owner | Offline bundle, installer, upgrade/rollback, signing | Deployment readiness |
| Compliance/Legal | SBOM, license, audit retention, release evidence | Legal/compliance acceptance |
| Support/Ops | Diagnostics, support bundle, customer runbooks | Support readiness |

## 6. Scope

### 6.1 Internal UAT Scope

UAT may validate:

- Admin Console login, API mode, mock mode, and role-gated navigation.
- DNS zones, records, search, and workflow flows in lab/dev-safe paths.
- Change request approval, guarded execution, rollback planning, and audit evidence.
- Node fleet, desired-state, health, and service-health surfaces.
- HA topology, hidden primary, secondary, resolver, edge, TSIG custody, replication, AXFR/IXFR proof.
- Backup create/verify, restore plan, support bundle, redaction, compliance, audit integrity.
- Observability, alerts, acceptance checks, Release/UAT readiness pages.
- DNSSEC, secure DNS, enterprise identity as foundation/limited surfaces.
- Playwright E2E evidence for browser/API behavior.

### 6.2 Pilot Scope

Pilot scope is not approved by this document. A controlled pilot requires explicit acceptance of production gaps or closure of relevant gates in `docs/ga/PRODUCTION_GA_REQUIREMENTS_HexDNS_Airgap.md`.

### 6.3 Production GA Scope

Production GA is not approved for `v0.22.0-rc3`. GA requires completion of production installer, upgrade/rollback, restore execution, key custody, production reload, enterprise identity if required, production HA operations, DNSSEC/secure DNS if in scope, scale/chaos testing, SBOM/legal review, and support handover gates.

## 7. Out Of Scope For v0.22.0-rc3 GA Claims

- Production GA deployment certification.
- Production restore execution certification.
- Production service reload certification.
- LDAP/OIDC/MFA runtime enforcement.
- DNSSEC production signing/rollover.
- Live production DoT/DoH secure DNS listener proof.
- Production HA orchestration.
- Formal performance/scale/chaos certification.
- Legal-complete SBOM and vulnerability-management release attestation.

## 8. Business Requirements

| ID | Requirement | Owner | Priority | Verification method | Acceptance criteria | Status | Evidence |
|---|---|---|---|---|---|---|---|
| BRD-BIZ-001 | The product shall support internal DNS management without a public SaaS runtime dependency. | Product Owner | P0 | Architecture review, air-gap bundle smokes | UAT environment runs Manager/API/lab locally and offline bundle tooling exists. | PARTIAL, LAB_ONLY, VERIFIED_RUNTIME | Current default CI ran the local Manager/API/DNS lab without a public SaaS dependency; T0392 verified one unsigned download-capable local bundle, while signed cold-cache offline, strict RC, and broad browser-UAT gates remain unrun |
| BRD-BIZ-002 | The product shall reduce DNS-change risk through one governed human workflow, approvals, audit, independent verification, durable idempotency, and forward recovery. | Product Owner | P0 | Workflow contract, failure, E2E, and DNS verification tests | Every ordinary human publication uses the governed lifecycle; UI state matches durable Manager and DNS evidence. | CONTRADICTED | Record CRUD and workflow UI/backend behavior at reviewed SHA |
| BRD-BIZ-003 | The product shall provide operational visibility into DNS service health and readiness. | DNS Operator | P0 | Observability smokes, ops page E2E | Operators can view source-backed status, alerts, metrics, nodes, deployments, and acceptance results. | PARTIAL, VERIFIED_RUNTIME | Current service-health and HA backend smokes passed; browser ops views and broader observability evidence remain unrun |
| BRD-BIZ-004 | The product shall support HA topology review for multi-site internal DNS. | Infrastructure Owner | P0 | HA smokes and deployment-plan smokes | Hidden primary, read-only secondaries, resolvers, edge, ownership, and replication evidence are visible. | PARTIAL, LAB_ONLY, VERIFIED_RUNTIME | Current default CI passed the bounded two-site HA DNS/topology smoke; production multi-site orchestration and browser evidence remain unverified |
| BRD-BIZ-005 | The product shall protect DNS transfer secrets from raw exposure in UI, APIs, logs, support, and diagnostics. | Security Team | P0 | Secret scans, support bundle scan, E2E no-secret test | TSIG and secret-bearing content is redacted or absent from rendered output and bundles. | PARTIAL, VERIFIED_RUNTIME | Current repository secret scan and API log-redaction smoke passed; browser, support-bundle, and release-bundle boundaries remain unrun |
| BRD-BIZ-006 | The product shall provide supplemental portable exports and support evidence for internal UAT without representing them as database disaster-recovery backups. | Support/Ops | P0 | Backup/support smokes and archive inspection | Operators can create/verify portable exports and support bundles; pgBackRest/WAL/PITR remains a separate production requirement. | PARTIAL | Portable JSON-plus-docs export; restore rehearsal verifies archive artifacts only |
| BRD-BIZ-007 | The product shall distinguish current-SHA verified, historical, lab-only, dry-run, foundation, contradicted, unverified, and production-gap capabilities. | Product Owner | P0 | Documentation review | Release, user, and readiness docs do not over-claim current or production readiness. | PARTIAL | Canonical current-SHA reconciliation and fixed-route parity are synchronized; browser, recovery, release, and product-contract contradictions remain open |
| BRD-BIZ-008 | The product shall maintain a production GA gap register. | Release Owner | P1 | Documentation review | GA blockers are listed with severity, owner, fix recommendation, and suggested slice. | DOCUMENTED_ONLY | `docs/release/PRODUCTION_GAP_REGISTER.md` |

### 8.1 HexDNS V1 architecture-maturity business requirements

| ID | Business requirement | Decision | Tracker | Current status |
|---|---|---|---|---|
| BRD-MAT-001 | Ordinary DNS publication shall have one accountable, fenced normal writer; the Manager owns approved intent and shall not remain a normal PowerDNS writer after cutover. | ADR-0020 | HDNS-E007 / HDNS-S010 | PRODUCTION_GAP |
| BRD-MAT-002 | Production authoritative DNS shall use a hidden writable primary, read-only secondaries, explicit per-zone ownership, and separately governed recursive ingress. | ADR-0021 | HDNS-E007 / HDNS-S010 | PRODUCTION_GAP |
| BRD-MAT-003 | The product shall preserve complete intended RRsets and reject stale concurrent changes using deterministic generations and hashes. | ADR-0022 | HDNS-E003 / HDNS-S006 | PRODUCTION_GAP |
| BRD-MAT-004 | Approved intent shall be delivered durably with transactional outbox/inbox records, per-zone ordering, retry, deduplication, and failure evidence. | ADR-0023 | HDNS-E005 / HDNS-S008 | PRODUCTION_GAP |
| BRD-MAT-005 | Stale, replayed, downgraded, expired, wrong-node, or unfenced writers shall fail closed through zone epochs, leases, fencing tokens, and highest-seen state. | ADR-0024 | HDNS-E006 / HDNS-S009 | PRODUCTION_GAP |
| BRD-MAT-006 | Desired and observed DNS state shall be separate; Active status requires independent primary, required-secondary, and resolver-path evidence with drift classification. | ADR-0025 | HDNS-E008 / HDNS-S011 | PRODUCTION_GAP |
| BRD-MAT-007 | Recovery shall move forward to a newer generation/serial containing last independently verified content, never replay an older generation, and remain auditable. | ADR-0026 | HDNS-E009 / HDNS-S012 | PRODUCTION_GAP |
| BRD-MAT-008 | A continuously supervised, Docker-first Agent shall safely validate, apply, verify, report, restart, and preserve durable local state. | ADR-0027 | HDNS-E006 / HDNS-S009 | PRODUCTION_GAP |
| BRD-MAT-009 | Human-governed DNS changes shall be separate from narrow policy-preapproved machine lanes; ACME DNS-01 principals may modify only authorized `_acme-challenge` TXT RRsets. | ADR-0028 | HDNS-E004 / HDNS-S007 | PARTIAL |
| BRD-MAT-010 | Management authentication shall use a server-side BFF/session boundary with Secure/HttpOnly/SameSite cookies, CSRF and CSP protections, exact CORS, rotation, and server-side authorization. | ADR-0029 | HDNS-E010 / HDNS-S013 | PRODUCTION_GAP |
| BRD-MAT-011 | pgBackRest, WAL archiving, PITR, isolated restore, post-restore reconciliation, database TLS/least privilege, and HA/fencing shall be the production DR direction; portable JSON remains supplemental. | ADR-0030 | HDNS-E011 / HDNS-S014 | PRODUCTION_GAP |
| BRD-MAT-012 | Trusted time, DNSSEC lifecycle/non-exportable custody with explicit qualification of experimental signer interfaces, and safe Agent identity renewal with CSR binding, atomic activation and reconnect-before-retirement shall be release gates. | ADR-0031 | HDNS-E011 / HDNS-S014 | PRODUCTION_GAP |

## 9. Stakeholder Requirements

| ID | Requirement | Owner | Priority | Verification method | Acceptance criteria | Status | Evidence |
|---|---|---|---|---|---|---|---|
| BRD-STK-001 | Platform Admins shall have a complete control-plane view for UAT. | Platform Admin | P0 | Browser E2E | Platform Admin can access all primary sections in API and mock workflows. | UNVERIFIED | Historical browser report only |
| BRD-STK-002 | DNS Admins shall manage zones, records, workflow, topology, backup, and ops surfaces within role limits. | DNS Admin | P0 | Role E2E, UAT exercises | DNS Admin sidebar and routes expose operational DNS functions and hide restricted admin security areas. | UNVERIFIED | Historical role tests only |
| BRD-STK-003 | DNS Operators shall monitor and execute safe operational workflows while high-risk actions remain guarded. | DNS Operator | P0 | Role E2E, workflow smoke | Operators can use operational pages; destructive paths require backend authorization and confirmations. | CONTRADICTED | Workflow action copy and payload contracts diverge |
| BRD-STK-004 | Auditors shall review source-backed evidence without mutation authority. | Auditor | P0 | Role E2E, audit smokes | Auditor can view audit/compliance/ops/backups, no unsupported WORM/Merkle claims are rendered, and mutations are denied. | CONTRADICTED | Workflow UI renders fabricated evidence labels |
| BRD-STK-005 | App Owners shall request DNS records and track request state without direct DNS apply access. | App Owner | P0 | Workflow UAT | App Owner journey supports request submission and tracking; topology/security/backup/admin are restricted. | UNVERIFIED | Request creation exists; current-SHA UAT not run |
| BRD-STK-006 | Security reviewers shall receive clear evidence of redaction, audit integrity, and security gaps. | Security Team | P0 | Security smokes, doc review | Compliance page, audit integrity, secret scans, and gap register exist. | PARTIAL, VERIFIED_RUNTIME | Current audit-integrity, compliance, security, log-redaction, and repository-secret smokes passed; browser presentation and complete release evidence remain unverified |
| BRD-STK-007 | Infrastructure operators shall receive dry-run production HA and installer planning evidence. | Infrastructure Owner | P1 | Installer/HA plan smokes | Planning and validation exist without unsafe remote execution. | DRY_RUN, PARTIAL, VERIFIED_RUNTIME | Current bounded HA lab smoke passed; installer planning/execution and production remote orchestration remain unrun |

## 10. Transition Requirements

| ID | Requirement | Owner | Priority | Verification method | Acceptance criteria | Status | Evidence |
|---|---|---|---|---|---|---|---|
| BRD-TRANS-001 | UAT participants shall receive role-specific training before evaluation. | UAT Lead | P0 | Training material review | User training manual explains roles, pages, workflows, limitations, and exercises. | DOCUMENTED_ONLY | `docs/user/HEXDNS_AIRGAP_USER_TRAINING_MANUAL.md` |
| BRD-TRANS-002 | UAT shall use lab profiles and documented credentials, not production credentials. | UAT Lead | P0 | UAT runbook review | Demo/UAT docs instruct safe lab use. | DOCUMENTED_ONLY | `docs/release/UAT_GUIDE.md` |
| BRD-TRANS-003 | UAT feedback shall be mapped to requirements and production gaps. | Product Owner | P0 | RTM review | Feedback items can link to PRD/FRD/NFR/TRD/GA rows. | DRAFT | `docs/product/REQUIREMENTS_TRACEABILITY_MATRIX.md` |
| BRD-TRANS-004 | Production migration shall require a signed GA go/no-go review. | Release Owner | P0 | GA gate review | No production GA claim is made until all required GA gates are accepted or waived. | PRODUCTION_GAP | `docs/ga/PRODUCTION_GA_REQUIREMENTS_HexDNS_Airgap.md` |
| BRD-TRANS-005 | Customers shall receive clear disclosures for foundation-only features. | Product Owner | P0 | Documentation review | DNSSEC, secure DNS, identity, HA orchestration, installer, restore, and scale limitations are disclosed. | DOCUMENTED_ONLY | Release/user docs |

## 11. Success Metrics

| Metric | Target for UAT | Target for GA | Current status |
|---|---:|---:|---|
| UAT role journeys completed | 100 percent of planned role exercises | N/A | UNVERIFIED at reviewed SHA |
| Critical browser E2E | Pass | Pass on supported browsers/environments | Historical Chromium pass; current-SHA UNVERIFIED |
| Backend regression suite | Pass | Pass | VERIFIED_RUNTIME for the bounded default-CI regression aggregate; strict release and browser suites remain unrun |
| DNS lab smoke | Pass | Production equivalent required | LAB_ONLY, VERIFIED_RUNTIME in the current default CI; no production-equivalent proof |
| Secret scan | Pass | Pass with release attestation | VERIFIED_RUNTIME for the current repository scan and isolated detection fixture; release attestation remains absent |
| Support bundle redaction | Pass | Pass with support process | Historical lab pass; current-SHA UNVERIFIED |
| Production installer | Dry-run proof | Execution proof | Dry-run only |
| Production restore | Restore plan proof | Restore execution proof | Plan only |
| Performance/scale/chaos | Not required for UAT | Required | Missing |

## 12. Business Risks

| Risk ID | Risk | Severity | Mitigation |
|---|---|---|---|
| BRD-RISK-001 | Stakeholders mistake UAT readiness for production GA. | High | Repeat readiness labels in every final requirements document and release artifact. |
| BRD-RISK-002 | Production installer or restore gaps block pilot. | High | Make GA installer/restore gates P0 before pilot. |
| BRD-RISK-003 | Enterprise customers require LDAP/OIDC/MFA for UAT or pilot. | High | Resolve identity requirement before pilot scope. |
| BRD-RISK-004 | Key custody is insufficient for regulated environments. | High | Define custody ceremony and escrow/HSM/KMS path before GA. |
| BRD-RISK-005 | Scale/chaos targets remain undefined. | Medium | Capture SLOs in NFR and test them before GA. |
| BRD-RISK-006 | Legal/SBOM evidence is incomplete. | Medium | Add SBOM/license/vulnerability release gates. |

## 13. Open Business Decisions

| Decision ID | Question | Owner | Needed before |
|---|---|---|---|
| BRD-DEC-001 | Is the next external milestone controlled pilot or production GA? | Product Owner | Any customer commitment |
| BRD-DEC-002 | Which deployment model is officially supported first: compose, systemd, package, or manual? | Infrastructure Owner | Pilot |
| BRD-DEC-003 | Are LDAP/OIDC/MFA GA-blocking? | Security Team | Pilot/GA |
| BRD-DEC-004 | Are DNSSEC signing and secure DNS transports required for GA? | Product + Security | GA scope freeze |
| BRD-DEC-005 | What are formal RTO/RPO and HA failover requirements? | SRE/Business Sponsor | NFR approval |
| BRD-DEC-006 | What SBOM/license/vulnerability format is required? | Compliance/Legal | Release approval |

## 14. Approval

| Role | Name | Status | Date |
|---|---|---|---|
| Product Owner | TBD | Draft | TBD |
| Business Sponsor | TBD | Draft | TBD |
| Security Lead | TBD | Draft | TBD |
| Operations Lead | TBD | Draft | TBD |
| Compliance/Legal | TBD | Draft | TBD |
| UAT Lead | TBD | Draft | TBD |
