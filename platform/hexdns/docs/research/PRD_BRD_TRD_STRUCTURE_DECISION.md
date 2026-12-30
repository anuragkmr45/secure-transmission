# PRD / BRD / TRD Structure Decision

Purpose: define the final document structure before writing formal HexDNS Airgap requirements documents.

Current product state: HexDNS Airgap `v0.22.0-rc3` is internal UAT/demo ready and not production GA.

V2 update: this original decision document is retained for historical continuity, but the recommended final document set is now expanded beyond BRD, PRD, and TRD. HexDNS Airgap requires separate FRD, NFR, Production GA Requirements, and RTM documents because the product has browser-proven UAT capability while several production GA gates remain open.

## 1. Recommended Final Document Set

Original recommendation: create three separate final documents:

1. `HexDNS Airgap Business Requirements Document`
2. `HexDNS Airgap Product Requirements Document`
3. `HexDNS Airgap Technical Requirements Document`

Optional annexes can be created later for:

- Requirements traceability matrix.
- Functional requirements specification.
- Security/compliance annex.
- Deployment and operations annex.
- UAT evidence pack.

V2 recommendation: create seven first-class final documents instead of treating FRD, NFR, and traceability as optional annexes:

1. `BRD_HexDNS_Airgap.md`
2. `PRD_HexDNS_Airgap.md`
3. `FRD_HexDNS_Airgap.md`
4. `NFR_HexDNS_Airgap.md`
5. `TRD_HexDNS_Airgap.md`
6. `PRODUCTION_GA_REQUIREMENTS_HexDNS_Airgap.md`
7. `REQUIREMENTS_TRACEABILITY_MATRIX.md`

The expanded decision is defined in `docs/research/FINAL_DOCUMENT_SET_DECISION_V2.md`.

## 2. Why BRD, PRD, And TRD Should Be Separate

| Reason | Why it matters for HexDNS |
|---|---|
| Different audiences | Business, product, engineering, security, and operations need different levels of detail. |
| Different approval owners | Business objectives, product behavior, and technical architecture should not be approved by the same group alone. |
| Production risk | DNS, backup, identity, key custody, and HA decisions need explicit technical and operational traceability. |
| UAT vs GA clarity | The product is UAT-ready but not production GA; separate docs prevent over-claiming readiness. |
| Better traceability | Business goals can map to product requirements, then to technical requirements, tests, and UAT evidence. |

## 2A. V2 Update: Why The Final Set Expanded

| Added document | Why it is necessary for HexDNS |
|---|---|
| FRD | The PRD should state what user outcomes and product behaviors are required, but the FRD must specify field-level behavior: inputs, validations, RBAC, API endpoint mapping, idempotency, audit events, error states, and E2E evidence for DNS, workflow, agent, backup, security, DNSSEC, and secure DNS flows. |
| NFR | The TRD should describe architecture and implementation requirements, but the NFR must independently define measurable quality targets: DNS/API latency, availability, RTO/RPO, auditability, redaction, air-gap operation, installer resilience, accessibility, observability, and vulnerability management. |
| Production GA Requirements | The product is `UAT_READY` but not production GA. A separate GA gate document prevents UAT/demo proof from being mistaken for production-certified installer, restore, key custody, HA orchestration, enterprise identity, DNSSEC signing, secure DNS, scale, legal, and support readiness. |
| RTM | A living traceability matrix is required so every business objective can be traced to product requirements, functional/NFR requirements, technical requirements, tests, Playwright evidence, UAT evidence, and GA gates. |

This V2 expansion does not invalidate the original BRD/PRD/TRD separation. It refines the documentation architecture so each concern has a clear owner, approval path, and evidence model.

## 3. Proposed BRD Table Of Contents

Title: `HexDNS Airgap Business Requirements Document`

1. Executive summary
2. Business background and problem statement
3. Business objectives
4. Business outcomes and success metrics
5. Stakeholders and decision owners
6. Current-state pain points
7. Target-state business capabilities
8. Scope for UAT, pilot, MVP/GA, and future phases
9. Business requirements
10. Stakeholder requirements
11. Transition requirements
12. Regulatory, compliance, and legal considerations
13. Operational readiness expectations
14. Business risks and mitigations
15. Assumptions, constraints, and dependencies
16. UAT entry/exit criteria
17. Production GA entry criteria
18. Approval and sign-off

## 4. Proposed PRD Table Of Contents

Title: `HexDNS Airgap Product Requirements Document`

1. Product summary
2. Product vision and Working Backwards narrative
3. Personas and user roles
4. User journeys
5. UAT scope and production scope
6. Product principles
7. Functional requirements by area
   - DNS zone and record management
   - Workflow approval and rollback
   - Auth, RBAC, audit
   - Node and agent fleet
   - HA topology and replication
   - Backup, restore plan, support bundle
   - Observability and diagnostics
   - Security and compliance
   - Enterprise identity foundation
   - DNSSEC foundation
   - Secure DNS foundation
   - Offline bundles and release/UAT
   - Admin Console frontend
8. UX and Admin Console requirements
9. Role and permission requirements
10. Safety and dangerous-action requirements
11. Reporting and evidence requirements
12. Acceptance criteria
13. UAT scenarios
14. Out-of-scope and future capabilities
15. Product risks and open questions
16. Approval and sign-off

## 5. Proposed TRD Table Of Contents

Title: `HexDNS Airgap Technical Requirements Document`

1. Technical summary
2. Architecture overview
3. System context and deployment model
4. Component requirements
   - Admin Console
   - Manager API
   - PostgreSQL
   - PowerDNS Authoritative
   - Unbound
   - dnsdist
   - Node agent
   - Backup/support/offline bundle tooling
5. API and OpenAPI requirements
6. Data model and migration requirements
7. DNS provider and lab requirements
8. Workflow and rollback requirements
9. Agent desired-state and health requirements
10. HA topology and TSIG replication requirements
11. Backup, restore, support, and DR requirements
12. Security, identity, audit, and secret custody requirements
13. DNSSEC requirements
14. Secure DNS transport requirements
15. Observability and diagnostics requirements
16. Installer, upgrade, rollback, and air-gap bundle requirements
17. Non-functional requirements
18. Test, smoke, E2E, and UAT evidence requirements
19. Production readiness gates
20. Constraints, assumptions, and compatibility
21. ADR and runbook references
22. Approval and sign-off

## 6. Requirement ID Schemes

Use stable IDs that show document and requirement type.

| Prefix | Meaning | Example |
|---|---|---|
| `BRD-BIZ` | Business objective or outcome | `BRD-BIZ-001` |
| `BRD-STK` | Stakeholder requirement | `BRD-STK-001` |
| `BRD-TRANS` | Transition requirement | `BRD-TRANS-001` |
| `PRD-FUNC` | Product functional requirement | `PRD-FUNC-001` |
| `PRD-UX` | User experience requirement | `PRD-UX-001` |
| `PRD-ROLE` | Role/permission requirement | `PRD-ROLE-001` |
| `PRD-SAFE` | Safety/guardrail requirement | `PRD-SAFE-001` |
| `TRD-ARCH` | Architecture requirement | `TRD-ARCH-001` |
| `TRD-API` | API/interface requirement | `TRD-API-001` |
| `TRD-DATA` | Data/migration requirement | `TRD-DATA-001` |
| `TRD-SEC` | Security requirement | `TRD-SEC-001` |
| `TRD-OPS` | Operational requirement | `TRD-OPS-001` |
| `TRD-NFR` | Non-functional requirement | `TRD-NFR-001` |
| `TRD-TEST` | Verification/test requirement | `TRD-TEST-001` |

V2 added ID families:

| Prefix | Meaning | Example |
|---|---|---|
| `FRD-AUTH` | Functional auth/session requirement | `FRD-AUTH-001` |
| `FRD-DNS` | Functional DNS zone/record requirement | `FRD-DNS-001` |
| `FRD-WF` | Functional workflow requirement | `FRD-WF-001` |
| `FRD-NODE` | Functional node/agent requirement | `FRD-NODE-001` |
| `FRD-HA` | Functional HA topology requirement | `FRD-HA-001` |
| `FRD-TSIG` | Functional TSIG/replication requirement | `FRD-TSIG-001` |
| `FRD-BACKUP` | Functional backup/support requirement | `FRD-BACKUP-001` |
| `FRD-OPS` | Functional observability/acceptance requirement | `FRD-OPS-001` |
| `FRD-SEC` | Functional security/compliance requirement | `FRD-SEC-001` |
| `FRD-DNSSEC` | Functional DNSSEC foundation requirement | `FRD-DNSSEC-001` |
| `FRD-SDNS` | Functional secure DNS foundation requirement | `FRD-SDNS-001` |
| `FRD-IDENTITY` | Functional enterprise identity requirement | `FRD-IDENTITY-001` |
| `FRD-UI` | Functional Admin Console requirement | `FRD-UI-001` |
| `FRD-API` | Functional API behavior requirement | `FRD-API-001` |
| `NFR-AVAIL` | Availability requirement | `NFR-AVAIL-001` |
| `NFR-PERF` | Performance requirement | `NFR-PERF-001` |
| `NFR-SEC` | Security quality requirement | `NFR-SEC-001` |
| `NFR-OPS` | Operability/observability requirement | `NFR-OPS-001` |
| `NFR-DR` | DR/RTO/RPO requirement | `NFR-DR-001` |
| `GA-INSTALL` | Production installer gate | `GA-INSTALL-001` |
| `GA-UPGRADE` | Production upgrade/rollback gate | `GA-UPGRADE-001` |
| `GA-RESTORE` | Production restore gate | `GA-RESTORE-001` |
| `GA-SEC` | Production security gate | `GA-SEC-001` |
| `GA-IDENTITY` | Production enterprise identity gate | `GA-IDENTITY-001` |
| `GA-HA` | Production HA gate | `GA-HA-001` |
| `GA-DNSSEC` | Production DNSSEC gate | `GA-DNSSEC-001` |
| `GA-SDNS` | Production secure DNS gate | `GA-SDNS-001` |
| `GA-PERF` | Production performance/scale/chaos gate | `GA-PERF-001` |
| `GA-LEGAL` | Production SBOM/license/legal gate | `GA-LEGAL-001` |

## 7. Recommended Traceability Model

Original traceability chain:

```text
Business objective
  -> product requirement
  -> technical requirement
  -> implementation evidence
  -> test/smoke/E2E evidence
  -> UAT evidence
  -> production readiness status
```

V2 traceability chain:

```text
BRD business objective
  -> PRD product requirement
  -> FRD functional requirement and/or NFR quality requirement
  -> TRD architecture/API/data/security/operations requirement
  -> implementation evidence
  -> unit/integration/smoke/Playwright/manual UAT/security/performance evidence
  -> Production GA gate
  -> readiness status and owner
```

Example:

```text
BRD-BIZ-001: Reduce unsafe manual DNS changes
  -> PRD-FUNC-010: Users can submit and approve DNS change requests
  -> TRD-API-030: Manager API exposes change request workflow endpoints
  -> Evidence: services/manager-api/openapi/openapi.yaml
  -> Test: lab-workflow-smoke, workflow E2E
  -> UAT: App Owner and DNS Admin workflow exercise
  -> Status: UAT_READY, LAB_ONLY for execution
```

## 8. Recommended Status Labels

Use the same readiness language across BRD, PRD, FRD, NFR, TRD, Production GA Requirements, and RTM.

| Label | Meaning |
|---|---|
| `DONE` | Implemented with meaningful evidence. |
| `PARTIAL` | Meaningful implementation exists but important scope remains. |
| `FOUNDATION` | Model, API, UI, docs, or planning exist; production runtime behavior is incomplete. |
| `LAB_ONLY` | Proven in lab, not production. |
| `DRY_RUN` | Validates, plans, or simulates but does not execute production changes. |
| `UAT_READY` | Safe to show in internal UAT with limitations. |
| `PRODUCTION_GAP` | Blocks production GA or production pilot. |
| `FUTURE` | Out of current release scope. |
| `UAT_PROVEN` | Proven through manual UAT evidence. |
| `PILOT_READY` | Ready for controlled production pilot with documented guardrails. |
| `GA_READY` | Meets agreed production GA gate and evidence requirements. |

## 9. Document Approval Workflow

| Review | Owner | What they approve |
|---|---|---|
| Product review | Product owner | Personas, UAT scope, feature priorities, out-of-scope statements. |
| Engineering review | Backend/frontend/agent leads | Feasibility, APIs, architecture, data, implementation traceability. |
| Security review | Security lead | RBAC, audit, identity, secret custody, encryption, compliance controls. |
| Operations review | SRE/infrastructure lead | Install, upgrade, reload, restore, HA, support, observability, runbooks. |
| UAT review | UAT lead and representative users | UAT scenarios, acceptance criteria, feedback capture, readiness statements. |
| Legal/compliance review | Compliance/legal owner | SBOM/license obligations, audit evidence, customer-facing claims. |

## 10. Final Authoring Recommendation

Do not write the final BRD/PRD/FRD/NFR/TRD/Production GA Requirements/RTM until stakeholders approve:

- Whether the final docs are for UAT-only, production GA, or both with explicit scope gates.
- Primary customer/persona priorities.
- GA requirements for identity, secure DNS, DNSSEC, HA orchestration, installer, restore, key custody, and legal/SBOM.
- Supported production environment matrix.

The immediate next decision should be approval of `docs/research/FINAL_DOCUMENT_SET_DECISION_V2.md` and resolution of the open questions in `docs/research/FRD_NFR_GA_OPEN_QUESTIONS.md`.
