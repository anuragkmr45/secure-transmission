# Final Document Outline For Approval

Purpose: provide a decision-ready outline before final BRD, PRD, and TRD authoring begins.

Recommendation: approve this outline and resolve the open questions before writing formal final documents.

V2 update: the final document set has expanded beyond BRD, PRD, and TRD. HexDNS Airgap now needs separate FRD, NFR, Production GA Requirements, and RTM documents before final authoring because `v0.22.0-rc3` is internal UAT/demo ready but still has production GA gaps around installer execution, restore execution, production service reload, enterprise identity runtime, DNSSEC production signing, secure DNS live proof, HA orchestration, and performance/scale/chaos evidence.

## 1. Proposed Final Document Titles

| Document | Proposed title | Audience | Expected length | Required reviewers |
|---|---|---|---|---|
| BRD | `HexDNS Airgap Business Requirements Document` | Product owner, business sponsor, compliance/legal, platform leadership | 25-40 pages | Product, security, operations, compliance/legal, UAT lead |
| PRD | `HexDNS Airgap Product Requirements Document` | Product, design, frontend, backend, QA, UAT users | 40-70 pages | Product, UX/frontend, backend, QA, DNS Admin, Platform Admin |
| FRD | `HexDNS Airgap Functional Requirements Document` | Product, frontend, backend, QA, DNS Admin, Platform Admin, Security Reviewer | 80-140 pages | Product, QA, backend, frontend, agent, security, DNS Admin, UAT lead |
| NFR | `HexDNS Airgap Non-Functional Requirements Document` | Architecture, SRE, security, operations, release, compliance/legal | 60-100 pages | Architecture, SRE, security, operations, release/installer, compliance/legal |
| TRD | `HexDNS Airgap Technical Requirements Document` | Engineering, architecture, SRE, security, QA, release/installer owner | 60-100 pages | Architecture, backend, frontend, agent, security, SRE, release/installer |
| Production GA Requirements | `HexDNS Airgap Production GA Requirements Document` | Product owner, engineering leadership, security, SRE, release owner, compliance/legal, support | 50-90 pages | Product, engineering, security, SRE, release/installer, support, compliance/legal |
| RTM | `HexDNS Airgap Requirements Traceability Matrix` | Product, QA, UAT lead, release owner, security, operations | Living matrix | Product, QA, release owner, security, operations |

## 2. BRD Exact Sections

1. Document control and approvals
2. Executive summary
3. Business background
4. Problem statement
5. Business objectives
6. Business outcomes and success metrics
7. Stakeholder map
8. Current-state process and pain points
9. Target-state business capability
10. UAT scope
11. Production GA scope
12. Out-of-scope and future scope
13. Business requirements
14. Stakeholder requirements
15. Transition requirements
16. Compliance, legal, and audit obligations
17. Operational readiness requirements
18. Business risks and mitigations
19. Assumptions and constraints
20. Dependency register
21. UAT entry/exit criteria
22. Production GA entry criteria
23. Open decisions
24. Approval/sign-off

## 3. PRD Exact Sections

1. Document control and approvals
2. Product summary
3. Product vision and Working Backwards narrative
4. Target users and personas
5. User journeys
6. Product principles
7. UAT scope and limitations
8. Production GA scope and exclusions
9. Functional requirements
10. Admin Console requirements
11. Role and permission requirements
12. DNS zone and record requirements
13. Workflow approval and rollback requirements
14. Node and agent fleet requirements
15. HA topology and replication requirements
16. Backup, restore plan, and support bundle requirements
17. Observability and diagnostics requirements
18. Security, compliance, audit, and identity requirements
19. DNSSEC requirements
20. Secure DNS transport requirements
21. Offline bundle, release, and UAT requirements
22. Error, empty, loading, restricted, and confirmation states
23. Acceptance criteria
24. UAT scenarios
25. Requirement traceability links
26. Open questions and product risks
27. Approval/sign-off

## 4. TRD Exact Sections

1. Document control and approvals
2. Technical summary
3. Architecture goals and constraints
4. System context
5. Deployment model
6. Component architecture
7. Manager API requirements
8. Admin Console API integration requirements
9. PostgreSQL and data model requirements
10. Migration requirements
11. DNS provider requirements
12. PowerDNS Authoritative requirements
13. Unbound resolver requirements
14. dnsdist edge requirements
15. Node agent requirements
16. Desired-state, validation, reload, and health-gate requirements
17. HA topology and TSIG AXFR/IXFR requirements
18. Backup, restore, support, and DR requirements
19. Security, identity, RBAC, audit, and secret custody requirements
20. DNSSEC technical requirements
21. Secure DNS transport and certificate requirements
22. Observability, metrics, alerts, diagnostics requirements
23. Installer, upgrade, rollback, and airgap bundle requirements
24. API compatibility and OpenAPI requirements
25. Non-functional requirements
26. Performance, scale, and chaos test requirements
27. Test, smoke, Playwright E2E, and UAT evidence requirements
28. Production readiness gates
29. ADR and runbook index
30. Risks, assumptions, constraints, dependencies
31. Approval/sign-off

## 4A. FRD Exact Sections

1. Document control and approvals
2. Scope and readiness labels
3. Functional requirement conventions
4. Role and permission functional model
5. Auth and session functions
6. DNS zone functions
7. DNS record functions
8. Change request and workflow functions
9. Approval, scheduling, execution, and rollback functions
10. Node enrollment and fleet functions
11. Desired-state and health functions
12. HA topology functions
13. TSIG, AXFR, IXFR, and replication functions
14. Backup, restore plan, and support bundle functions
15. Observability, diagnostics, and acceptance functions
16. Security, compliance, audit, and break-glass functions
17. Enterprise identity foundation functions
18. DNSSEC foundation functions
19. Secure DNS foundation functions
20. Offline bundle and release/UAT functions
21. Admin Console page and UI-state functions
22. API endpoint mapping
23. Field-level validation rules
24. Error, empty, loading, restricted, conflict, and timeout states
25. Audit, RBAC, idempotency, and confirmation requirements
26. Test and E2E evidence mapping
27. Known functional gaps and future scope
28. Approval/sign-off

## 4B. NFR Exact Sections

1. Document control and approvals
2. NFR scope, environments, and measurement rules
3. ISO/IEC 25010 quality model mapping
4. Availability requirements
5. Reliability requirements
6. Recoverability and DR requirements
7. Performance requirements
8. Scalability requirements
9. Security requirements
10. Privacy, secrecy, and redaction requirements
11. Auditability requirements
12. Maintainability requirements
13. Supportability requirements
14. Observability requirements
15. Operability requirements
16. Portability requirements
17. Compatibility requirements
18. Usability and accessibility requirements
19. Compliance requirements
20. Air-gap and offline operation requirements
21. Installer, upgrade, and rollback resilience requirements
22. Backup RTO/RPO requirements
23. HA and failover SLO requirements
24. DNS query and API latency SLO requirements
25. Frontend performance budget requirements
26. Data retention requirements
27. Legal, SBOM, license, and vulnerability-management requirements
28. UAT evidence and production GA evidence requirements
29. Open NFR decisions
30. Approval/sign-off

## 4C. Production GA Requirements Exact Sections

1. Document control and approvals
2. UAT, pilot, and GA definitions
3. GA gate conventions and status labels
4. Production installer execution gates
5. Production upgrade and rollback gates
6. Production restore execution gates
7. Encrypted backup restore and key custody gates
8. Production service reload and host integration gates
9. TSIG secret restore, rotation, and custody gates
10. Enterprise identity and MFA gates
11. DNSSEC production signing gates
12. Secure DNS DoT/DoH/DoQ gates
13. HA orchestration or approved manual runbook gates
14. Performance, scale, soak, and chaos gates
15. Accessibility and browser compatibility gates
16. Security review and penetration-testing gates
17. SBOM, license, legal, and vulnerability-management gates
18. Support process and operations handover gates
19. Release signing and offline-bundle attestation gates
20. Customer documentation and training gates
21. GA risk register
22. GA go/no-go checklist
23. Approval/sign-off

## 4D. Requirements Traceability Matrix Exact Sections

1. Matrix ownership and update cadence
2. ID convention reference
3. BRD to PRD mapping
4. PRD to FRD/NFR mapping
5. FRD/NFR to TRD mapping
6. TRD to implementation evidence mapping
7. Requirement to test/smoke/E2E/UAT evidence mapping
8. Requirement to production GA gate mapping
9. Evidence maturity labels
10. Open gaps and unresolved trace chains
11. UAT feedback linkage
12. Release sign-off view

## 5. Open Questions Before Writing

Do not start final BRD/PRD/FRD/NFR/TRD/Production GA Requirements/RTM authoring until these questions are answered:

1. Is the target release UAT-only, production pilot, production GA, or all three with separate gates?
2. Which customers/personas are primary?
3. Is enterprise identity required for MVP/GA?
4. Is live secure DNS required for GA?
5. Is DNSSEC production signing required for GA?
6. What is the supported deployment model?
7. What OS/container/runtime is officially supported?
8. What is the production key custody model?
9. What is the production backup/restore policy?
10. What HA topology must be supported?
11. What licensing/SBOM/legal obligations must be met?
12. Which advanced frontend editors are required before pilot?
13. What scale/performance targets are required?
14. What audit retention and export requirements are mandatory?
15. What support bundle contents and redaction policy are acceptable to customers?
16. Which exact DNS record fields and validation rules are mandatory for GA?
17. What DNS query latency, API latency, and frontend performance SLOs are acceptable?
18. What backup RPO/RTO and restore verification evidence are required?
19. Is manual HA failover acceptable for pilot or GA, or must orchestrated failover exist?
20. Which browser and accessibility targets are mandatory?
21. What vulnerability scanning, SBOM format, source-offer, and release attestation obligations are mandatory?

## 6. Risks If Docs Are Written Without Answers

| Risk | Impact |
|---|---|
| UAT scope confused with GA scope | Stakeholders may over-claim readiness. |
| Identity requirements unresolved | Security architecture may need rework. |
| Deployment model unresolved | Installer and agent requirements may be wrong. |
| Key custody unresolved | Backup/TSIG restore and rotation requirements may be unsafe. |
| DNSSEC/secure DNS scope unresolved | Product may promise capabilities not production-proven. |
| HA topology unresolved | Architecture may optimize for the wrong failover model. |
| SBOM/legal unresolved | Customer release may be blocked late. |
| Performance targets missing | Production scale cannot be validated objectively. |
| FRD omitted | Field-level UI/API behavior, RBAC, errors, audit, and idempotency will remain ambiguous. |
| NFR omitted | Availability, performance, security, operability, and air-gap acceptance cannot be tested objectively. |
| Production GA gates omitted | UAT-ready foundation capabilities may be mistaken for production-certified capabilities. |
| RTM omitted | Stakeholders cannot prove which business needs are implemented, tested, UAT-proven, or still open. |

## 7. Approval Recommendation

Approve this V2 expanded outline before final authoring.

The final BRD, PRD, FRD, NFR, TRD, Production GA Requirements, and RTM should be written only after:

- Product owner confirms release target and scope.
- Security confirms identity, MFA, audit, and key custody expectations.
- Infrastructure/SRE confirms deployment, HA, reload, restore, and runtime support expectations.
- Compliance/legal confirms SBOM/license/audit evidence expectations.
- UAT lead confirms personas, scripts, and acceptance evidence.
- QA/release owner confirms the required verification ladder from unit tests through Playwright, UAT evidence, and production GA gates.

Until then, this research pack should be treated as preparation material, not the final requirements baseline.
