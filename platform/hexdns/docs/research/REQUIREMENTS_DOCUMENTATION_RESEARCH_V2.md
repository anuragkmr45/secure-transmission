# Requirements Documentation Research v2

> **Research terminology notice.** `v2` denotes a research revision only, not a separate HexDNS product version. Current delivery scope remains HexDNS Version 1.

Purpose: expand the HexDNS Airgap requirements documentation methodology beyond BRD/PRD/TRD into a production-grade document system covering FRD, NFR, Production GA Requirements, and RTM.

Product state: HexDNS Airgap `v0.22.0-rc3` is internal UAT/demo ready and not production GA.

## 1. Why v1 Needed Expansion

The first research pack established a useful BRD/PRD/TRD foundation, but it was too shallow for an enterprise infrastructure product because it:

- Treated functional requirements as a PRD/TRD section instead of a separate field-level FRD.
- Mentioned NFRs without defining a measurable quality model, SLO format, or production evidence requirements.
- Did not define a separate Production GA Requirements document for hard release gates.
- Did not define a detailed RTM structure across business, product, functional, non-functional, technical, GA, and test evidence.
- Did not go deep enough on production readiness areas that are currently gaps: installer execution, service reload validation, restore execution, key custody, enterprise identity runtime, DNSSEC signing, secure DNS listener proof, HA orchestration, scale/chaos, and legal/SBOM.

HexDNS is not a simple SaaS app. It is infrastructure for DNS, air-gapped operations, security, backup, audit, and HA. The final documentation set must therefore support product alignment, engineering implementation, operational handover, security review, customer UAT, and production GA gates.

## 2. Document Definitions And Boundaries

| Document | Primary question | Primary audience | Boundary |
|---|---|---|---|
| BRD | Why does the business need this product and what outcomes matter? | Business sponsor, product owner, compliance, platform leadership | Business objectives, stakeholder needs, constraints, transition needs, success metrics. |
| PRD | What should users be able to do and experience? | Product, design, engineering, QA, UAT participants | Personas, user journeys, product capabilities, UX behavior, role behavior, acceptance criteria. |
| FRD | Exactly what functional behavior must the product implement? | Product, engineering, QA, frontend, backend | Field-level functional behavior, inputs, validation, state transitions, API/UI mapping, errors, RBAC, audit, idempotency. |
| NFR | What quality attributes must the product satisfy? | Architecture, SRE, security, QA, release | Availability, reliability, performance, security, usability, maintainability, portability, observability, air-gap operation, DR, scale. |
| TRD | How will the system technically satisfy PRD/FRD/NFR requirements? | Engineering, architecture, SRE, security | Architecture, components, APIs, data, migrations, operational design, constraints, technical decisions. |
| Production GA Requirements | What must be proven before real customer production use? | Product, release, security, operations, legal, support | Hard production gates, owners, evidence, commands, pass/fail thresholds, go/no-go risks. |
| RTM | How does each requirement trace to evidence? | Product, QA, engineering, audit, UAT | Links between BRD, PRD, FRD, NFR, TRD, GA, tests, UAT, and production evidence. |

## 3. PRD vs FRD

The PRD describes product intent and user-facing behavior. The FRD describes exact functional behavior required to implement and test that intent.

Example:

| PRD requirement | FRD expansion |
|---|---|
| Users can request DNS record changes through workflow. | Define required fields, validation rules, request body, API endpoint, UI states, RBAC, audit event, idempotency key, status transitions, error handling, and E2E proof. |

For HexDNS, FRD is necessary because DNS operations are safety-critical and field-level correctness matters. A vague PRD statement like "create record" is not enough. The FRD must specify record name, zone, type, TTL, values, owner/reason/ticket fields, validation, conflict handling, and audit behavior.

## 4. TRD vs NFR

The NFR defines measurable quality targets. The TRD explains the technical design that should achieve them.

Example:

| NFR | TRD response |
|---|---|
| DNS query p95 latency in the supported lab profile shall be below an approved threshold. | Define dnsdist, Unbound, PowerDNS topology, metrics, test harness, and tuning approach. |

For HexDNS, NFRs should be separate because production readiness depends on measurable reliability, recoverability, latency, security, and operational evidence. Those cannot be hidden inside architecture prose.

## 5. UAT Readiness vs Production GA Readiness

| Readiness state | Meaning for HexDNS |
|---|---|
| UAT ready | Users can test workflows, UI, lab DNS, browser API mode, HA lab proof, backup/support, observability, and security foundations with disclosed limitations. |
| Production pilot ready | A limited customer-like environment can run selected production operations under controlled support and known constraints. |
| Production GA ready | Supported customers can deploy and operate the product with documented install, upgrade, rollback, restore, security, HA, monitoring, support, legal, and scale evidence. |

HexDNS `v0.22.0-rc3` is UAT/demo ready. It is not production GA because production installer execution, production service reload validation, restore execution, key custody, enterprise identity runtime, DNSSEC production signing, secure DNS listener proof, HA orchestration, performance/scale/chaos, and legal/SBOM closure remain gaps.

## 6. Requirement Quality Model

Requirements should be:

| Quality | Meaning | HexDNS application |
|---|---|---|
| Clear | Understandable by intended reviewers. | Avoid vague terms such as "secure DNS is supported" without saying which transport and proof level. |
| Atomic | One requirement covers one behavior. | Separate backup creation from backup verification and encrypted restore. |
| Testable | Can be verified with a command, test, UAT step, inspection, or review. | Link DNS CRUD to Playwright mutation tests and lab DNS smoke. |
| Traceable | Links to business need, product behavior, technical implementation, and evidence. | BRD -> PRD -> FRD/NFR -> TRD -> GA gate -> smoke/E2E. |
| Feasible | Can realistically be implemented in the target release. | Do not include production HA orchestration in UAT scope unless it exists. |
| Necessary | Supports a real stakeholder need or risk control. | Include audit integrity because compliance and accountability need it. |
| Prioritized | Identifies UAT, pilot, GA, future. | DNS CRUD is UAT-ready; LDAP/OIDC runtime is GA/future. |
| Unambiguous | Has one reasonable interpretation. | Define "external recursion refused" as observed REFUSED/blocked response. |
| Measurable | Has threshold or pass/fail evidence where applicable. | Define backup RPO/RTO, DNS latency, API latency, restore success. |
| Owned | Has a responsible role. | Key custody owned by Security/Ops, not generic engineering. |
| Versioned | States target release and current status. | `v0.22.0-rc3`, UAT_READY, PRODUCTION_GAP. |

## 7. Requirement Attribute Schema

Each requirement in final documents should use this schema.

| Attribute | Description |
|---|---|
| ID | Stable identifier such as `FRD-DNS-001` or `NFR-PERF-001`. |
| Title | Short name. |
| Description | One clear requirement statement. |
| Rationale | Why it exists. |
| Source | Stakeholder, regulation, research source, UAT feedback, gap register, ADR, OpenAPI, or runbook. |
| Owner | Role accountable for requirement approval. |
| Priority | Must, Should, Could, Future or P0/P1/P2/P3. |
| Status | DONE, PARTIAL, FOUNDATION, LAB_ONLY, DRY_RUN, UAT_READY, PRODUCTION_GAP, FUTURE. |
| Release target | UAT, pilot, GA, future. |
| Readiness label | Current evidence maturity. |
| Verification method | Unit, integration, smoke, Playwright E2E, manual UAT, security scan, performance test, chaos test, release validation. |
| Acceptance criteria | Objective pass/fail condition. |
| Evidence | Commands, files, docs, reports, screenshots, audit output, or support bundle proof. |
| Dependencies | Requirements, systems, stakeholders, tools, or environment prerequisites. |
| Risks | Risk if requirement is missing or fails. |

## 8. How To Write Functional Requirements For HexDNS

Functional requirements should describe behavior at enough detail for implementation and testing:

| Element | Required detail |
|---|---|
| User action | What role does what action. |
| Input fields | Required and optional fields. |
| Validation | Field validation, conflict rules, safety policy. |
| System behavior | What Manager/API/frontend/agent does. |
| State transition | Status before and after. |
| Errors | 400/401/403/409/422/network/timeout behavior. |
| Audit | Required audit event and redaction behavior. |
| RBAC | Who can perform/read the action. |
| Idempotency | Whether mutation requires `Idempotency-Key`. |
| API endpoint | Method/path and request/response contract. |
| UI page | Route, form, table, dialog, source badge, state. |
| Test evidence | Unit/integration/smoke/E2E/manual UAT proof. |

Example functional requirement statement:

```text
FRD-DNS-002: The system shall allow a DNS Admin to create a lab-safe A record in a selected zone through the Admin Console and Manager API, requiring zone ID, record name, type, TTL, value, owner/reason where configured, RBAC permission, idempotency key, validation, audit event, and visible success/error state.
```

## 9. How To Write NFRs

NFRs should be measurable and operationally testable:

| Element | Required detail |
|---|---|
| Quality category | Availability, reliability, performance, security, usability, etc. |
| Metric/SLI | What will be measured. |
| Target/SLO | Numeric threshold or pass/fail criterion. |
| Test method | How evidence is collected. |
| Environment | Lab, production-like, pilot, production. |
| Monitoring metric | Runtime metric or report. |
| Alert | Alert condition if violated. |
| UAT evidence | What is acceptable for UAT. |
| GA evidence | What must be proven before GA. |
| Current status | DONE, PARTIAL, MISSING, etc. |
| Gap | What is missing. |

Example:

```text
NFR-PERF-003: In a production-like environment, Manager API p95 latency for read-only DNS list/search endpoints shall remain below the approved threshold under the target concurrent user and zone/record volume. Evidence shall include load test results, metrics, and no critical errors.
```

## 10. How To Write Production GA Requirements

GA requirements are not normal feature requirements. They are go/no-go gates.

Each GA gate must include:

- ID.
- Gate name.
- Owner.
- Requirement.
- Required evidence.
- Command/test or manual proof.
- Pass/fail threshold.
- Risk if unmet.
- Current status.

Example:

```text
GA-RESTORE-001: Production restore execution shall be proven in a production-like environment for encrypted backup archives using the approved key custody model. The gate passes only when restore succeeds, integrity is verified, secrets are not exposed, and rollback/recovery instructions are documented.
```

## 11. Source Influence Summary

| Source | Influence on HexDNS documentation |
|---|---|
| ISO/IEC/IEEE 29148 | Requirement quality, attributes, lifecycle, verification, traceability. |
| ISO/IEC 25010 | NFR/product quality categories: functional suitability, performance, compatibility, usability, reliability, security, maintainability, portability. |
| IIBA/BABOK | Business, stakeholder, solution, functional, non-functional, and transition requirement classification. |
| AWS Well-Architected | Operational excellence, security, reliability, performance/resource efficiency, sustainability/operational simplicity. |
| Google SRE | SLIs, SLOs, error budgets, alert quality, operational acceptance. |
| NIST SP 800-53 | Security/privacy control catalog inspiration: access control, audit, configuration, incident response, system integrity. |
| NIST SP 800-160 | Systems security engineering and trustworthy secure system thinking. |
| CISA Secure by Design | Secure defaults, transparency, and product accountability. Seed source provided by project lead; CISA URL returned 403 in this run. |
| OWASP ASVS / Top 10 | Web/API security requirements for Admin Console and Manager API. |
| Amazon Working Backwards | Customer outcome first, personas, journey maps, PR/FAQ. |
| Atlassian BRD/PRD/design guidance | Collaboration-oriented document structure and design-to-implementation bridge. |

## 12. Source List

| Source | URL | Verification status |
|---|---|---|
| Atlassian PRD guidance | https://www.atlassian.com/agile/product-management/requirements | Verified in prior research run. |
| Atlassian BRD guidance | https://www.atlassian.com/software/confluence/resources/guides/how-to/business-requirements | Verified in prior research run. |
| Atlassian software design document guidance | https://www.atlassian.com/work-management/knowledge-sharing/documentation/software-design-document | Verified in prior research run. |
| IIBA Business Analysis Standard | https://www.iiba.org/knowledgehub/the-business-analysis-standard/4-implementing-business-analysis/4-4-understanding-requirements-and-designs/ | Verified in prior research run. |
| ISO/IEC/IEEE 29148 | https://standards.ieee.org/standard/29148-2018.html | Verified in prior research run. |
| ISO/IEC 25010 portal | https://iso25000.com/index.php/en/iso-25000-standards/iso-25010 | Verified in v2 research run. |
| AWS Well-Architected Framework | https://docs.aws.amazon.com/wellarchitected/latest/framework/welcome.html | Verified in prior research run. |
| Google SRE SLO chapter | https://sre.google/sre-book/service-level-objectives/ | Verified in v2 research run. |
| NIST SP 800-53 Rev. 5 | https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final | Verified in v2 research run. |
| NIST SP 800-160 Vol. 1 Rev. 1 | https://csrc.nist.gov/pubs/sp/800/160/v1/r1/final | Verified in v2 research run. |
| CISA Secure by Design | https://www.cisa.gov/securebydesign | Seed source provided by project lead; not independently verified due 403. |
| OWASP ASVS | https://owasp.org/www-project-application-security-verification-standard/ | Verified in v2 research run. |
| OWASP Top 10 | https://owasp.org/www-project-top-ten/ | Verified in v2 research run. |
| Amazon Working Backwards | https://www.aboutamazon.com/news/workplace/an-insider-look-at-amazons-culture-and-processes | Verified in prior research run. |
| AWS Start with why | https://docs.aws.amazon.com/prescriptive-guidance/latest/strategy-product-development/start-with-why.html | Verified in prior research run. |
