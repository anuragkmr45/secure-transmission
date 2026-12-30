# Requirements Documentation Research

Purpose: define a production-grade documentation approach before authoring the formal HexDNS Airgap BRD, PRD, and TRD.

Product context: HexDNS Airgap `v0.22.0-rc3` is an on-prem / air-gapped DNS management platform that is internal UAT/demo ready and not production GA.

## 1. What Is A BRD?

A Business Requirements Document (BRD) explains why a business initiative exists and what business outcomes it must achieve. For HexDNS, the BRD should answer:

- Why an enterprise needs an on-prem / air-gapped DNS control plane.
- Which business risks the product reduces: unsafe manual DNS changes, weak auditability, lack of air-gap deployment proof, poor operational evidence, and production DNS change risk.
- Which stakeholders are affected: platform, DNS, security, compliance, application teams, release/installer owners, and support.
- What success means in business terms: safer DNS change control, auditable operations, UAT completion, production readiness criteria, and customer deployment confidence.

Research basis:

- Atlassian BRD guidance describes a BRD as an official report for capturing essential project needs and expectations, including objectives, scope, functional and non-functional requirements, stakeholders, constraints, and assumptions.
- IIBA separates business requirements from stakeholder, solution, and transition requirements; business requirements are goals, objectives, and outcomes explaining why a change is initiated.

## 2. What Is A PRD?

A Product Requirements Document (PRD) explains what the product should do for users and how users should experience it. It turns business need into product behavior.

For HexDNS, the PRD should cover:

- Personas and user journeys.
- DNS zone/record management behavior.
- Workflow approval and rollback behavior.
- Admin Console pages.
- Role-based access expectations.
- UAT scope and production limitations.
- Functional capability priorities.
- Acceptance criteria tied to tests, smokes, and UAT evidence.

Research basis:

- Atlassian PRD guidance emphasizes shared understanding, customer needs, product behavior, and flexible alignment for agile teams.
- Amazon Working Backwards emphasizes starting from customer experience, defining the desired outcome, and working back to what must be built.

## 3. What Is A TRD?

A Technical Requirements Document (TRD) explains how the product will satisfy product requirements through architecture, interfaces, constraints, data flows, operational design, security controls, and non-functional requirements.

For HexDNS, the TRD should cover:

- Manager API, Admin Console, PostgreSQL, PowerDNS, Unbound, dnsdist, and node agent architecture.
- API contracts and OpenAPI traceability.
- HA topology and TSIG-secured transfer model.
- Backup, restore, support, and offline bundle mechanics.
- Security, RBAC, audit integrity, identity foundations, secret custody, and compliance controls.
- Operational requirements: install, upgrade, rollback, observability, diagnostics, service reload, and health-gated apply.
- Non-functional requirements: air-gap operation, reliability, recoverability, security, performance, scalability, supportability, and maintainability.

Research basis:

- Atlassian software design guidance describes technical design as the bridge between what software should do and how it will be built, including architecture, data design, interfaces, component design, assumptions, and glossary.
- ISO/IEC/IEEE 29148 is the requirements engineering standard for requirements-related life cycle activities, information items, and requirement content.
- AWS Well-Architected provides a quality lens for technical and operational requirements: operational excellence, security, reliability, performance efficiency, cost optimization, and sustainability. For HexDNS, the most relevant pillars are operational excellence, security, reliability, and performance efficiency; cost and sustainability can be lower priority but should not be ignored.

## 4. Difference Between BRD, PRD, TRD, SRS, FRS, ADR, And Runbook

| Document | Main question answered | Primary audience | HexDNS usage |
|---|---|---|---|
| BRD | Why should the initiative exist and what business outcomes matter? | Business sponsors, product owner, compliance, leadership | Define business value, enterprise risks, market/use-case fit, UAT/GA business gates. |
| PRD | What should the product do for users? | Product, design, engineering, QA, UAT users | Define user journeys, product capabilities, roles, page behavior, acceptance criteria. |
| TRD | How should the system be built and operated? | Engineering, architecture, SRE, security, QA | Define architecture, APIs, data, security, operations, NFRs, tests, migration constraints. |
| SRS | What software requirements must be satisfied? | Engineering, QA, regulated delivery teams | May be folded into PRD/TRD or created later for formal procurement/regulatory traceability. |
| FRS | What functional behavior must exist? | Product, QA, engineering | Can be a PRD section or separate annex if detailed field-by-field behavior is needed. |
| ADR | Why was a technical decision made? | Engineering, architecture, future maintainers | Existing ADRs should support the TRD and be linked from requirements. |
| Runbook | How does an operator perform or recover an operation? | Operations, SRE, support | Existing operations docs support TRD operations and production readiness requirements. |

## 5. How Requirements Documents Are Used In Enterprise Software

Enterprise infrastructure teams use requirements documents to:

- Align product, engineering, security, operations, compliance, and support.
- Prevent mismatched expectations between UAT, pilot, and production GA.
- Create traceability from business objectives to implemented tests.
- Define approval gates and sign-off owners.
- Support procurement, security review, compliance review, and operational handover.
- Reduce scope ambiguity for high-risk capabilities such as DNS change execution, key custody, restore, identity, and HA failover.

For HexDNS, this is especially important because DNS changes can break internal services, and air-gapped infrastructure requires strong installation, recovery, and evidence trails.

## 6. What Good Requirements Look Like

Good requirements should be:

| Quality | Meaning | HexDNS example |
|---|---|---|
| Clear | Easy to understand by intended readers. | "The system shall refuse external recursion in the default lab DNS path." |
| Atomic | One requirement states one thing. | Separate "create backup" from "verify backup." |
| Testable | A test, smoke, UAT step, or inspection can prove it. | `make lab-dns-smoke` proves `repo.corp.internal.` resolves. |
| Traceable | Linked to business need, product behavior, technical implementation, and test evidence. | Business objective -> DNS workflow -> Manager API -> Playwright E2E -> UAT evidence. |
| Feasible | Technically and operationally realistic. | Production HA orchestration must not be claimed until implementation exists. |
| Unambiguous | Avoids vague terms such as "fast," "secure," or "easy" without measurable definition. | Use "API login must complete within X seconds in lab UAT" if performance is required. |
| Prioritized | Shows what is MVP, UAT, GA, or future. | DNS CRUD is UAT-ready; LDAP/OIDC runtime is future/production gap. |
| Linked to acceptance criteria | Defines how the requirement is accepted. | "Accepted when `make lab-e2e-full-contract` passes and no raw secrets are rendered." |

## 7. How Large Product Teams Structure Requirement Docs

Large teams usually separate concerns:

- BRD for business case, stakeholder expectations, constraints, and success metrics.
- PRD for user/persona behavior, workflows, product scope, UX expectations, and acceptance criteria.
- TRD for architecture, APIs, data model, security, operational requirements, NFRs, and implementation constraints.
- ADRs for decisions that should not be buried inside a long TRD.
- Runbooks for operational procedures.

This separation is important for HexDNS because different reviewers own different decisions:

- Business/Product: market fit, UAT scope, GA scope, customer personas.
- Engineering: architecture, APIs, migration, agent behavior, DNS engine integration.
- Security: auth, RBAC, identity, audit, secret custody, backup encryption.
- Operations/SRE: install, upgrade, reload, restore, support, observability, HA.
- Compliance/Legal: audit evidence, SBOM/license obligations, customer readiness.

## 8. How Amazon Working Backwards Influences Product Discovery

Working Backwards starts from the desired customer experience and works back to scope, features, and technical choices.

For HexDNS, this means the PRD should not start with "we have PowerDNS, Unbound, dnsdist." It should start with:

- A platform team needs to safely operate internal DNS in an air-gapped environment.
- App Owners need a safe way to request names like `registry.corp.internal.`
- DNS Admins need review, approval, risk, and rollback before changes.
- Auditors need evidence that DNS changes and support bundles are safe.
- Infrastructure teams need install, backup, restore, and HA evidence before production.

Then the TRD explains why the architecture uses Manager API, PostgreSQL, PowerDNS, Unbound, dnsdist, agents, and offline bundles.

## 9. How AWS Well-Architected Influences Technical And Operational Requirements

AWS Well-Architected is cloud-oriented, but its quality pillars translate well to an on-prem / air-gapped infrastructure product:

| Pillar | HexDNS requirement impact |
|---|---|
| Operational excellence | Require runbooks, diagnostics, acceptance checks, deployment gates, support bundles, and controlled rollback. |
| Security | Require RBAC, audit integrity, secret redaction, key custody, secure identity, encryption policies, and no raw secrets in UI/logs/support. |
| Reliability | Require HA topology, failover proof, health-gated apply, backup/restore, replication SLOs, and last-known-good rollback. |
| Performance efficiency | Require DNS latency/load targets, scale tests, browser performance, and datastore capacity criteria before GA. |
| Cost optimization | For on-prem, require reasonable resource sizing and minimal dependency footprint. |
| Sustainability | For on-prem, require operational simplicity and avoid unnecessary services when possible. |

## 10. How IIBA Requirement Classes Map To BRD/PRD/TRD

| IIBA class | Meaning | HexDNS document placement |
|---|---|---|
| Business requirements | Goals, outcomes, and why the change exists. | BRD |
| Stakeholder requirements | Needs of Platform Admin, DNS Admin, Auditor, App Owner, SRE, Security, Legal. | BRD and PRD |
| Solution requirements | Functional and non-functional capabilities of the solution. | PRD and TRD |
| Transition requirements | Temporary capabilities needed to move from current to future state. | BRD, TRD, deployment/runbook annex |

For HexDNS, transition requirements are critical because production readiness depends on installation, migration, key custody, restore, upgrade, and operational handover, not only feature behavior.

## 11. How IEEE 29148 Influences Requirement Quality

ISO/IEC/IEEE 29148 should influence HexDNS by requiring disciplined requirements engineering:

- Define requirement attributes such as ID, owner, rationale, priority, status, verification method, and trace links.
- Keep requirements clear, necessary, feasible, verifiable, and traceable.
- Manage lifecycle changes from UAT to production GA.
- Treat non-functional and operational requirements as first-class, not afterthoughts.

HexDNS final BRD/PRD/TRD should therefore include requirement IDs, statuses, acceptance criteria, verification methods, and traceability.

## 12. Source List

The following sources were opened and verified during this preparation run:

| Source | URL | How it was used |
|---|---|---|
| Atlassian PRD guidance | https://www.atlassian.com/agile/product-management/requirements | PRD purpose, agile/shared understanding, product requirements structure. |
| Atlassian BRD guidance | https://www.atlassian.com/software/confluence/resources/guides/how-to/business-requirements | BRD purpose, objectives, scope, requirements, stakeholders, constraints. |
| IIBA Business Analysis Standard | https://www.iiba.org/knowledgehub/the-business-analysis-standard/4-implementing-business-analysis/4-4-understanding-requirements-and-designs/ | Requirement classes: business, stakeholder, solution, transition. |
| ISO/IEC/IEEE 29148 | https://standards.ieee.org/standard/29148-2018.html | Requirements engineering process and requirement content discipline. |
| AWS Well-Architected Framework | https://docs.aws.amazon.com/wellarchitected/latest/framework/welcome.html | Architecture review qualities: operational excellence, security, reliability, efficiency. |
| Amazon Working Backwards | https://www.aboutamazon.com/news/workplace/an-insider-look-at-amazons-culture-and-processes | Customer-experience-first product discovery and PR/FAQ concept. |
| AWS Prescriptive Guidance: Start with why | https://docs.aws.amazon.com/prescriptive-guidance/latest/strategy-product-development/start-with-why.html | Product vision, business value, personas, journey maps, PR/FAQ. |
| Atlassian software design document guidance | https://www.atlassian.com/work-management/knowledge-sharing/documentation/software-design-document | Technical design structure and bridge from what to how. |

