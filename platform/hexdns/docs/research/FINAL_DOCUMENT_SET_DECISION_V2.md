# Final Document Set Decision v2

> **Research terminology notice.** `v2` refers to the second iteration of the documentation-structure decision. It does not define a HexDNS Version 2 product or branch. The current program is an in-place HexDNS Version 1 improvement.

Purpose: define the final enterprise-grade requirements document set for HexDNS Airgap before authoring final documents.

Current product state: HexDNS Airgap `v0.22.0-rc3` is internal UAT/demo ready and not production GA.

## 1. Final Recommended Documents

| Final file | Why it exists | Owner | Reviewers | Expected length | Update frequency |
|---|---|---|---|---:|---|
| `BRD_HexDNS_Airgap.md` | Defines business need, outcomes, stakeholders, transition needs, and GA business gates. | Product owner | Business sponsor, Security, Ops, Compliance, UAT lead | 25-40 pages | Major release or scope change |
| `PRD_HexDNS_Airgap.md` | Defines product behavior, personas, journeys, UX expectations, scope, and acceptance criteria. | Product owner | Design, Frontend, Backend, QA, DNS Admin, Platform Admin | 40-70 pages | Every feature/release planning cycle |
| `FRD_HexDNS_Airgap.md` | Defines exact functional behavior, fields, validation, states, APIs, RBAC, audit, idempotency, and errors. | Product + QA | Frontend, Backend, Security, DNS Admin | 80-150 pages | Every functional change |
| `NFR_HexDNS_Airgap.md` | Defines measurable quality requirements and SLO-style evidence. | Architecture/SRE | Security, QA, Ops, Product | 50-100 pages | Every release gate or target environment change |
| `TRD_HexDNS_Airgap.md` | Defines architecture and technical implementation requirements satisfying PRD/FRD/NFR. | Engineering lead | Architecture, Backend, Frontend, Agent, Security, SRE | 80-150 pages | Every technical baseline change |
| `PRODUCTION_GA_REQUIREMENTS_HexDNS_Airgap.md` | Defines hard go/no-go gates for production customer use. | Release owner | Product, Security, Ops, Legal, Support, Engineering | 40-80 pages | Every GA/pilot readiness review |
| `REQUIREMENTS_TRACEABILITY_MATRIX.md` | Links all requirements to implementation and evidence. | QA/Release | Product, Engineering, Security, UAT lead | 1 row per requirement | Continuous updates |

## 2. What Each Document Must Not Contain

| Document | Must not contain |
|---|---|
| BRD | Field-level API payloads, detailed architecture, implementation decisions. |
| PRD | Low-level database schema, code design, full performance test plan. |
| FRD | Business case narrative, architecture diagrams not needed for behavior, vague user stories without fields/errors. |
| NFR | Functional workflows, UI copy, implementation tasks without measurable targets. |
| TRD | Business-value prose as substitute for architecture, unapproved product scope, unverifiable NFR claims. |
| Production GA Requirements | UAT-only claims, aspirational features without pass/fail gates. |
| RTM | New requirements not present in source documents. |

## 3. Questions Answered By Each Document

| Document | Questions answered |
|---|---|
| BRD | Why build HexDNS? What business outcomes and risks matter? Who approves success? |
| PRD | What should users do? Which roles and journeys are in scope? What is UAT vs GA scope? |
| FRD | Exactly how should each function behave? What inputs, states, errors, APIs, UI, audit, RBAC, and tests apply? |
| NFR | What quality levels must the product meet? How are SLOs measured and accepted? |
| TRD | How is the system built and operated to satisfy requirements? |
| Production GA Requirements | What hard gates must pass before real customer production use? |
| RTM | Which evidence proves each requirement? What remains unproven? |

## 4. Document Dependency Graph

```text
BRD
  -> PRD
      -> FRD
      -> NFR
          -> TRD
              -> Production GA Requirements
                  -> Requirements Traceability Matrix
```

The RTM points back to every document and forward to implementation evidence, tests, UAT evidence, and production readiness proof.

## 5. Approval Sequence

1. Product owner approves BRD scope, personas, outcomes, and UAT/GA distinction.
2. Product/design/engineering/QA approve PRD journeys and acceptance criteria.
3. Product/QA/frontend/backend/security approve FRD field-level behavior.
4. Architecture/SRE/security approve NFR targets and evidence methods.
5. Engineering/security/SRE approve TRD architecture and technical approach.
6. Release/security/operations/legal/support approve Production GA gates.
7. QA/release owner validates the RTM before UAT sign-off and before any pilot/GA claim.

## 6. Versioning Scheme

Use document versions independent from product versions:

```text
Doc version: 0.1-draft
Product basis: v0.22.0-rc3
Target release: UAT / pilot / GA / future
Last reviewed: YYYY-MM-DD
Approval status: draft / in review / approved / superseded
```

When HexDNS product version changes, update the document "Product basis" and RTM evidence rows even if requirement text does not change.

## 7. Change-Control Process

| Change type | Required action |
|---|---|
| New business goal | Update BRD, PRD, RTM, and affected GA gates. |
| New user workflow | Update PRD, FRD, TRD, tests, RTM. |
| API field or behavior change | Update FRD, TRD, OpenAPI evidence, E2E coverage, RTM. |
| New NFR target | Update NFR, TRD design implications, monitoring/test plan, RTM. |
| Production readiness gate change | Update Production GA Requirements, NFR/TRD if technical, RTM. |
| UAT feedback | Add to RTM and update PRD/FRD/NFR/TRD depending impact. |

## 8. Current Recommendation

Approve this expanded document set before final authoring. HexDNS is complex enough that a combined BRD/PRD/TRD would blur critical boundaries, especially around production GA blockers and measurable operational requirements.
