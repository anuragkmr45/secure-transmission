# HexDNS Airgap Product Documentation Pack

This pack contains detailed product, technical, UI, deployment, and implementation planning documents for a branded on-premises / air-gapped DNS management platform built on proven open-source DNS engines.

**Working product name:** HexDNS Airgap
**Important:** The name is a working placeholder only. Complete trademark, domain, and legal clearance before public usage.

## File map

| File | Purpose |
|---|---|
| `docs/product/00_MASTER_INDEX.md` | Executive overview, recommended decisions, document map |
| `docs/product/01_PRD_BRD.md` | Product Requirements Document + Business Requirements Document |
| `docs/technical/02_TRD_Technical_Requirements.md` | Technical Requirements Document, architecture, security, data model, API, NFRs |
| `docs/frontend/03_UI_UX_Requirements_and_Design_System.md` | UI inspiration, design tokens, screens, flows, components, UX requirements |
| `docs/product/04_Phase_Wise_End_to_End_Development_Plan.md` | Phase-wise delivery plan from discovery to GA and future releases |
| `docs/frontend/05_Lovable_Prompts.md` | Token-efficient but context-rich Lovable prompts for frontend generation |
| `docs/operations/06_Deployment_Runbook_and_Production_Checklists.md` | Air-gapped deployment runbook, operations, hardening, upgrades, DR |
| `docs/product/07_Backlog_User_Stories_and_Acceptance_Criteria.md` | Detailed product backlog, user stories, acceptance criteria, test matrix |
| `docs/legal/08_Open_Source_Evaluation_and_Licensing_Notes.md` | Open-source component evaluation, licensing notes, productization constraints |
| `docs/frontend/design_tokens.json` | Machine-readable design tokens extracted from the supplied palette |
| `assets/palette.svg` | Visual preview of the supplied palette |
| `docs/product/CONSOLIDATED_Airgap_DNS_Product_Pack.md` | One-file combined version of all markdown docs |

## Recommended MVP architecture

```text
HexDNS Manager UI/API
  -> PostgreSQL control-plane DB
  -> HexDNS Node Agent over mTLS
  -> PowerDNS Authoritative + PostgreSQL backend
  -> Unbound recursive/caching resolver
  -> dnsdist DNS edge, load balancing, ACL, metrics, and future DoT/DoH/DoQ
```

## Recommended delivery model

- Build your product around open-source DNS engines rather than rewriting DNS protocol logic in v1.
- Keep DNS engine attribution, license notices, SBOMs, and source-offer obligations clean from day one.
- Use the branded value layer: installer, UI, API, RBAC, audit, workflow, monitoring, backup, offline upgrades, and air-gap operations.
