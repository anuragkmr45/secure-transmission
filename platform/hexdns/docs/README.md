# HexDNS Documentation

This directory is the starting point for HexDNS product, engineering, QA, operations, integration, and release documentation.

## Start Here

| Need | Start point |
|---|---|
| Current release readiness and remaining gates | [release/DEV_COMPLETE_STATUS.md](release/DEV_COMPLETE_STATUS.md) |
| QA and UAT handoff | [qa/QA_HANDOFF.md](qa/QA_HANDOFF.md) |
| Manager and HexShield API usage | [api/README.md](api/README.md) |
| Product requirements and planning context | [product/README.md](product/README.md) |
| Operator runbooks and production procedures | [operations/](operations/) |
| Architecture and ADRs | [architecture/](architecture/) and [adr/](adr/) |
| Integrations and external contracts | [integrations/](integrations/), including [Secure Transmission reconciliation snapshot](integrations/SECURE_TRANSMISSION_RECONCILIATION_SNAPSHOT.md) |
| Release candidate evidence and checklists | [release/](release/) |
| Active execution tracking | [planning/ACTIVE_EXECUTION_INDEX.md](planning/ACTIVE_EXECUTION_INDEX.md) |

## Directory Map

| Directory | Purpose |
|---|---|
| `api/` | API overview, OpenAPI pointers, Bruno client pointers, auth/idempotency/error-envelope notes. |
| `architecture/` | System architecture records and design references. |
| `adr/` | Architecture decision records. |
| `frontend/` | Admin Console design, API integration, and frontend QA documents. |
| `integrations/` | External service and HexShield integration contracts. |
| `legal/` | Licensing and compliance notes. |
| `operations/` | Deployment, recovery, rollback, token, and operator runbooks. |
| `planning/` | Execution state, trackers, sprint plans, and active execution index. |
| `product/` | PRD, backlog, MVP scope, and product pack. |
| `qa/` | QA handoff and UAT entry points. |
| `release/` | Release checklist, readiness reports, fixtures, and evidence. |
| `research/` | Source registers and research notes. |
| `technical/` | Technical requirements and lower-level implementation notes. |
| `archive/` | Reserved for superseded docs that must remain available but are no longer active entry points. |

## Current Readiness

The repository is dev-complete for Codex-owned implementation slices, but it is not classified as production-ready. External QA/UAT, production-only infrastructure validation, and sign-off gates remain. Use the release and QA handoff documents above for the current status rather than older standalone release notes.

## Maintenance Rules

- Prefer adding new active docs under the directory map above instead of creating root-level scratch files.
- Keep release evidence under `docs/release/evidence/` with stable, referenced paths.
- Move superseded docs to `docs/archive/` only when links and validators are updated in the same change.
- Do not store secrets, raw tokens, or unsanitized support bundles in docs.
