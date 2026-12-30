---
title: HexDNS V1 Document Supersession Map
status: active
scope: Canonical and historical HexDNS documentation
owner_role: Technical Writer
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-13
supersedes: []
related_requirements: []
related_adrs: []
---

# Document Supersession Map

Historical files are preserved. A superseded document remains useful for history but is not normative when it disagrees with its replacement or active code/configuration.

## Canonical current reading order

1. `docs/architecture/AS_BUILT_HEXDNS_V1.md` for verified current behavior and evidence.
2. `docs/architecture/TARGET_HEXDNS_V1.md`, `DNS_STATE_AND_LIFECYCLE.md`, and `SECURITY_AND_TRUST_BOUNDARIES.md` for the proposed V1 target and invariants.
3. `docs/adr/0020-v1-control-plane-intent-agent-only-normal-writer.md` through `docs/adr/0031-trusted-time-dnssec-key-custody.md` for individual proposed decisions; these are not implemented merely because they exist.
4. `docs/architecture/VERSION_IDENTITY_AND_PROPAGATION.md` for the root release-identity contract, current deviations, propagation rules, and proof ownership.
5. `docs/architecture/MIGRATION_AND_CUTOVER_PLAN.md` and `docs/operations/RECOVERY_AND_FORWARD_ROLLBACK.md` for sequencing and failure safety.
6. The canonical BRD/PRD/FRD/NFR/TRD/GA documents and `docs/product/REQUIREMENTS_TRACEABILITY_MATRIX.md` for normative requirements and acceptance mapping.
7. `docs/planning/HEXDNS_DELIVERY_TRACKER.csv`, `HEXDNS_SPRINT_PLAN.md`, and `CODEX_EXECUTION_STATE.yaml` for delivery status, blockers, and current evidence.
8. `docs/quality/TEST_STRATEGY.md` and `QA_REGRESSION_UAT_PLAN.md` for proof requirements.

| Historical or supporting document | Canonical replacement/use | Status |
|---|---|---|
| `docs/product/01_PRD_BRD.md` | `BRD_HexDNS_Airgap.md` and `PRD_HexDNS_Airgap.md` | Superseded for normative requirements |
| `docs/technical/02_TRD_Technical_Requirements.md` | `docs/technical/TRD_HexDNS_Airgap.md` | Superseded for normative technical requirements |
| `docs/product/CONSOLIDATED_Airgap_DNS_Product_Pack.md` | Split formal BRD/PRD/FRD/NFR/TRD/GA/RTM set | Historical compilation |
| `docs/product/00_MASTER_INDEX.md` | Formal set plus this map | Historical product blueprint |
| `docs/research/*V2*.md` | Research input only | Not a HexDNS product-version decision |
| `docs/release/GOAL_MODE_*.md` | Current-SHA canonical docs and execution state | Point-in-time historical evidence |
| `docs/frontend/*REPORT*.md` and certifications | Current code, current tests and current execution evidence | Point-in-time historical evidence |
| `docs/IMPLEMENTATION_TASKS.md` | `docs/planning/HEXDNS_DELIVERY_TRACKER.csv`; all 205 legacy entries are preserved through `LEG-IT-*` mappings | Read-only legacy source; superseded for status/readiness |
| `kt/Shared_Integration_Contract/*` | Narrow integration contract only | SecureCommKit implementation is out of scope |
| Generated `.hexdns-*` bundles/reports | Source files and current release evidence | Generated; never normative source |

## Evidence precedence

1. Current executable source and active configuration.
2. Current database migrations and API contract, with mismatches explicitly recorded.
3. Current-SHA automated execution evidence.
4. Canonical requirements and accepted ADRs.
5. Historical reports, research and generated artifacts.
