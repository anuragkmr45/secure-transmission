---
title: HexDNS Manager desired-state delivery ledger implementation
status: bounded-candidate
scope: HDNS-B0011 partial Manager-issued delivery history and result-binding correction at source baseline dd8d64790f7b958670e44a11031c146f7dda704d
owner_role: Tech Lead
last_reviewed_sha: 26c8edfc972a6683902f4504307d466063f89185
last_reviewed_date: 2026-07-15
supersedes: []
related_requirements: [BRD-MAT-004, PRD-MAT-004, FRD-MAT-004, NFR-MAT-004, TRD-MAT-004, GA-MAT-004]
related_adrs: [ADR-0023, ADR-0024, ADR-0027]
---

# Manager Desired-State Delivery Ledger Implementation

## Outcome

Migration 027 adds `node_desired_state_deliveries`, an append-only Manager PostgreSQL ledger for newly issued desired-state envelopes. Replacing a node's latest `node_desired_states` projection now inserts the complete issued envelope into the ledger and appends its audit event in the same transaction. A unique `(node_id, delivery_id)` constraint prevents identity reuse for one node, and database triggers reject update or deletion of retained rows.

An Agent apply result with `deliveryId` must now match an envelope issued to the authenticated node and must report that envelope's `configVersion`. An unknown or cross-node identity returns `409 AGENT_CONFIG_APPLY_DELIVERY_UNKNOWN`; a config mismatch returns `409 AGENT_CONFIG_APPLY_DELIVERY_MISMATCH`; and reuse with changed terminal content retains `409 AGENT_CONFIG_APPLY_RESULT_CONFLICT`. These rejected reports do not create an apply record or update node state. They append `node.config_apply_result.denied` audit evidence containing a fixed error classification without retaining the supplied delivery identity.

Exact replay of an already accepted identified result still returns the original apply record without a second success audit or node-state update. Reports from legacy Agents that omit `deliveryId` remain accepted but are unbound and non-idempotent for compatibility.

## Expansion and transaction boundary

The migration backfills the one latest pre-027 desired-state envelope that remains provable in `node_desired_states`. Desired-state envelopes overwritten before migration cannot be reconstructed and are not claimed as retained history.

For new writes, latest-state replacement, immutable delivery insertion, and audit append share one PostgreSQL transaction. PostgreSQL rollback therefore removes all three effects together. This boundary does not include Agent receipt, Agent disk state, PowerDNS mutation, service reload, or DNS observation.

## Expected-red and focused verification

- The new API regression first received HTTP 200 for an identity never issued by Manager; after correction it receives the dedicated 409 and leaves apply/node state unchanged.
- The migration suite first failed because migration 027 and its append-only table/guards were absent.
- Focused tests prove unknown, cross-node and config-mismatched rejection; redacted denial audits; preservation of a historical delivery after latest-state replacement; exact replay; and changed-replay conflict.
- The complete Manager suite and `go vet` for Manager and Agent pass.
- OpenAPI parity remains 182/182, repository validators remain 120/120, and the secret scan passes.

## PostgreSQL and signed-Agent evidence

The service-health lab applies all migrations and separately constructs a pre-027 database before applying migration 027. It proves:

- one latest pre-027 envelope is backfilled with its config version and serialized desired state;
- update and delete attempts are rejected by the append-only triggers;
- two newly issued envelopes remain after the latest projection is replaced;
- an unissued identity and issued/config-mismatched result both fail closed;
- exact replay of the earlier signed Agent result succeeds after replacement;
- changed replay fails conflict;
- one identified apply row remains; and
- three classified denial audits persist without relying on an Agent-supplied identity for authorization.

The disposable lab resources were removed after both the normal and upgrade runs.

## Exact committed-source aggregate

Exact source `26c8edfc972a6683902f4504307d466063f89185`, which contains implementation commit `d19a1d0`, passed `make frontend-quality-image` and `make frontend-quality-all` as run `t0395-26c8edfc-33263`:

- all 27 migrations on a fresh PostgreSQL volume;
- Manager image `sha256:589200637d9b39caff9330dd6b7ddec60e0060e555bf0335ac8548d04c036858`;
- quality image `sha256:b7a40d0247d0f99907a3c593f5882ab91360951abcfa1d937256644f92118786`;
- client and SSR builds plus lint across 181 files with zero errors and 16 warnings;
- 142/142 browser contracts with zero skipped, flaky, or unexpected results;
- explicit bearer-free BFF and Keycloak secure-session-cookie contracts;
- unchanged source fingerprint `b77df80102cfddc12e1375280cf85531a0dd28c9126798ce25c6de918fde562c`; and
- zero project or runner containers, networks, or volumes after cleanup.

The retained mode-`0600` record is `.hexdns-airgap-work/frontend-quality-evidence/t0395-26c8edfc-33263.json`, SHA-256 `b0a26c367e61f43fab2db5e70a3c9eb60a472bd87a44f8ab6b31579426cfdb61`.

## Security and recovery boundary

- Node authentication remains authoritative for the result endpoint. A delivery identity is correlation evidence, not a bearer capability or new permission.
- The lookup always includes the authenticated node ID, so another node's identity is indistinguishable from an unissued identity at the API boundary.
- Denial audits intentionally omit the raw Agent-supplied identity to avoid turning untrusted correlation input into sensitive log content.
- The stored desired-state JSON can contain operational configuration. Manager PostgreSQL access, backup, retention, encryption, and deletion policy therefore remain production security/operations requirements.
- Append-only database triggers provide mutation resistance inside the application database; they are not cryptographic immutability or an external WORM archive.
- Legacy identity-free reports bypass issuance binding. A production transition requires a version/capability cutover before that compatibility path can be denied.

## Remaining work and status

`HDNS-B0011` remains **In Progress**. This is Manager-side issuance history and result binding, not the target ADR-0023 delivery protocol. The following remain open:

- monotonic/per-zone Agent high-water state, zone/recovery epochs, fencing and stale/downgrade rejection;
- an asynchronous leased Manager-to-Agent task with bounded retry and dead-letter disposition;
- monotonic per-zone generation, highest-seen state, epochs, writer fencing, and stale/downgrade rejection;
- enforced desired/content hashes and expected-before checks;
- independent PowerDNS read-back, authoritative/client DNS observation, and drift classification;
- newer verified generation forward recovery; and
- common delivery semantics across direct apply, workflow, ACME DNS-01, and rollback.

Product, release, RC, and GA remain **NO-GO / UNVERIFIED**. T0398 remains separately deferred/Blocked pending suitable clean ARM64 hardware.

Later current-state note: the missing Agent receipt identified by this source-specific checkpoint was partially superseded by commit `da94092` and the Sprint 05 Agent inbox evidence. The remaining monotonic generation/fencing, pre-verification rejection, asynchronous task, repair/dead-letter and DNS-observation gaps still apply.

## Evidence

- `services/manager-api/migrations/027_node_desired_state_deliveries.sql:1-59`
- `services/manager-api/internal/store/node_postgres.go:369-393`
- `services/manager-api/internal/store/node_postgres.go:485-550`
- `services/manager-api/internal/store/node_postgres.go:659-700`
- `services/manager-api/internal/store/node_seed.go:292-360`
- `services/manager-api/internal/store/node_seed.go:447-480`
- `services/manager-api/internal/api/node.go:536-574`
- `services/manager-api/internal/api/agent_apply_result_idempotency_test.go:75-166`
- `services/manager-api/internal/migrate/migrations_test.go:13-154`
- `scripts/dev/lab-service-health-smoke.sh:58-86`
- `scripts/dev/lab-service-health-smoke.sh:165-169`
- `scripts/dev/lab-service-health-smoke.sh:309-395`
- `services/manager-api/openapi/openapi.yaml:754-807`

Classification: `PARTIAL`, `VERIFIED_CODE`, `VERIFIED_SCHEMA`, `VERIFIED_TEST`, `VERIFIED_LAB`, `UNVERIFIED_AGENT_INBOX`, `UNVERIFIED_FENCING`, `UNVERIFIED_DNS_PUBLICATION`, `PRODUCTION_GAP`.
