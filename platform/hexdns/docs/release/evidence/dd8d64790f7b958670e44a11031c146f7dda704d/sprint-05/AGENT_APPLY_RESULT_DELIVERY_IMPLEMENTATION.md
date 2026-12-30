---
title: HexDNS Agent apply-result delivery implementation
status: bounded-candidate
scope: HDNS-B0011 and HDNS-B0012 partial result-delivery correction at source baseline dd8d64790f7b958670e44a11031c146f7dda704d
owner_role: Tech Lead
last_reviewed_sha: 32007f50d1380160861bfc47a0f823bd0b1ede7f
last_reviewed_date: 2026-07-15
supersedes: []
related_requirements: [BRD-MAT-004, PRD-MAT-004, FRD-MAT-004, NFR-MAT-004, TRD-MAT-004, GA-MAT-004]
related_adrs: [ADR-0023, ADR-0024, ADR-0027]
---

# Agent Apply-Result Delivery Implementation

## Outcome

The Agent now persists a verified desired-state apply result in its mode-`0600` atomic state file before posting the result to Manager. The signed desired-state nonce becomes `deliveryId`. If the POST response is lost or Manager is temporarily unavailable, the next reconciliation sends the identical serialized result before fetching or applying newer desired state. A successful acknowledgement clears the pending result through the same temporary-file, file-sync, rename, and directory-sync state path.

Migration 026 adds nullable `node_config_applies.delivery_id` plus a partial unique index on `(node_id, delivery_id)`. Manager accepts exact retries by returning the first record without a second node update or audit event. Reusing a delivery identity with different terminal content returns `409 AGENT_CONFIG_APPLY_RESULT_CONFLICT`. Reports from older Agents without `deliveryId` remain accepted for compatibility but do not receive retry idempotency.

The interrupted-apply recovery path also reports a reconstructed `succeeded` result only after the active and last-known-good disk markers both match the verified desired version. It does not reactivate the services.

## Expected-red and implementation evidence

- The Agent test first observed one POST instead of two and no `deliveryId`; the result was discarded after the first `503` even though the configuration was not reapplied.
- The Manager test first received `400 INVALID_JSON` because strict decoding did not recognize `deliveryId`.
- Focused tests now prove one initial delivery plus one identical retry, no second activation, restart recovery reporting, one Manager record, one success audit, stable record identity for exact replay, and `409` for changed replay content.
- The full pinned Go 1.22 Manager and Agent suites pass, as do `go vet`, formatting, shell syntax, OpenAPI parity, documentation, tracker/traceability, 120 validator tests, Compose rendering, secret scan, and diff hygiene.
- `make lab-service-health-smoke` applied migration 026 and passed a real Agent/Manager/PostgreSQL flow. It promoted one signed desired version, replayed the stored result through node authentication, received the original record for the exact replay, received the dedicated `409` for a changed replay, and observed one row for the delivery identity.

## Exact committed-source aggregate

Exact source `32007f50d1380160861bfc47a0f823bd0b1ede7f` passed `make frontend-quality-image` and `make frontend-quality-all` as run `t0395-32007f50-19759`:

- all 26 migrations on a fresh PostgreSQL volume;
- Manager fixture image `sha256:70c4d012d7ae5a45f4e917049adee108c3bb446ab20dc32999762eacdad45832`;
- client and SSR builds plus lint across 181 files with zero errors and 16 warnings;
- 142/142 browser contracts with zero skipped, flaky, or unexpected results;
- bearer-free BFF browser and Keycloak secure-session-cookie contracts;
- unchanged source fingerprint `cf7a745b4a5e5a30e1dde3eca4992d19200430be16886d09b090199816f70e68`;
- zero project or runner containers, networks, or volumes after cleanup.

The retained mode-`0600` evidence file is `.hexdns-airgap-work/frontend-quality-evidence/t0395-32007f50-19759.json`, SHA-256 `7c07328f249aa9271fd74bfe9effb93fed44a838591e6aa7adecd1faf2506857`.

## Security and recovery boundary

- Node authentication still gates the result endpoint. The delivery identity prevents duplicate terminal effects for one node; it is not a new authorization grant.
- The Agent obtains `deliveryId` from a desired state it already verified. Manager bounds the value but does not retain historical desired envelopes or independently prove that every submitted ID was issued for that node.
- The persisted result can contain operational validation and probe detail. The state file is permission-restricted and atomically replaced, but it is not encrypted at rest.
- A malformed pending result or a mismatched replay blocks later reconciliation rather than overwriting the result. No operator repair command, dead-letter queue, retention policy, or alert acceptance exists yet.
- This is an outbound Agent result outbox and a narrow Manager deduplication ledger. It is not the target inbound Agent inbox: desired state is still latest-state polling without an immutable delivery task, monotonic generation, highest-seen record, zone epoch, fence, lease, stale-writer rejection, or independently observed serving-state convergence.

## Remaining work and status

`HDNS-B0011` and `HDNS-B0012` remain **In Progress**. Asynchronous leased Manager-to-Agent dispatch, complete signed inbound delivery history, generation/fencing, independent PowerDNS and DNS-client read-back, poison-result operations, alerting, newer-generation forward recovery, production Agent packaging, mandatory mTLS/signature policy, and common direct-apply/ACME/rollback delivery remain open.

Product, release, RC, and GA remain **NO-GO / UNVERIFIED**. T0398 remains separately deferred/Blocked pending its clean-target ARM64 qualification environment.

## Evidence

- `services/agent/cmd/hexdns-agent/main.go:349-706`
- `services/agent/cmd/hexdns-agent/main_test.go:194-305`
- `services/agent/internal/state/state.go:18-35`
- `services/manager-api/internal/api/node.go:536-563`
- `services/manager-api/internal/api/agent_apply_result_idempotency_test.go:16-92`
- `services/manager-api/internal/store/node_config_apply.go:10-55`
- `services/manager-api/internal/store/node_postgres.go:482-666`
- `services/manager-api/migrations/026_node_config_apply_delivery.sql:1-19`
- `scripts/dev/lab-service-health-smoke.sh:200-320`

Classification: `PARTIAL`, `VERIFIED_CODE`, `VERIFIED_TEST`, `VERIFIED_LAB`, `UNVERIFIED_INBOUND_DELIVERY`, `UNVERIFIED_DNS_PUBLICATION`, `PRODUCTION_GAP`.

Later current-state note: the lack of Manager-issued history described in this source-specific checkpoint was partially superseded by migration 027 at source `26c8edfc`; see `../sprint-04/MANAGER_DESIRED_STATE_DELIVERY_LEDGER_IMPLEMENTATION.md`. The missing Agent receipt was then partially superseded by commit `da94092` and `AGENT_DESIRED_STATE_INBOX_IMPLEMENTATION.md`. Monotonic/per-zone generation, epochs/fencing, pre-verification rejection retention, repair/dead-letter operations and DNS-observation limitations remain.
