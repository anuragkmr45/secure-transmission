---
title: Current zone change-set and provider-fence QA
status: current-source evidence
source_sha: 495617ce3457e8a6bb527051fa82992387777202
scope: PostgreSQL zone change-set concurrency, provider mutation fences, and delivery ledgers
owner_role: QA Engineer
last_reviewed_sha: 495617ce3457e8a6bb527051fa82992387777202
last_reviewed_date: 2026-07-20
supersedes: docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/ZONE_CHANGE_SET_QA_CURRENT_2494F19_EVIDENCE.md
related_requirements: HDNS-B0010;HDNS-B0011
related_adrs: ADR-0022;ADR-0023
---

# Current zone change-set and provider-fence QA

## Result

`make lab-zone-change-set-qa` passed at committed source
`495617ce3457e8a6bb527051fa82992387777202` against a fresh PostgreSQL
container. Migrations `031` through `037` were populated, including the
legacy migration-033 repair path.

## Evidence

Evidence:

- `scripts/dev/lab-zone-change-set-qa.sh` created an isolated internal Docker
  network and fresh PostgreSQL database, compiled the current Manager store
  contract binary before entering the isolated network, and removed the
  container/network/temp files on exit.
- `services/manager-api/internal/store/zone_change_set_postgres.go` and
  `services/manager-api/internal/api/zone_change_set.go` covered generation/hash
  compare-and-swap, stale-write rejection, and append-only change-set evidence.
- `services/manager-api/internal/store/zone_provider_mutation_postgres.go`
  and `services/manager-api/internal/api/provider_mutation_reconciliation.go`
  covered provider-fence ambiguity quarantine, exact-success read-only replay,
  and exact-readback reconciliation release.
- `services/manager-api/internal/store/node_zone_delivery_fence_postgres.go`
  and migration `037_node_zone_delivery_fences.sql` covered the monotonic,
  node-bound delivery fence and stale-commit rejection.
- The command reported: `change-set-concurrency=one-winner-one-stale`,
  `provider-fence=one-winner-and-ambiguous-quarantine`,
  `provider-idempotency=exact-success-read-only-replay`,
  `provider-reconciliation=exact-readback-single-winner-idempotent-release`,
  `zone-delivery-fence=monotonic-node-bound-and-stale-commit-rejected`,
  `metadata-precondition=stale-rejected`, append-only change/provider/
  reconciliation ledgers, redacted audit, and `cleanup=zero-resources`.

## Scope limits

This is Manager/PostgreSQL and signed-delivery-foundation evidence only. It
does not prove that the Agent is the sole PowerDNS writer, PowerDNS-enforced
renewable writer leasing, independent DNS observation, forward recovery,
database failover/PITR, production UAT, clean-target `HDNS-T0398`, release, or
GA acceptance. The harness emits a pass transcript rather than a retained JSON
artifact; the source and command are recorded here for reproducibility.
