---
title: Current zone change-set and provider-fence QA
status: current-source evidence
source_sha: 2494f19711d9ba4231a9f44ffeac03a80e65f436
scope: PostgreSQL zone change-set concurrency, provider mutation fences, and delivery ledgers
---

# Current zone change-set and provider-fence QA

## Result

`make lab-zone-change-set-qa` passed against a fresh PostgreSQL container.
Migrations `031` through `037` were populated, including the legacy migration
033 repair path. The QA proved one-winner/one-stale change-set concurrency,
provider-fence ambiguity quarantine, exact-success read-only replay,
exact-readback single-winner reconciliation release, monotonic node-bound
delivery fences with stale-commit rejection, stale metadata precondition
rejection, append-only change/provider/reconciliation ledgers, redacted audit,
and zero-resource cleanup.

## Evidence

Evidence:

- `scripts/dev/lab-zone-change-set-qa.sh` creates an isolated internal Docker
  network and fresh PostgreSQL database, runs the current Manager contract
  tests, and removes the container/network/temp files on exit.
- `services/manager-api/internal/store/zone_change_set_postgres.go` and
  `services/manager-api/internal/api/zone_change_set.go` implement the
  generation/hash compare-and-swap and append-only change-set evidence.
- `services/manager-api/internal/store/zone_provider_mutation_postgres.go`
  and `services/manager-api/internal/api/provider_mutation_reconciliation.go`
  implement the provider-fence state machine, exact replay, and read-back
  reconciliation release.
- `services/manager-api/internal/store/node_zone_delivery_fence_postgres.go`
  and migration `037_node_zone_delivery_fences.sql` enforce the node-bound
  monotonic delivery fence and stale-commit rejection.
- The command ended with `migration=031-to-037-populated-and-legacy-033-repair`,
  `change-set-concurrency=one-winner-one-stale`,
  `provider-fence=one-winner-and-ambiguous-quarantine`,
  `provider-idempotency=exact-success-read-only-replay`,
  `provider-reconciliation=exact-readback-single-winner-idempotent-release`,
  `zone-delivery-fence=monotonic-node-bound-and-stale-commit-rejected`,
  `metadata-precondition=stale-rejected`, append-only ledgers, redacted audit,
  and `cleanup=zero-resources`.

## Scope limits

This proves Manager/PostgreSQL and signed-delivery-foundation behavior only. It
does not prove the Agent is the sole PowerDNS writer, PowerDNS-enforced
renewable writer leasing, independent DNS observation, forward recovery,
database failover/PITR, production UAT, clean-target `HDNS-T0398`, release, or
GA acceptance.
