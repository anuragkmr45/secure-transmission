---
title: Transactional Outbox, Agent Inbox and Delivery Semantics
status: proposed
scope: HexDNS Version 1 durable deployment delivery
owner_role: Principal Architect and Tech Lead
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-16
supersedes: [ADR-0004 synchronous execution clauses, ADR-0005 sequential partial-success clauses]
related_requirements: [BRD-MAT-004, PRD-MAT-004, FRD-MAT-004, NFR-MAT-004, TRD-MAT-004, GA-MAT-004]
related_adrs: [ADR-0022, ADR-0024, ADR-0025]
---

# ADR 0023: Transactional Outbox, Agent Inbox and Delivery Semantics

## Status

Proposed. Cross-role content review completed on 2026-07-12; human decision acceptance and implementation evidence remain pending.

## Context

Manager PostgreSQL and PowerDNS cannot share a transaction. B0015 adds a narrow Manager-local `workflow_schedule_jobs` ledger with claims, retry, per-zone order and dead-letter/reconciliation state for scheduled workflow dispatch. B0011 adds a workflow-only provider-dispatch outbox: approved payload, Manager desired projection and execution/audit ledgers commit before synchronous provider mutation; uncertain post-dispatch results become ambiguous and startup recovery does not replay them. Migration 025 retains one bounded dispatch attempt from `dispatching` to its success, known-failure, or ambiguous terminal result and prohibits two active attempts for one outbox. Migration 026 adds an outbound Agent terminal-result retry identity, and migration 027 retains every newly issued Manager desired-state envelope append-only so a non-legacy result is bound to the authenticated node and issued config version even after the latest projection is replaced. The migration can backfill only the one pre-027 latest envelope still provable. Commit `da94092` adds the first bounded Agent-local inbox implementation: verified delivery receipt precedes local render/mutation, identity is bound to config version and canonical content hash, state transitions and terminal result/acknowledgement survive restart, exact replay is idempotent, and unresolved work blocks later delivery. Migration 028 and commit `304b7ec` add a monotonic per-node issuance generation, signed-envelope binding, stale latest-projection rejection and an Agent node-wide highest-seen generation persisted with receipt. Older/reused generations fail before local mutation and exact historical terminal replay is a no-op.

Migration 029 and commit `fe8ea40` now add a durable asynchronous task for each issued envelope. The Agent claims the oldest eligible per-node generation through `POST /api/v1/agent/desired-state/claim`; an active or retrying older task blocks newer work. A claim starts with a five-minute lease, only its SHA-256 token hash is retained by Manager, and the raw token must accompany the terminal result. Expired work enters deterministic exponential backoff, a new claim invalidates a late worker's old token, and a fifth expired attempt moves the poison task to `dead_letter` so the next generation can proceed. Claim and terminal-result transitions are transactional with their audit or apply-result state, and transport metadata is excluded from the signed desired-state JSON. Migration 030 and commit `a1762f7` add authorized sanitized inventory plus audited retry/supersede of a current dead letter. Commit `7a6a469` adds node-authenticated exact task/token renewal. Commit `ff01a66` makes both claim and renewal responses include Manager `serverTime` with the absolute expiry; the Agent derives a conservative local monotonic deadline from that Manager-authored window and request start, renews near half-life, retries within the current lease and cancels work on actual loss without comparing host wall clocks. Commits `9fc3efd` and `6b47480` purge the raw claim from acknowledged Agent inbox evidence and default-deny the legacy unleased GET plus identity-free/tokenless results. Commit `0c95da6` permanently removes the compatibility switch: the authenticated GET is now only an audited no-store `410` tombstone, and every terminal result requires an issued delivery identity plus active claim token. Commit `0c7a428` adds bounded Agent capacity recovery: only Manager-acknowledged terminal entries may be compacted at the 1,024-entry limit, while a cumulative count, chained SHA-256 summary and timestamp are retained before the new receipt is persisted. Commit `42353d0` adds a process-local Manager lease-clock guard: wall movement differing from monotonic elapsed time by more than five seconds latches claim/renewal unsafe, returns audited no-store `503` before delivery mutation, fails readiness and raises metric/alert evidence.

The implementation remains node-wide and finite, allows allocator gaps, and has no rollback-resistant local counter or monotonic **per-zone** generation/epoch/fencing token. Renewal is transport ownership rather than PowerDNS writer fencing and cannot prove non-activation after a partition. Inter-host wall-clock skew is removed from the Agent deadline calculation, and abrupt Manager process-local jumps now fail closed on the next claim/renewal. Commit `bf3f717` proves one live PostgreSQL claim survives a scoped Manager-process restart against the same healthy primary, is not stealable, and renews with the original token. The in-memory clock baseline/latch still resets on restart, and this proof does not establish correct UTC, trusted-source health, continuous sampling, multi-Manager consistency or database failover. A full inbox consisting of acknowledged terminal history now recovers automatically, but corrupt state, unresolved work, unacknowledged results and ambiguous activation still have no repair flow. Dead letters can be listed, retried or superseded, but the operator flow cannot prove whether an earlier Agent activated. Provider reconciliation through independent read-back and a newer verified generation is also absent. Direct apply, ACME DNS-01 and rollback remain competing paths outside the governed delivery protocol. The broader ADR therefore remains proposed.

## Decision

- The Manager transaction atomically commits approved desired state, workflow/audit transition, deployment ledger and outbox row.
- Delivery is at-least-once; exactly-once delivery is not claimed.
- Every task has stable idempotency identity, zone sequence, expected-before hash, desired hash, attempt limit and availability time.
- Dispatch claims are leased and retried with exponential backoff and jitter.
- The Agent durably inserts/claims inbox identity before mutation and returns recorded results for duplicate completed work.
- Per-zone ordering prevents a newer task from being overtaken by an older one.
- Poison work moves to a durable dead-letter state with sanitized evidence and explicit operator disposition.

## Consequences

Task state becomes operational data requiring metrics, retention and backup. Idempotency is end-to-end behavior, not only an HTTP header.

## Migration and recovery

Introduce schema and dispatcher disabled, then observe/shadow delivery, restart tests and canary. Pending tasks survive Manager/Agent restart. Upgrade Manager before Agent because a new Agent intentionally fails closed when an older Manager omits `serverTime`. Recovery of ambiguous provider success uses read-back and reconciliation before retry.

## Verification required

- Duplicate and out-of-order delivery.
- Claim expiry and late worker.
- Manager restart with pending work; one live claim now has bounded same-primary process-restart acceptance, while multi-Manager/database failover and interrupted-migration cases remain required.
- Agent restart before/after mutation.
- Poison-task dead letter and controlled replay.

Current bounded coverage exercises ordering, active-lease exclusion, Manager-authored lease-window validation, deliberately skewed Agent wall clocks, conservative monotonic deadlines, renewal, expiry/reclaim, stale-token rejection, exact terminal replay, poison-task dead letter, authorized retry/supersede, default legacy-transport denial, acknowledged-token purging, two cycles of acknowledged-terminal capacity compaction, Manager forward/backward jump denial with unchanged delivery state, readiness, metric, alert and audit checks, and one live-claim Manager restart with exact PostgreSQL tuple retention, competing-claim exclusion and original-token renewal. Trusted-source correctness, restart-persistent/multi-Manager time safety, database failover, per-zone ordering/fencing, corrupt/unresolved/ambiguous Agent-inbox repair and independent serving-state reconciliation are not implemented.
