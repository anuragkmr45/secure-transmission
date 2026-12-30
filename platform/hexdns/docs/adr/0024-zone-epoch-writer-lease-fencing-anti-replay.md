---
title: Zone Epoch, Writer Lease, Fencing, Recovery Epoch and Anti-Replay
status: proposed
scope: HexDNS Version 1 writer safety and anti-replay
owner_role: Security Engineer and Principal Architect
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-12
supersedes: [ADR-0007 signature-only anti-replay foundation]
related_requirements: [BRD-MAT-005, PRD-MAT-005, FRD-MAT-005, NFR-MAT-005, TRD-MAT-005, GA-MAT-005]
related_adrs: [ADR-0020, ADR-0021, ADR-0023, ADR-0026]
---

# ADR 0024: Zone Epoch, Writer Lease, Fencing, Recovery Epoch and Anti-Replay

## Status

Proposed. Cross-role content review completed on 2026-07-12; human decision acceptance and implementation evidence remain pending.

## Context

Current desired state carries a Manager-assigned positive per-node generation before optional signing. Migration 028 retains it in the latest projection and append-only issuance history, and the Agent persists a node-wide highest-seen generation with the inbox receipt before mutation. Older/reused generations fail closed and exact retained terminal replay is a no-op. Migration 029 adds a per-node transport task with an expiring claim and token-hash validation; reclaim invalidates a late worker and bounded expiry moves poison delivery to dead letter. That transport lease controls who may acknowledge one queued envelope. It is not a zone writer lease, is not presented to PowerDNS, and does not prevent a partitioned writer from mutating serving state. Config version remains arbitrary text, the high-water file is not rollback-resistant, and no **per-zone** generation, zone epoch, writer lease, fencing token or recovery epoch exists.

## Decision

- Every zone has a monotonic zone epoch and one lease holder.
- Each valid claim/mutation carries a monotonically increasing fencing token issued transactionally with the lease.
- Signed envelopes bind node, zone, generation, zone epoch, recovery epoch, fence, expiry and protocol/schema/canonicalizer versions.
- The Agent atomically persists highest-seen generation/epoch/fence per zone before reporting completion.
- Wrong-node, wrong-zone, replayed, downgraded, expired or stale-fence work is rejected before mutation.
- Restore or writer reassignment issues a newer recovery/zone epoch; counters never decrement.

## Enforcement consequence

A Manager-only check is insufficient during network partitions, and the PowerDNS HTTP API has no HexDNS fencing-token primitive. V1 therefore uses the following concrete enforcement chain:

1. The Manager PostgreSQL lease allocator serializes ownership per zone, increments the fencing token transactionally, and signs a lease containing node, zone, zone epoch, fence, `not_before`, `expires_at`, and maximum clock-skew allowance.
2. A local Agent writer process is the only principal that can reach the hidden-primary API. The API is exposed only over loopback or a private Unix-socket gateway; its credential is unavailable to the Manager, browser, ordinary containers, and remote Agents. The gateway/Agent holds an exclusive local state lock and rejects any envelope below its durable highest-seen epoch/fence/generation.
3. A write may start only while trusted time is healthy and the remaining lease exceeds the configured maximum PowerDNS request duration plus clock-skew margin. There is no expired-lease grace period. Manager cannot start a successor lease until the previous expiry plus that same quiescence margin, unless the platform supplies independently verified hard-fence evidence for the old node.
4. Writer reassignment increments the zone epoch and rotates or rebinds transfer/NOTIFY authorization so required secondaries accept the newly assigned primary only. A partitioned old primary may retain private local bytes, but cannot publish them into the serving-secondary quorum. When it rejoins, it is wiped/reseeded as a secondary before receiving authority again.
5. Same-node restart safety comes from the exclusive local lock and durable high-water state. Cross-node safety comes from non-overlapping signed leases plus transfer/network hard fencing. If either proof is unavailable, promotion and mutation fail closed.

This protects against stale but otherwise uncompromised HexDNS processes. A host-root or PowerDNS-database compromise is a separate incident boundary requiring platform isolation, credential rotation, observation, and forward recovery; fencing tokens do not claim to contain a fully compromised host.

## Migration and recovery

Expand protocol/schema, deploy capable Agents before enforcement, initialize epochs, observe rejection decisions, then enforce by canary. After cutover, enforcement is not disabled to recover; a newer authorized epoch/fence is issued.

## Verification required

- Replay, downgrade, wrong-node and wrong-zone rejection.
- Lease expiry with a late worker.
- Write-start quiescence margin and successor-lease non-overlap.
- Two-writer partition and stale-primary failover.
- Old-primary NOTIFY/transfer rejection after zone-epoch reassignment.
- Same-node concurrent-process lock and restart behavior.
- Restored Agent carrying old highest-seen state.
- Monotonic forward recovery.
