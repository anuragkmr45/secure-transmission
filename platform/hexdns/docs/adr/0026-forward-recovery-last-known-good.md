---
title: Forward Recovery and Last-Known-Good Semantics
status: proposed
scope: HexDNS Version 1 recovery behavior
owner_role: Principal Architect and Platform Engineer
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-12
supersedes: [ADR-0005 inverse rollback clauses, ADR-0007 old-version rollback clauses, ADR-0011 rollback clauses]
related_requirements: [BRD-MAT-007, PRD-MAT-007, FRD-MAT-007, NFR-MAT-007, TRD-MAT-007, GA-MAT-007]
related_adrs: [ADR-0022, ADR-0024, ADR-0025]
---

# ADR 0026: Forward Recovery and Last-Known-Good Semantics

## Status

Proposed. Cross-role content review completed on 2026-07-12; human decision acceptance and implementation evidence remain pending.

## Context

Current workflow rollback executes inverse provider operations and the Agent can restore older local files. Reusing an older generation or serial conflicts with monotonic anti-replay and can produce ambiguous secondary propagation.

## Decision

- Last-known-good identifies independently verified content and evidence, not permission to replay an old deployment envelope.
- Recovery creates a new approved desired generation containing selected LKG content.
- PowerDNS produces an effective serial newer than the failed state.
- Recovery records original deployment, failed generation, LKG source, new generation, epoch/fence and verification evidence.
- Emergency forward recovery may use an expedited policy but remains authorized, fenced and audited.
- File rollback may restore a daemon's bootable configuration locally, but DNS governance state converges through a newer forward generation.

## Consequences

“Rolled Back” means previous content is active through a new generation, not that counters or history moved backward.

## Migration and recovery

Preserve existing rollback paths behind legacy flags until the forward-recovery path passes canary and failure tests. Do not convert old completed rollbacks into new claims retroactively.

## Verification required

- LKG content restored as a newer generation/serial.
- Interrupted recovery resumes idempotently.
- Old bundles remain rejected after recovery.
- Secondary/resolver evidence validates recovered content.
