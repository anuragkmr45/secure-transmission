---
title: Desired/Observed State, Independent Verification, Quorum and Drift
status: proposed
scope: HexDNS Version 1 convergence and reconciliation
owner_role: Principal Architect and QA Lead
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-12
supersedes: [ADR-0010 status-only observability clauses, ADR-0011 self-reported verification clauses]
related_requirements: [BRD-MAT-006, PRD-MAT-006, FRD-MAT-006, NFR-MAT-006, TRD-MAT-006, GA-MAT-006]
related_adrs: [ADR-0021, ADR-0022, ADR-0023, ADR-0026]
---

# ADR 0025: Desired/Observed State, Independent Verification, Quorum and Drift

## Status

Proposed. Cross-role content review completed on 2026-07-12; human decision acceptance and implementation evidence remain pending.

## Context

The current schema stores node desired state, Agent self-reports and replication projections, but no canonical authoritative observed RRset/hash or drift model exists. Agent/provider success is not independent proof of serving convergence.

## Decision

- Desired generations and observations are stored separately.
- A read-only observer has no PowerDNS API key or other writer credential. It obtains primary evidence through authoritative DNS queries, read-only database/metrics identities, or an enforcing read-only projection gateway; a nominally "read-only" use of the native PowerDNS HTTP API is forbidden unless a concrete proxy removes every mutating method and is tested as the capability boundary.
- Observation includes primary RRset/serial read-back through those read-only channels, each required secondary, direct authoritative queries and resolver/edge paths.
- Lifecycle includes Applying, Verifying, Converging, Active, Degraded, Drifted and Failed.
- Active requires desired-hash equality and configured secondary/resolver evidence.
- Drift policy modes are observe, alert, approval-required repair and explicitly bounded low-risk automatic repair.
- High-risk unexpected data and ownership/fencing violations never auto-repair.

## Migration and recovery

Deploy the observer in shadow read-only mode, establish baselines without mutation, then enable lifecycle computation. Repair remains disabled until observation quality and approval behavior pass.

## Verification required

- Manual drift and unexpected record detection.
- Agent false-success disagreement.
- Secondary lag/quorum and negative-cache convergence.
- Observer outage does not mutate or falsely mark Active.
- Observer/projection credentials cannot invoke any mutation and the observer container cannot reach the writer gateway.
- Repair policy authorization and audit.
