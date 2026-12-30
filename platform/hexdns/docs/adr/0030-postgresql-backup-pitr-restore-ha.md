---
title: PostgreSQL Backup, WAL/PITR Restore and HA Direction
status: proposed
scope: HexDNS Version 1 database resilience
owner_role: Platform Engineer and Principal Architect
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-12
supersedes: [ADR-0008 primary-backup claims, ADR-0014 production HA clauses, ADR-0017 backup-encryption scope]
related_requirements: [BRD-MAT-011, PRD-MAT-011, FRD-MAT-011, NFR-MAT-011, TRD-MAT-011, GA-MAT-011]
related_adrs: [ADR-0024, ADR-0025, ADR-0026]
---

# ADR 0030: PostgreSQL Backup, WAL/PITR Restore and HA Direction

## Status

Proposed. Cross-role content review completed on 2026-07-12; human decision acceptance and implementation evidence remain pending.

## Context

Current backup is a portable JSON-plus-documents archive. Restore always plans and cannot replace the database. On-prem templates run one Manager PostgreSQL and one PowerDNS PostgreSQL container. No pgBackRest, WAL archiving, PITR or PostgreSQL HA configuration exists.

## Decision

- pgBackRest with WAL archiving and PITR is the primary database DR mechanism.
- Portable JSON export is supplemental for inspection/portability, not physical recovery proof.
- Backup repositories are encrypted, integrity-verified, retained offline according to approved RPO/RTO and regularly restored in isolation.
- Manager PostgreSQL HA uses one fenced writable primary and standby architecture selected through a later environment-specific deployment decision.
- PowerDNS primary database is backed up/recovered while authoritative secondaries preserve query availability.
- Migration, runtime, backup and restore database roles are separate and use TLS across hosts.
- Restore promotion assigns a new recovery epoch and requires post-restore reconciliation.

## Migration and recovery

Configure archive repositories without deleting existing exports, verify base backup/WAL continuity, perform isolated PITR drills, then add standby/failover proof. Never promote a replacement until the old writable primary is fenced.

## Verification required

- Base backup and point-in-time restore.
- Corrupt/missing WAL failure behavior.
- Encrypted repository and lost-key procedure.
- Database primary failure and stale-primary fencing.
- Post-restore Agent anti-replay and DNS reconciliation.
