---
title: Current non-destructive DR and backup drill at 587ef57
status: evidence
scope: Lab backup creation, checksum and archive verification, restore planning, and execution guard
owner_role: Platform Engineer
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-20
supersedes: []
related_requirements: GA-OPS-004;GA-OPS-005;NFR-REL-001
related_adrs: ADR-0026
---

# Current non-destructive DR and backup drill

Evidence:

- Source commit: `587ef579f9bc64cdef5b794777d81df79c478908`.
- Command: `make lab-dr-drill`.
- Backup creation and verification passed. The lab reported backup identifier
  `e4f0b649-07ea-453b-87c6-5dd43f8bafc1` and checksum
  `56a33db2937221645bf77767666ad9dd31c79d852dc89f1b59279ea7ded15467`.
  The backup script also checked the archive for forbidden secret markers.
- Restore planning passed for a generated backup and included manifest
  verification while reporting `executionEnabled:false`; an execution request
  was rejected with `RESTORE_DISABLED`.
- No restore, named-volume deletion, DNS serving change, or production data
  mutation was performed.
- The lab was stopped with the supported `make lab-down` command. Containers
  and the Compose network were removed. The four named `lab_*` data volumes
  were intentionally preserved by the teardown command and were not deleted.

Limitations:

- This is a same-daemon lab proof of portable backup verification and restore
  planning only. It does not prove pgBackRest/WAL/PITR, encrypted production
  backup custody, destructive restore, failover, post-restore reconciliation,
  or independent DR acceptance.
- The lab emitted the known linux/amd64 Unbound emulation warning on the ARM64
  host. Clean-target `HDNS-T0398`, production recovery, release, and GA remain
  open.
