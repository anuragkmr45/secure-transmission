---
title: Backup and restore smoke temp cleanup evidence
status: current-source evidence
truth_classification: IMPLEMENTED_AND_RUNTIME_VERIFIED
related_tasks: [HDNS-S005, HDNS-B0014]
---

# Backup And Restore Smoke Temp Cleanup Evidence

Date: 2026-07-28

Source commit: `099ac194f195ac3bd49a0212c6683f879e8732eb`

## Summary

`scripts/dev/lab-backup-smoke.sh` now uses a private
`hexdns-backup-smoke.*` temporary root for bootstrap response bodies and removes
that root through exit, interrupt, and termination cleanup.

`scripts/dev/lab-restore-plan-smoke.sh` now uses a private
`hexdns-restore-plan-smoke.*` temporary root for bootstrap, restore-disabled,
dry-run false, rehearsal, and destructive-restore-unavailable response bodies.
Its cleanup also preserves the previous Manager API behavior: stop a Manager API
that the script started, or restore the existing Manager API to
`HEXDNS_ENABLE_RESTORE=false` if the script temporarily enabled restore
rehearsal.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `scripts/dev/lab-backup-smoke.sh` | `4296bb4fecb4235b847f48473c717999708323839a0012dd7c5e57062a36f494` |
| `scripts/dev/lab-restore-plan-smoke.sh` | `1c38602964b725b2f024216077afba29f139693770b0cca52acd7c6530b62dd5` |

## Verification

Passed before the source commit:

- `bash -n scripts/dev/lab-backup-smoke.sh scripts/dev/lab-restore-plan-smoke.sh`
- `make lab-up`
- `make backup-smoke`
- `make restore-plan-smoke`
- `make lab-down`
- `docker volume rm lab_manager-db-data lab_pdns-db-data`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`

Runtime facts:

- `make backup-smoke` created and verified backup
  `4a60e998-00a3-40f9-8342-ad0d2680b4f9` with checksum
  `b1064beaf5a70042e32315d4e7423de14a1fb2cf05e31b3f9670eab1c2a59b1b`.
- `make restore-plan-smoke` created a default-disabled restore plan for backup
  `2a08f2d9-55e6-4b21-8ccb-065ad18cb730`, confirmed restore execution remained
  blocked by default, enabled rehearsal mode, and verified rehearsal backup
  `8764c600-674e-4c5c-abd8-bf9eeb010a20` without database replacement.

## Cleanup

After the runtime smokes, `make lab-down` removed the project lab containers and
network, and `docker volume rm lab_manager-db-data lab_pdns-db-data` removed the
remaining project lab volumes. Post-run audits found no project-scoped
lab/HexDNS containers, volumes, or networks, no `.hexdns-airgap-work/smoke`, no
`.hexdns-lab`, no Python cache, no coverage output, and no retained
`hexdns-backup-smoke.*` or `hexdns-restore-plan-smoke.*` temp roots under
`${TMPDIR:-/tmp}`.

## Remaining Limits

This is bounded Docker lab smoke and smoke-script hygiene evidence only. It does
not prove PostgreSQL/WAL/PITR restore, isolated destructive restore,
recovery-epoch assignment, post-restore Manager/PowerDNS reconciliation,
stale-writer rejection after restored database state, production key-recovery
ceremony, clean-target HDNS-T0398, independent UAT, release, or GA readiness.
`HDNS-S005` and `HDNS-B0014` remain In Progress.
