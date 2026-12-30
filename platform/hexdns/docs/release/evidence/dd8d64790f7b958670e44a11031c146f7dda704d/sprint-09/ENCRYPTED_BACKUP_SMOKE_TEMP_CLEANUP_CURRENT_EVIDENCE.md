# Encrypted Backup Smoke Temp Cleanup Current Evidence

Date: 2026-07-28

Source commit: `4ff3c8f3f23d3e7e4606e9606290292b39a1d8a5`

Reviewed file hash:

- `scripts/dev/encrypted-backup-smoke.sh`: `25ab8079c7533a429b1ef6c32cc7b95ffb8e45271148bf6c2209ed5eaad9e2da`

## Scope

This slice hardens the Docker lab encrypted-backup smoke cleanup boundary.

- Bootstrap response bodies are now written under a private `hexdns-encrypted-backup-smoke.*` temp root and removed on `EXIT`, `INT`, and `TERM`.
- The Manager container encryption key path now uses a per-run container-local `/tmp/hexdns-backup-$run_id.key` value instead of the fixed `/tmp/hexdns-backup.key` path.
- Manager API restore-mode cleanup remains scoped to the project lab service.

## Verification

Commands passed at this source slice:

- `bash -n scripts/dev/encrypted-backup-smoke.sh`
- `make lab-up`
- `make encrypted-backup-smoke`
- `make lab-down`
- `docker volume rm lab_manager-db-data lab_pdns-db-data`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`

Runtime smoke result:

- `encrypted-backup-smoke: PASS`
- Backup ID: `fe02b9f2-9852-457b-9fdf-515884062322`
- Checksum: `9b90a385a21aad449150c1dc1c787c622ff1d384f62c6ce30758518ba0f4eebe`
- Restore rehearsal: `encrypted_restore_rehearsal=verified`

## Cleanup

Post-run cleanup passed:

- `make lab-down` stopped the project lab topology.
- `docker volume rm lab_manager-db-data lab_pdns-db-data` removed the project lab database volumes.
- Docker audit found no project-scoped lab/HexDNS containers, volumes, or networks.
- Workspace audit found no `.hexdns-airgap-work/smoke`, `.hexdns-lab`, Python cache, or coverage artifacts.
- TMPDIR audit found no `hexdns-encrypted-backup-smoke.*` temp roots and no old fixed `hexdns-backup.key` file.

## Limits

This is bounded Docker lab encrypted portable-backup and restore-rehearsal cleanup evidence only. PostgreSQL/WAL/PITR restore, isolated destructive restore target, recovery epoch assignment, post-restore reconciliation, stale-writer rejection after restored database state, Agent local-journal backup, production encryption-key custody, clean-target `HDNS-T0398`, UAT, release, and GA remain open.
