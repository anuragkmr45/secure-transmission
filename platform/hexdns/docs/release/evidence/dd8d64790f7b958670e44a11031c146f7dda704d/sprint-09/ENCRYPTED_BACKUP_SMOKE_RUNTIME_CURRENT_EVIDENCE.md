# Encrypted Backup Smoke Runtime Current Evidence

Commit under test: `a8648d8b9bbb5972e46a3aeee3c58f2010a0f6d1`.

Recorded at: `2026-07-28T06:56:05+05:30`.

Scope: M4 backup/restore maturity increment. This is a Docker lab runtime run of the encrypted portable backup and restore-rehearsal smoke. It proves the Manager can create an encrypted backup archive, report its checksum, keep the archive unreadable as plaintext tar.gz, verify the encrypted backup checksum, advertise restore planning encryption-key custody, and complete a non-destructive encrypted restore rehearsal with decrypted archive validation. It is not PostgreSQL PITR, not database replacement, not Agent local-journal capture, and not production key-custody acceptance.

## Runtime Commands

Passed:

- `make lab-up`
- `make encrypted-backup-smoke`
- `make lab-down`
- `docker volume rm lab_manager-db-data lab_pdns-db-data`
- Post-cleanup Docker/resource audit:
  - no project-scoped lab/HexDNS containers
  - no project-scoped lab/HexDNS volumes
  - no project-scoped lab/HexDNS images
  - no audited transient workspace artifact directories

## Observed Behavior

The encrypted backup smoke:

- ran Manager migrations against the Docker lab database;
- started the Manager API profile with backup encryption required, dev-auto encryption-key creation, and restore rehearsal enabled;
- bootstrapped/logged in as the lab admin through the public auth API;
- created a full encrypted backup through `POST /api/v1/backups`;
- required `encryptionStatus=encrypted`;
- required the storage path to end in `.enc`;
- verified the encrypted archive exists inside the Manager container;
- verified the encrypted archive is not readable as plaintext tar.gz;
- verified the backup checksum through `POST /api/v1/backups/{id}/verify`;
- verified the restore plan warns that restore requires the configured backup encryption key;
- ran `POST /api/v1/restores` as a non-destructive rehearsal and required `status=succeeded`, `archiveChecksumValid=true`, `decryptedArchiveValid=true`, `rehearsal=true`, and the database-replacement blocked boundary.

## Runtime Facts

- Backup ID: `c1b7fe6a-eeb2-4648-8ac0-cd69de656043`
- Archive checksum SHA-256: `fb982f95458e89db51d235d89430f039e06b7ad7d0290542a40d69278ceff100`
- Smoke result: `encrypted-backup-smoke: PASS`
- Restore rehearsal: `encrypted_restore_rehearsal=verified`

## Slice Validation

Passed:

- `make docs-check`
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/update_active_execution_index.py --validate-only`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`
- `make tracker-check`

## Source Fingerprint

- `scripts/dev/encrypted-backup-smoke.sh`: `25ab8079c7533a429b1ef6c32cc7b95ffb8e45271148bf6c2209ed5eaad9e2da`

## Remaining Gaps

- No PostgreSQL physical backup, WAL archiving, or PITR restore.
- No isolated restore target or controlled cutover.
- No destructive database replacement.
- No Agent local journal bytes are collected by the Manager backup archive.
- No recovery epoch assignment after database restore.
- No post-restore Manager/PowerDNS reconciliation.
- No stale-writer rejection after a restored database state.
- No measured RTO/RPO.
- No production backup encryption-key custody ceremony or independent key-recovery acceptance.
