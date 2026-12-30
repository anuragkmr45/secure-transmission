# DR Drill Current Runtime Evidence

Commit under test: `32126dbb0574190cafdbfe837960d61c08242428`.

Recorded at: `2026-07-27T19:46:08+05:30`.

Scope: M4 backup/restore maturity increment. This is a Docker lab run of the non-destructive disaster-recovery drill wrapper, combining portable backup creation/verification with restore-plan and restore-rehearsal guard checks. It is not PostgreSQL PITR, not database replacement, not production failover, and not independent DR acceptance.

## Runtime Commands

Passed:

- `make lab-dr-drill`
- `make lab-down`
- `docker volume rm lab_manager-db-data lab_pdns-db-data`
- Temporary output cleanup:
  - `/tmp/hexdns-dr-backup.out` removed
  - `/tmp/hexdns-dr-restore.out` removed
- Post-cleanup Docker/resource audit:
  - no project-scoped lab/HexDNS containers
  - no project-scoped lab/HexDNS volumes
  - no project-scoped lab/HexDNS images
  - no audited transient workspace artifact directories

## Observed Behavior

The DR drill:

- started the Docker lab stack;
- ran `scripts/dev/lab-backup-smoke.sh` and captured its output under `/tmp/hexdns-dr-backup.out`;
- ran `scripts/dev/lab-restore-plan-smoke.sh` and captured its output under `/tmp/hexdns-dr-restore.out`;
- required `lab-backup-smoke: PASS`;
- required `lab-restore-plan-smoke: PASS`;
- reported `lab-dr-drill: PASS backup verification and restore planning completed without destructive restore`.

## Runtime Facts

- Backup-smoke backup ID: `8a6de12b-00ae-4a12-83cf-85341dbc8480`
- Backup-smoke checksum SHA-256: `4d159493a32683156258fd6c319ba5083cfd825f23422c55c1b50b48c16a6194`
- Restore-plan disabled backup ID: `1b190015-a79d-436c-a695-d64365c99699`
- Restore-rehearsal backup ID: `30a2d84c-90c5-4803-8ef5-cb0e26099205`
- Restore execution boundary: blocked by default and non-destructive rehearsal only

## Slice Validation

Passed:

- `make docs-check`
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/update_active_execution_index.py --validate-only`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`
- `make tracker-check`

## Source Fingerprint

- `scripts/dev/lab-dr-drill.sh`: `23a94f63490cb9eeb68dde0e51922475e23637ecc4ccb3dd92280bc6678c71fe`

## Remaining Gaps

- No PostgreSQL physical backup, WAL archiving, or PITR restore.
- No isolated restore target or controlled cutover.
- No destructive database replacement.
- No production failover or measured DR acceptance.
- No Agent local-journal backup or restore.
- No recovery epoch assignment after database restore.
- No post-restore Manager/PowerDNS reconciliation.
- No stale-writer rejection after a restored database state.
- No measured RTO/RPO.
- No production backup custody ceremony or independent restore acceptance.
