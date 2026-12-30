# Backup Smoke Runtime Current Evidence

Commit under test: `a8648d8b9bbb5972e46a3aeee3c58f2010a0f6d1`.

Recorded at: `2026-07-28T06:56:05+05:30`.

Scope: M4 backup/restore maturity increment. This is a Docker lab runtime run of the portable backup creation and verification smoke. It proves Manager backup archive creation, checksum reporting, manifest availability, download-path availability inside the Manager container, and a bounded secret-marker scan of the archive. It is not PostgreSQL PITR, not database replacement, not Agent local-journal capture, and not restore proof.

## Runtime Commands

Passed:

- `make lab-up`
- `make backup-smoke`
- `make lab-down`
- `docker volume rm lab_manager-db-data lab_pdns-db-data`
- Post-cleanup Docker/resource audit:
  - no project-scoped lab/HexDNS containers
  - no project-scoped lab/HexDNS volumes
  - no project-scoped lab/HexDNS images
  - no audited transient workspace artifact directories

## Observed Behavior

The backup smoke:

- ran Manager migrations against the Docker lab database;
- started the Manager API profile when it was not already running;
- bootstrapped/logged in as the lab admin through the public auth API;
- created a full backup through `POST /api/v1/backups`;
- verified the backup through `POST /api/v1/backups/{id}/verify`;
- fetched the backup manifest and required `archiveChecksumSha256`;
- fetched the backup download metadata and verified the archive exists inside the Manager container;
- scanned extracted archive content for forbidden lab secret markers and private-key markers.

## Runtime Facts

- Backup ID: `47c1981c-bf83-4eef-8fe4-3f2b42a7af1d`
- Archive checksum SHA-256: `87e65d3f3e769c71fc5c179d4221b8ed1a1abcbfa93f1c75c978e74e6be144e4`
- Smoke result: `lab-backup-smoke: PASS`

## Slice Validation

Passed:

- `make docs-check`
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/update_active_execution_index.py --validate-only`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`
- `make tracker-check`

## Source Fingerprint

- `scripts/dev/lab-backup-smoke.sh`: `4296bb4fecb4235b847f48473c717999708323839a0012dd7c5e57062a36f494`

## Remaining Gaps

- No PostgreSQL physical backup, WAL archiving, or PITR restore.
- No isolated restore target or controlled cutover.
- No destructive database replacement.
- No Agent local journal bytes are collected by the Manager backup archive.
- No recovery epoch assignment after database restore.
- No post-restore Manager/PowerDNS reconciliation.
- No stale-writer rejection after a restored database state.
- No measured RTO/RPO.
- No production backup custody ceremony or independent restore acceptance.
