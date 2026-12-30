# Restore Plan Smoke Runtime Current Evidence

Commit under test: `a8648d8b9bbb5972e46a3aeee3c58f2010a0f6d1`.

Verification timestamp: `2026-07-28T06:56:05+05:30`.

Scope: M4 backup/restore maturity increment. This is a Docker lab runtime run of the restore-plan smoke after the smoke was tightened to assert explicit destructive-restore obligation fields. It is not PostgreSQL PITR, not destructive database replacement, not PowerDNS database restore, and not production DR certification.

## Runtime Result

Passed:

- `make lab-up`
- `make restore-plan-smoke`
- `make lab-down`

The restore-plan smoke:

- ran Manager migrations;
- started the lab Manager API profile;
- created a full backup under default restore-disabled configuration;
- verified `POST /api/v1/restores/plan` included the restore plan and `executionEnabled=false`;
- verified the disabled restore-plan response also included:
  - `destructiveExecutionAvailable=false`
  - `preRestoreBackupRequired=true`
  - `recoveryEpochAssignmentRequired=true`
  - `postRestoreReconciliationRequired=true`
  - `staleWriterRejectionRequired=true`
  - `forwardRecoveryGenerationRequired=true`
- verified `POST /api/v1/restores` remained blocked by default with `RESTORE_DISABLED`;
- restarted the lab Manager API with `HEXDNS_ENABLE_RESTORE=true`;
- created a fresh full backup in the enabled Manager runtime;
- verified a `202` dry-run restore rehearsal response with `status=succeeded`, `rehearsal=true`, and `archiveChecksumValid=true`;
- verified the rehearsal response preserved the `database replacement remains blocked` boundary;
- verified the rehearsal response also included the same explicit restore obligation fields;
- verified `dryRun=false` remained rejected with `RESTORE_EXECUTION_NOT_AVAILABLE`.

Observed smoke output:

- `lab-restore-plan-smoke: restore plan created for backup da80ddfa-c2db-466d-b2a9-d5786b65e143 and execution blocked by default`
- `lab-restore-plan-smoke: restore rehearsal verified backup eebdf270-2005-4ed1-83a1-b7f1a9f0ea9f without database replacement`
- `lab-restore-plan-smoke: PASS`

Reviewed source hash:

- `scripts/dev/lab-restore-plan-smoke.sh`: `1c38602964b725b2f024216077afba29f139693770b0cca52acd7c6530b62dd5`

## Cleanup

Executed after the smoke:

- `make lab-down`
- `docker volume rm lab_manager-db-data lab_pdns-db-data`

Post-cleanup audit found no project-scoped lab/HexDNS containers, no
project-scoped lab/HexDNS volumes, no project-scoped lab/HexDNS networks, no
project-scoped lab/HexDNS images, and no audited transient workspace artifact
directories.

## Remaining Gaps

- No PostgreSQL physical backup, WAL archiving, or PITR restore.
- No isolated destructive restore target or controlled cutover.
- No recovery epoch assignment execution after database restore.
- No post-restore Manager/PowerDNS/independent authoritative reconciliation execution.
- No stale-writer rejection proven after a destructive restored database state.
- No production key-recovery ceremony, clean-target T0398, UAT, release, or GA evidence.
