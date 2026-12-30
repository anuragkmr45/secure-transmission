# Restore Plan Smoke Obligation Fields Current Evidence

Commit under test: `abab21914d6b1117414254a73bd2c02c30e6cf36`.

Scope: M4 backup/restore maturity increment. This extends the black-box restore-plan smoke assertion surface so future lab runs verify the same explicit restore-obligation fields that the Manager API and OpenAPI contract now expose. It is not a fresh runtime restore drill by itself.

## Implemented Behavior

- `scripts/dev/lab-restore-plan-smoke.sh` now requires restore plan and restore rehearsal responses to include:
  - `destructiveExecutionAvailable=false`
  - `preRestoreBackupRequired=true`
  - `recoveryEpochAssignmentRequired=true`
  - `postRestoreReconciliationRequired=true`
  - `staleWriterRejectionRequired=true`
  - `forwardRecoveryGenerationRequired=true`
- The assertions run on both:
  - `POST /api/v1/restores/plan` while restore execution is disabled by default;
  - the `202` dry-run rehearsal job after restarting the lab Manager with `HEXDNS_ENABLE_RESTORE=true`.

## Verification

Passed:

- `bash -n scripts/dev/lab-restore-plan-smoke.sh`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`

Reviewed source hash:

- `scripts/dev/lab-restore-plan-smoke.sh`: `92ad543729db4113a8651c319472b232177c2b7cd56e3d208623a6160b932439`

## Remaining Gaps

- The full lab smoke was not rerun in this source slice because no lab topology was running; the script-level syntax/static gates prove only that the assertion was added safely.
- PostgreSQL/WAL/PITR restore, isolated destructive restore target, recovery epoch assignment execution, post-restore reconciliation, stale-writer rejection after restored database state, production key-recovery ceremony, clean-target T0398, UAT, release and GA remain open.
