# Restore Plan DR Blocker Contract Current Evidence

Recorded at: 2026-07-27T20:04:00+05:30

Source under test: cb9f48a0c22fb78bbd85b976913078f90e404fe3

Scope: M4 backup/restore maturity increment. This makes the current restore boundary machine-readable in the Manager API contract and lab smoke. It is not PostgreSQL PITR, not physical database restore, not isolated destructive restore, and not production DR certification.

## Behavior Verified

- `RestorePlan` now returns `databaseRestoreMode=portable-json-rehearsal-only`.
- `RestorePlan` now returns `physicalRestoreRequired=true`, `postgresqlPitrRequired=true`, and `isolatedRestoreTargetRequired=true`.
- Existing destructive-restore obligation fields remain present: `destructiveExecutionAvailable=false`, `preRestoreBackupRequired=true`, `recoveryEpochAssignmentRequired=true`, `postRestoreReconciliationRequired=true`, `staleWriterRejectionRequired=true`, and `forwardRecoveryGenerationRequired=true`.
- Manager OpenAPI requires and describes these fields so clients cannot infer production DR readiness from a successful archive rehearsal.
- `scripts/dev/lab-restore-plan-smoke.sh` asserts the new fields in both restore-plan and restore-rehearsal responses.
- The HexShield integration-candidate metadata is repinned to the source commit because Manager OpenAPI is reviewed candidate material.

## Runtime Evidence

- `bash -n scripts/dev/lab-restore-plan-smoke.sh`: pass.
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestRestorePlanExposesDestructiveRecoveryObligations|TestRestoreCreateWhenEnabledRunsArchiveRehearsal|TestBackupCreateVerifyAndRestoreDisabledByDefault|TestRestorePlanRejectsDryRunFalse|TestRestoreCreateWhenEnabledRejectsDryRunFalse' -count=1 -v`: pass.
- `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest scripts.quality.tests.test_validators.DocumentAndContractNegativeTests.test_restore_plan_openapi_contracts_pin_rehearsal_obligation_fields -v`: pass.
- `python3 scripts/quality/check_openapi_routes.py`: pass, code=204 spec=204 known=0 errors=0.
- `make test-manager`: pass across Manager packages.
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/check_hexshield_contract_candidate.py`: initially failed stale for `services/manager-api/openapi/openapi.yaml`, then passed after repinning `hexdns_commit_sha` to `cb9f48a0c22fb78bbd85b976913078f90e404fe3`.
- `make lab-up`: pass.
- `make restore-plan-smoke`: pass. Disabled-restore backup `d7bcc9d4-a15b-430b-85fd-90799a846835` returned the expected blocked execution path; enabled rehearsal backup `75c6e77b-b174-4764-9f47-a9f76dd96531` completed a non-destructive archive rehearsal without database replacement.
- `make lab-down`: pass.
- `docker volume rm lab_manager-db-data lab_pdns-db-data`: pass.
- Post-cleanup audit found no project-scoped lab/HexDNS containers, volumes, images, or audited transient workspace artifacts.
- Final gate pass before commit: `make docs-check`, `make contract-check-strict`, `make fmt-check`, `make secret-scan`, `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/update_active_execution_index.py --validate-only`, `make tracker-check`, and `git diff --check`.

## Source Fingerprints

- `services/manager-api/internal/models/backup.go`: `f280588e34143f56cda255959b86ae3ad87d39978390432bb57bf91b4dbd969c`
- `services/manager-api/internal/backup/backup.go`: `49251c02ed9bfc2ca72a50349cbc1df733f38c25a762a1c47c7d62f2ff3adb90`
- `services/manager-api/internal/api/backup_test.go`: `2c6fe05c32f152e931bbf663432a78ee26cdd3c5ac27fe41498d8bfbfcc3ca76`
- `services/manager-api/openapi/openapi.yaml`: `00e7fe83cb18bbd724258cd9d58a43c62d5167d3dad5330a8bad1d526f59c413`
- `scripts/quality/tests/test_validators.py`: `ade18edcf84ff9f006a5986f5312667fbc123d3be6337f2484126dcfe1ead00d`
- `scripts/dev/lab-restore-plan-smoke.sh`: `31614a84a685be77eadd8bb4b0577253b8c05d4b1d1f90efdcd7e4209669b616`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`: `8c289489167c65d15ac8412460c17c6de2aa9512dcafde165e7810f650cf5e44`

## Remaining Gaps

- PostgreSQL physical backup, WAL archiving, and PITR restore.
- Isolated destructive restore target.
- Recovery epoch assignment after destructive restore.
- Post-restore Manager, PowerDNS, and authoritative-DNS reconciliation.
- Stale-writer rejection after restored database state.
- Production key-recovery ceremony, RTO/RPO acceptance, clean-target T0398, UAT, release, and GA.
