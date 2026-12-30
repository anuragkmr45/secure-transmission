# Restore Plan Recovery Obligations Current Evidence

Commit under test: `0aa5090c1eee76f70d98a7c6fb105d9e96b27e17`.

Scope: M4 backup/restore maturity increment. This is Manager API contract hardening for non-destructive restore planning and rehearsal. It is not PostgreSQL PITR, not database replacement, not PowerDNS database restore, and not production DR certification.

## Implemented Behavior

- `RestorePlan` now serializes explicit restore-safety obligation fields:
  - `destructiveExecutionAvailable=false`
  - `preRestoreBackupRequired=true`
  - `recoveryEpochAssignmentRequired=true`
  - `postRestoreReconciliationRequired=true`
  - `staleWriterRejectionRequired=true`
  - `forwardRecoveryGenerationRequired=true`
- `POST /api/v1/restores/plan` exposes those fields on the planning response.
- `POST /api/v1/restores` preserves the same plan fields on the created dry-run rehearsal job.
- Manager OpenAPI now requires those `RestorePlan` fields and describes the destructive-restore boundary, recovery-epoch requirement, post-restore reconciliation requirement, restored-writer fencing requirement, and forward-recovery generation requirement.
- Validator self-tests now pin the `RestorePlan` required field set and description fragments so the API contract cannot silently regress to prose-only restore obligations.

## Verification

Expected red before implementation:

- Dockerized focused Go test failed because `POST /api/v1/restores/plan` did not serialize `preRestoreBackupRequired` or the adjacent restore obligation fields:
  - `docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run TestRestorePlanExposesDestructiveRecoveryObligations -count=1 -v`

Passed after implementation:

- Dockerized focused restore API tests:
  - `docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestRestorePlanExposesDestructiveRecoveryObligations|TestRestoreCreateWhenEnabledRunsArchiveRehearsal|TestBackupCreateVerifyAndRestoreDisabledByDefault|TestRestorePlanRejectsDryRunFalse|TestRestoreCreateWhenEnabledRejectsDryRunFalse' -count=1`
- Focused validator self-test:
  - `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py DocumentAndContractNegativeTests.test_restore_plan_openapi_contracts_pin_rehearsal_obligation_fields -v`
- `make test-manager`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`
- `python3 scripts/quality/check_openapi_routes.py`
- `python3 scripts/quality/check_hexshield_contract_candidate.py` failed stale before candidate repin for `services/manager-api/openapi/openapi.yaml`, then passed after repinning.

HexShield integration candidate manifest SHA-256 after repin:

- `6506ab3758e0af0648b83ed98a733c4bf2fc489ce0afe9770961d2d38237d27c`

Reviewed source hashes:

- `services/manager-api/openapi/openapi.yaml`: `dea4bb7ba4fd3a21409da259bdff69faaf0a288ec30803870dfe8e81a89387b9`
- `scripts/quality/tests/test_validators.py`: `8067b1c8afe14c2eebeddc810ea9d0f4645e964d845233878748369ba934c047`
- `services/manager-api/internal/api/backup_test.go`: `f77ba3e97ed370c1f91acb9f0809399979533a591b97a5275598b28a040ce6aa`
- `services/manager-api/internal/backup/backup.go`: `db0eb987df981572b1c3d43cd8908ced56784f7021435cfa64a79d521f7a7073`
- `services/manager-api/internal/models/backup.go`: `08c5f1739c5e72888243ed078b2dfb5a9f19bce805f92f93765eaef8fc465d8c`

## Remaining Gaps

- No PostgreSQL physical backup, WAL archiving, or PITR restore.
- No isolated destructive restore target or controlled cutover.
- No recovery epoch assignment execution after database restore.
- No post-restore Manager/PowerDNS/independent authoritative reconciliation execution.
- No stale-writer rejection proven after a destructive restored database state.
- No production key-recovery ceremony, UAT, release, or GA evidence.
