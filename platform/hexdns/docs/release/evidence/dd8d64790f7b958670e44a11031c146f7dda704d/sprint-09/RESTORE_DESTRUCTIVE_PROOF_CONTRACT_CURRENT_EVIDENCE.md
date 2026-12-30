# Restore Destructive Proof Contract Current Evidence

Source commit under test: `d69e689b8395fbce89e0f2246dd174a38ed33d3c`.

Scope: HDNS-CODEX-M4 backup/restore maturity. This slice makes destructive-restore blockers and required proofs machine-readable in restore plans and backup archive post-restore policy metadata. It does not implement destructive database replacement, PostgreSQL/WAL PITR, isolated restore target execution, or production DR certification.

## Implemented Behavior

- `RestorePlan` now serializes `destructiveRestoreBlockers` with exact identifiers:
  - `physical-database-restore`
  - `postgresql-wal-pitr`
  - `isolated-restore-target`
  - `destructive-database-replacement`
  - `controlled-service-restart`
- `RestorePlan` now serializes `requiredDestructiveRestoreProofs` with exact identifiers:
  - `successful-restore-rehearsal`
  - `verified-pre-restore-backup`
  - `assigned-recovery-epoch`
  - `post-restore-manager-powerdns-reconciliation`
  - `independent-authoritative-observation`
  - `stale-writer-rejection`
  - `forward-recovery-generation`
- Backup archive `metadata/post-restore-reconciliation-policy.json` now carries the same lists.
- Restore rehearsal recovery-metadata validation rejects archives whose post-restore policy omits, alters, duplicates, or adds proof/blocker identifiers.
- Manager OpenAPI requires and enumerates both RestorePlan arrays while retaining `destructiveExecutionAvailable=false` and `databaseRestoreMode=portable-json-rehearsal-only`.

## Verification

Expected red before implementation:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup -run '^TestPlanRestoreExposesMachineReadableDestructiveRestoreProofs$' -count=1 -v`
  - Failed because `destructiveRestoreBlockers` was absent from the RestorePlan JSON.

Passed after implementation:

- Focused backup restore proof-contract and recovery-metadata tests:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup -run 'TestPlanRestoreExposesMachineReadableDestructiveRestoreProofs|TestRehearseRestoreArchiveFailsInvalidPostRestoreReconciliationPolicy|TestPlanRestoreRequiresRecoveryMetadataArtifacts' -count=1 -v`
- Focused API restore-plan/rehearsal tests:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestRestorePlanExposesDestructiveRecoveryObligations|TestBackupCreateVerifyAndRestoreDisabledByDefault|TestRestoreCreateWhenEnabledRunsArchiveRehearsal' -count=1 -v`
- Full backup package:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup -count=1`
- Adjacent Manager backup/restore/support API subset:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'Test(Backup|Restore|SupportBundle)' -count=1`
- Manager subsystem:
  - `make test-manager`
- Source gates before evidence sync:
  - `make fmt-check`
  - `git diff --check`
  - `python3 scripts/quality/update_active_execution_index.py --validate-only`
  - `make secret-scan`
  - `make tracker-check`
- Expected pre-sync drift:
  - `make contract-check-strict` failed only because `hexdns_commit_sha` was stale for candidate material path `services/manager-api/openapi/openapi.yaml`.
  - `make docs-check` failed only on reviewed material hash drift for the six touched source/schema/test files.
- Candidate repin:
  - `python3 scripts/quality/check_hexshield_contract_candidate.py` passed after repinning `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` to source commit `d69e689b8395fbce89e0f2246dd174a38ed33d3c`.
- Final gates after evidence sync:
  - `make docs-check`
  - `make contract-check-strict`
  - `make fmt-check`
  - `git diff --check`
  - `python3 scripts/quality/update_active_execution_index.py --validate-only`
  - `make secret-scan`
  - `make tracker-check`

HexShield integration candidate manifest SHA-256 after repin:

- `f82cac2e6ce74280df04db6b4768bb4fd74950ccb0eee2c5133db879b0932ffc`

Reviewed source hashes:

- `services/manager-api/internal/api/backup.go`: `50e997f14b472627eda278686885f678d413a06c743b6720ad2d203b55ea26d2`
- `services/manager-api/internal/api/backup_test.go`: `c8cc67660008d1f115ab22d4bd03e5165d9f4fdd68b3c3d7ddaa4f3280600cbf`
- `services/manager-api/internal/backup/backup.go`: `0e8c109ade2d7b091cefc566a92fbfd3ea6703a31431a8158a08abb89a90f525`
- `services/manager-api/internal/backup/backup_test.go`: `f8c9585b4c193209d4a592660fb347fcf206065e761771ba90baeec6a6b58b10`
- `services/manager-api/internal/models/backup.go`: `687235a515c980c5240479d01fa49058a5f09c45cedbba316367bb5ba1c173a0`
- `services/manager-api/openapi/openapi.yaml`: `e85c0e21864cee0b79ce65324a9ef8ea7d61862ff68a902addce03d78086e8f0`

## Remaining Gaps

- PostgreSQL physical restore, WAL archiving, and PITR restore remain open.
- Isolated destructive restore target and controlled database replacement remain open.
- Recovery epoch assignment execution remains open.
- Post-restore Manager/PowerDNS/independent authoritative reconciliation execution remains open.
- Stale-writer rejection after a destructive restored database state remains open.
- Production backup custody, clean-target HDNS-T0398, external acceptance, UAT, release, and GA remain open.
