# Restore Ordered Proof Metadata Guard Current Evidence

Source commit under test: `7f5d7c448dc46c6e8662405978ebe20022666f30`.

Scope: HDNS-CODEX-M4 backup/restore metadata hardening. This slice makes the archived post-restore blocker/proof contract order-exact during restore rehearsal. It does not implement destructive database replacement, PostgreSQL/WAL PITR, isolated restore target execution, recovery reconciliation, or production DR certification.

## Implemented Behavior

- Restore recovery metadata validation now requires `metadata/post-restore-reconciliation-policy.json` `destructiveRestoreBlockers` entries to match the canonical blocker list by exact index.
- Restore recovery metadata validation now requires `requiredDestructiveRestoreProofs` entries to match the canonical proof list by exact index.
- Archives with the right members in the wrong order now fail restore recovery metadata preflight before a restore rehearsal can report success.
- Existing missing/unexpected member checks remain in place, so malformed, omitted, duplicate, extra, and reordered policy identifiers all fail closed.

## Verification

Expected red before implementation:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup -run '^TestRehearseRestoreArchiveFailsReorderedPostRestoreProofContract$' -count=1 -v`
  - Failed because a backup archive with reordered `destructiveRestoreBlockers` and `requiredDestructiveRestoreProofs` rehearsed successfully.

Passed after implementation:

- Focused backup recovery metadata tests:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup -run 'TestRehearseRestoreArchiveFailsReorderedPostRestoreProofContract|TestRehearseRestoreArchiveFailsInvalidPostRestoreReconciliationPolicy|TestPlanRestoreExposesMachineReadableDestructiveRestoreProofs' -count=1 -v`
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
  - `make contract-check-strict`
  - `make tracker-check`
- Expected pre-sync drift:
  - `make docs-check` failed only on reviewed material hash drift for `services/manager-api/internal/backup/backup.go` and `services/manager-api/internal/backup/backup_test.go`.

Reviewed source hashes:

- `services/manager-api/internal/backup/backup.go`: `f0a9c720259e4716134b3b42916b76611a1f230a48318fc2c180587a3ef6a48a`
- `services/manager-api/internal/backup/backup_test.go`: `9d080f68db971da95da49fade93cf2d0e7c00e9598be3a8fdc43bcef98149c2b`

## Remaining Gaps

- PostgreSQL physical restore, WAL archiving, and PITR restore remain open.
- Isolated destructive restore target and controlled database replacement remain open.
- Recovery epoch assignment execution remains open.
- Post-restore Manager/PowerDNS/independent authoritative reconciliation execution remains open.
- Stale-writer rejection after a destructive restored database state remains open.
- Production backup custody, clean-target HDNS-T0398, external acceptance, UAT, release, and GA remain open.
