# Restore Ambiguous Failure Proof Guard Current Evidence

Date: 2026-07-30

Source commit: 66cfb35708c6999e4b0e08d4839e9feb80cf9361

## Scope

This bounded HDNS-B0014/S005 hardening slice tightens Manager restore-job
persistence for terminal `failed` dry-run restore results. A failed restore
result still requires `Rehearsal: true` and a non-empty failure message, but the
retained failure evidence must now be concrete: at least one non-blank result
warning, a blocked replay-safety preflight or non-blank preflight warning, or
partial artifact-verification progress. A blank warning or a replay-safety
preflight that says `passed` is no longer enough to persist a failed restore
job or append a success/failure audit.

The guard is shared by SeedStore and PostgresStore create/update validation.

This is Manager store/API source-test evidence only. It does not claim
PostgreSQL/WAL PITR restore, destructive isolated restore target execution,
recovery epoch assignment, post-restore Manager/PowerDNS reconciliation,
stale-writer rejection after restored database state, forward recovery
generation, production backup custody, clean-target HDNS-T0398, independent UAT,
release, or GA.

## Expected-Red Regression

Command:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run '^TestSeedRestoreJobRejectsFailedWithAmbiguousFailureEvidence$' -count=1 -v
```

Result before implementation: failed as expected because direct
`CreateRestoreJob` accepted failed dry-run restore results whose only claimed
evidence was a blank warning or a replay-safety preflight with `Status: "passed"`.

## Verification

Focused store regression after implementation:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run '^(TestSeedRestoreJobRejectsFailedWithAmbiguousFailureEvidence|TestSeedRestoreJobRejectsFailedWithoutFailureEvidence|TestSeedRestoreJobRejectsSucceededWithoutVerifiedRehearsalProof|TestSeedRestoreJobRejectsTerminalNonRehearsalProof|TestSeedRestoreJobRejectsMismatchedResultStatusMutation)$' -count=1 -v
```

Result: passed.

Adjacent restore/API tests:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -count=1
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run '^(TestRestoreCreateFailsBlockedReplaySafetyPreflight|TestRestoreCreateFailsInvalidRecoveryMetadataPreflight|TestRestoreCreateFailsIncompleteReplaySafetyPreflight|TestRestoreCreateBlocksStaleBackupReplayAgainstCurrentDesiredState|TestRestoreCreateRejectsBlockedRecoveryMetadataPlanBeforeRehearsal)$' -count=1 -v
make test-manager
```

Result: passed.

Source gates before evidence sync:

```sh
make fmt-check
make tracker-check
make secret-scan
git diff --check
python3 scripts/quality/update_active_execution_index.py --validate-only
make contract-check-strict
make docs-check
```

Result: all passed except `make docs-check`, which failed only on expected
reviewed-hash drift for the two touched restore store files before this evidence
sync.

## Reviewed Source Hashes

```text
b6ba737d68a86f4b92e91a9aedba157a594fd4e0d5f7f6a143aadc3259a1b35b  services/manager-api/internal/store/backup_seed.go
55c1271b18b48295aacc82f7d2b8f8080875a4be5b8a4cac0ef7d48580670538  services/manager-api/internal/store/backup_test.go
```

## Cleanup

Post-source cleanup audit found no generated cache/build artifacts and no
project-scoped HexDNS Docker containers, volumes, or networks.

## Remaining Gates

HDNS-B0014 and HDNS-S005 remain In Progress pending PostgreSQL/WAL PITR restore,
destructive isolated restore target execution, recovery epoch assignment,
post-restore Manager/PowerDNS reconciliation, stale-writer rejection after
restored database state, forward recovery generation, production backup custody,
clean-target HDNS-T0398, external acceptance, independent UAT, release, and GA.
