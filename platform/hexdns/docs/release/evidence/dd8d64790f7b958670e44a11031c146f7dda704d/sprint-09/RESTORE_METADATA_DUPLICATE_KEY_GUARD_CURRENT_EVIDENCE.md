# Restore Metadata Duplicate Key Guard Current Evidence

Scope: M4 backup/restore maturity increment for non-destructive restore
rehearsal. This hardens the restore archive metadata proof chain by rejecting
duplicate JSON object keys before restore replay-safety or recovery metadata is
trusted. It is not PostgreSQL WAL/PITR restore, not destructive database
replacement, and not production DR certification.

Source commit: `df27d95f2f2ac8dc323b20029f2f7ec29430960e`

## Current Behavior

- `RehearseRestoreArchive` now scans present replay-safety and recovery
  metadata JSON artifacts for duplicate object keys before unmarshalling.
- Duplicate keys are reported with the artifact path and duplicate key path,
  for example
  `metadata/post-restore-reconciliation-policy.json contains duplicate JSON key databaseReplacementBlocked`.
- A recovery metadata artifact that uses last-key-wins JSON semantics to hide
  an unsafe restore-control value now fails restore rehearsal with
  `restore rehearsal blocked recovery metadata; database replacement remains blocked`.
- Existing malformed JSON handling remains unchanged; invalid JSON is still
  reported by the normal JSON decoder path.

## Expected-Red Reproduction

Before implementation, the focused regression failed because restore rehearsal
succeeded with a duplicate `databaseReplacementBlocked` policy key:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup -run TestRehearseRestoreArchiveFailsDuplicateRecoveryMetadataKeys -count=1 -v
```

Observed pre-fix failure:

```text
duplicate recovery metadata key should fail after replay-safety passes
Status:"succeeded"
Warnings:[]string(nil)
```

## Verification

Passed after the fix:

- Focused Dockerized restore metadata subset:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup -run 'TestRehearseRestoreArchive(FailsDuplicateRecoveryMetadataKeys|FailsInvalidPostRestoreReconciliationPolicy|ReportsReplaySafetyMetadata|FailsBlockedReplaySafetyMetadata)' -count=1 -v`
- Full Dockerized backup package regression:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup -count=1 -v`
- Dockerized Manager backup/restore/support API subset:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'Test(Backup|Restore|Support)' -count=1 -v`
- Full Manager regression:
  - `make test-manager`
- Source gates before evidence sync:
  - `make fmt-check`
  - `make secret-scan`
  - `git diff --check`
  - `python3 scripts/quality/validate_tracker.py`
  - `python3 scripts/quality/update_active_execution_index.py --validate-only`
  - `make contract-check-strict`

## Reviewed Source

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/backup/backup.go` | `0463a93414104cdac3b2d99b0d409edaba0642e73f008e177d6647a53a660f99` |
| `services/manager-api/internal/backup/backup_test.go` | `adaa73ac5e5b87d83cd424160767d5dcd6eba505465c8917fc0479a7823023ea` |

## Cleanup

Post-gate cleanup audit found no generated repo temp directories and no
project-scoped HexDNS, HexShield, lab, Manager, PowerDNS, or PostgreSQL
containers, volumes, or networks.

## Remaining Limits

- No PostgreSQL physical backup, WAL archiving, or PITR restore.
- No isolated destructive restore target or controlled production cutover.
- No recovery epoch assignment after destructive database restore.
- No post-restore Manager/PowerDNS/independent authoritative reconciliation
  execution.
- No stale-writer rejection proven after a destructive restored database state.
- No actual forward recovery generation after restore.
- No production backup-custody ceremony or independent restore acceptance.
- Clean-target `HDNS-T0398`, external acceptance, UAT, release, and GA remain
  open.

HDNS-B0014 and HDNS-S005 remain In Progress.
