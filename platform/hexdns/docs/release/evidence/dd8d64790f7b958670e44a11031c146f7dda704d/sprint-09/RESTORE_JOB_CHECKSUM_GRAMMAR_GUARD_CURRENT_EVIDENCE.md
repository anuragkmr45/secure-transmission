---
title: Restore job checksum grammar guard evidence
status: current-source evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0014, HDNS-S005]
---

# Restore Job Checksum Grammar Guard Evidence

Source commit: `f32ad6b4bc08dc7414f489869d6443839ef03063`

## Summary

Restore archive rehearsal now rejects malformed expected backup job archive
checksums before classifying the computed archive checksum as a mismatch. This
aligns rehearsal with restore planning: the backup job checksum supplied to
restore verification must be exact SHA-256 hex without padding or malformed
characters.

Before this change, a malformed expected job checksum could reach the archive
checksum comparison branch and fail only as a generic archive mismatch. The
rehearsal now reports invalid backup job checksum metadata while database
replacement remains blocked.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/backup/backup.go` | `918e2f6e292229029062336cc41d9b0c0f283d008dee9f8fbfa3b7335561fa7d` |
| `services/manager-api/internal/backup/backup_test.go` | `8e7bd2c7ac74ed7676f3838fdfd9449da50df88e5615ba47195dfb70d87f5e25` |

## Expected-Red Proof

Before the implementation, the focused Dockerized regression failed because
restore rehearsal treated malformed expected backup job checksum metadata as an
archive checksum mismatch:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup -run TestRehearseRestoreArchiveFailsMalformedExpectedArchiveChecksum -count=1 -v
```

Result: expected failure. The rehearsal returned
`backup archive checksum verification failed` with an archive checksum mismatch
warning.

## Verification

Passed after the fix:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup -run 'Test(RehearseRestoreArchiveFailsMalformedExpectedArchiveChecksum|RehearseRestoreArchiveFailsMalformedManifestArchiveChecksum|RehearseRestoreArchiveFailsMalformedManifestArtifactChecksum|PlanRestoreBlocksInvalidBackupJobArchiveChecksum|PlanRestoreBlocksMalformedArchiveChecksum)' -count=1 -v
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup -count=1
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'Backup|Restore|Support' -count=1
make test-manager
make fmt-check
make secret-scan
git diff --check
make contract-check-strict
python3 scripts/quality/check_hexshield_contract_candidate.py
python3 scripts/quality/validate_tracker.py
make docs-check
python3 scripts/quality/update_active_execution_index.py --validate-only
```

Result: pass.

## Remaining Gates

This is bounded non-destructive restore rehearsal metadata hardening only.
PostgreSQL/WAL PITR restore, destructive isolated restore target execution,
recovery epoch assignment after destructive restore, post-restore
Manager/PowerDNS reconciliation, stale-writer rejection after restored database
state, forward recovery generation, production backup custody, clean-target
`HDNS-T0398`, independent UAT, release, and GA remain open. `HDNS-B0014` and
`HDNS-S005` remain In Progress.
