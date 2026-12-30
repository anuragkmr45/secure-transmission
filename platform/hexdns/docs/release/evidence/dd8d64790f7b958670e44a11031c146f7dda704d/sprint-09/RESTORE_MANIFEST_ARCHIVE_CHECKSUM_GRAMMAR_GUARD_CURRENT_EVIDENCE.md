---
title: Restore manifest archive checksum grammar guard evidence
status: current-source evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0014, HDNS-S005]
---

# Restore Manifest Archive Checksum Grammar Guard Evidence

Source commit: `32f177ac2653d23625b9bf39a3775e0d62876705`

## Summary

Restore archive rehearsal now rejects malformed top-level backup manifest
archive checksum metadata before comparing it with the computed archive
checksum or traversing archive artifacts. This aligns rehearsal with restore
planning: optional manifest archive checksum metadata, when present, must be
exact SHA-256 hex without padding or malformed characters.

Before this change, a malformed manifest archive checksum could reach the
comparison branch and fail only as a generic manifest/archive mismatch. The
rehearsal now classifies the problem as invalid manifest checksum metadata
while database replacement remains blocked.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/backup/backup.go` | `6e94f1c9bf5403094b9e181258a22e38ca0756da1252888f59047b4f5f5d0c66` |
| `services/manager-api/internal/backup/backup_test.go` | `1c650e8b0a239e31ab3d68894c0985734d83a33eeaa349598be26e975036df9e` |

## Expected-Red Proof

Before the implementation, the focused Dockerized regression failed because
restore rehearsal treated malformed manifest archive checksum metadata as an
archive checksum mismatch instead of invalid manifest metadata:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup -run TestRehearseRestoreArchiveFailsMalformedManifestArchiveChecksum -count=1 -v
```

Result: expected failure. The rehearsal returned
`backup manifest checksum metadata does not match archive` with a checksum
mismatch warning.

## Verification

Passed after the fix:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup -run 'Test(RehearseRestoreArchiveFailsMalformedManifestArchiveChecksum|RehearseRestoreArchiveFailsMalformedManifestArtifactChecksum|RehearseRestoreArchiveFailsNegativeManifestArtifactSize|RehearseRestoreArchiveFailsPaddedManifestArtifactPath|RehearseRestoreArchiveFailsManifestArtifactNamePathMismatch|PlanRestoreBlocksMalformedArchiveChecksum|PlanRestoreBlocksInvalidArtifactMetadata)' -count=1 -v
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
