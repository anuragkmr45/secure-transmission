---
title: Restore artifact checksum grammar guard evidence
status: current-source evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0014, HDNS-S005]
---

# Restore Artifact Checksum Grammar Guard Evidence

Source commit: `cf52ceaa4b13d920664a2be651074050416c07d3`

## Summary

Restore archive rehearsal now rejects malformed backup manifest artifact
checksums before archive traversal and artifact matching. This aligns rehearsal
with restore planning: manifest artifact checksums must be exact SHA-256 hex
without padding or malformed characters.

Before this change, a malformed artifact checksum could reach archive matching
and fail only as a generic checksum mismatch. The rehearsal now classifies the
problem as invalid manifest artifact metadata while database replacement remains
blocked.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/backup/backup.go` | `5c2a52c2ccd8c5c7817bfb070de60818276defa06ea6b0341967c0134facc330` |
| `services/manager-api/internal/backup/backup_test.go` | `30d3fddab725bdfc714a58efdac2f3888b227b8c044cc00a9485cb73a377e0ed` |

## Expected-Red Proof

Before the implementation, the focused Dockerized regression failed because
restore rehearsal treated malformed artifact checksum metadata as an archive
artifact mismatch instead of invalid manifest metadata:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup -run TestRehearseRestoreArchiveFailsMalformedManifestArtifactChecksum -count=1 -v
```

Result: expected failure. The rehearsal returned
`backup archive artifact does not match manifest` with a checksum mismatch
warning.

## Verification

Passed after the fix:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup -run 'Test(RehearseRestoreArchiveFailsMalformedManifestArtifactChecksum|RehearseRestoreArchiveFailsNegativeManifestArtifactSize|RehearseRestoreArchiveFailsPaddedManifestArtifactPath|RehearseRestoreArchiveFailsManifestArtifactNamePathMismatch|PlanRestoreBlocksInvalidArtifactMetadata)' -count=1 -v
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup -count=1
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'Backup|Restore|Support' -count=1
make test-manager
make fmt-check
make secret-scan
git diff --check
python3 scripts/quality/validate_tracker.py
make docs-check
python3 scripts/quality/update_active_execution_index.py --validate-only
make contract-check-strict
python3 scripts/quality/check_hexshield_contract_candidate.py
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
