---
title: Restore artifact kind grammar guard evidence
status: current-source evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0014, HDNS-S005]
---

# Restore Artifact Kind Grammar Guard Evidence

Source commit: `bf5fbb3452565a32ad7cda279780c550803d80d3`

## Summary

Restore planning and restore archive rehearsal now reject malformed backup
manifest artifact `kind` metadata when it is present. Artifact kind metadata
must use the same bounded printable, unpadded text grammar as other restore
manifest identity fields. Empty kind remains accepted for compatibility with
older manifests, but padded or control-character kind values fail closed before
restore rehearsal can be treated as verified.

Before this change, a manifest artifact with a padded kind value was accepted by
archive rehearsal. The rehearsal now reports invalid artifact metadata while
database replacement remains blocked.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/backup/backup.go` | `79a70b901b1c00d33b430bfed74b331ff5065aaa1afeaf50de13a25250fd4c1c` |
| `services/manager-api/internal/backup/backup_test.go` | `b4ccd0dcc2ae928ad22898e9ab9c0d806f5403b1214791fe0c6116c64dafb602` |

## Expected-Red Proof

Before the implementation, the focused Dockerized regression failed because a
backup manifest artifact with padded kind metadata was accepted by archive
rehearsal:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup -run 'Test(PlanRestoreBlocksInvalidArtifactMetadata/padded_kind|RehearseRestoreArchiveFailsInvalidManifestArtifactKind)' -count=1 -v
```

Result: expected failure. The rehearsal returned `succeeded` for the padded
artifact kind.

## Verification

Passed after the fix:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup -run 'Test(PlanRestoreBlocksInvalidArtifactMetadata|RehearseRestoreArchiveFailsInvalidManifestArtifactKind|RehearseRestoreArchiveFailsMalformedManifestArtifactChecksum|RehearseRestoreArchiveFailsMalformedManifestArchiveChecksum|RehearseRestoreArchiveFailsMalformedExpectedArchiveChecksum)' -count=1 -v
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
