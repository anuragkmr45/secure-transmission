---
title: Restore artifact identity grammar guard evidence
status: current-source evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0014, HDNS-S005]
---

# Restore Artifact Identity Grammar Guard Evidence

Source commit: `023bc7b4923cd525b9b52ad09648c06dfe8a2a4c`

## Summary

Restore planning and restore archive rehearsal now reject malformed optional
backup manifest artifact identity metadata. Artifact `id` and `backupId`, when
present, must be bounded printable unpadded text; artifact `createdAt`, when
present, must be canonical UTC RFC3339. Empty values remain accepted for
compatibility with older manifests.

Before this change, padded artifact IDs and malformed artifact timestamps were
accepted by archive rehearsal. Rehearsal now reports invalid artifact metadata
while database replacement remains blocked.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/backup/backup.go` | `8497a8f49df4cffe3413800719507d8a97bd126d6c3a988eed924f378e7f1e84` |
| `services/manager-api/internal/backup/backup_test.go` | `1dbd3d1c316e8fd9147b5fbe1bda1ba7fdefc48b55e242df370002e7ecc01399` |

## Expected-Red Proof

Before the implementation, the focused Dockerized regression failed because
restore rehearsal accepted padded artifact `id`, padded artifact `backupId`,
and malformed artifact `createdAt` metadata:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup -run 'Test(PlanRestoreBlocksInvalidArtifactMetadata/(padded_id|padded_backup_id|malformed_created_at)|RehearseRestoreArchiveFailsInvalidManifestArtifactIdentityMetadata)' -count=1 -v
```

Result: expected failure. The rehearsal returned `succeeded` for padded ID,
padded backup ID, and malformed artifact creation timestamp cases.

## Verification

Passed after the fix:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup -run 'Test(PlanRestoreBlocksInvalidArtifactMetadata|RehearseRestoreArchiveFailsInvalidManifestArtifactIdentityMetadata|RehearseRestoreArchiveFailsInvalidManifestArtifactKind|RehearseRestoreArchiveFailsMalformedManifestArtifactChecksum)' -count=1 -v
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
