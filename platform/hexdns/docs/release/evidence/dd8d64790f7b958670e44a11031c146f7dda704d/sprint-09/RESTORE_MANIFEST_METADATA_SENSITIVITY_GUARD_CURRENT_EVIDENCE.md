# Restore Manifest Metadata Sensitivity Guard Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0014, HDNS-S005

Source commit: 80a4e9202c9d2b8b097df7ff7c4bf6bb0bac4ef8

Reviewed source file hashes:

- `services/manager-api/internal/backup/backup.go`: `0463a93414104cdac3b2d99b0d409edaba0642e73f008e177d6647a53a660f99`
- `services/manager-api/internal/backup/backup_test.go`: `adaa73ac5e5b87d83cd424160767d5dcd6eba505465c8917fc0479a7823023ea`

## Summary

Restore planning and restore archive rehearsal now reject unredacted sensitive top-level backup manifest metadata keys and values before treating a backup manifest as restorable. The guard recursively inspects manifest `metadata` and reports warnings for sensitive field names such as `apiToken` or private-key-looking values nested under otherwise benign names.

Benign generated manifest metadata remains accepted, including `format`, `restoreExecutionDefault`, `backupEncryptionMode`, and `backupEncryptionKeyId`.

This is bounded restore preflight and rehearsal hardening. Database replacement remains blocked; PostgreSQL/WAL PITR restore, destructive isolated restore target execution, recovery epoch assignment, post-restore Manager/PowerDNS reconciliation, stale-writer rejection after restored database state, forward recovery generation, clean-target T0398, independent UAT, release, and GA remain open.

## Expected-Red Proof

Command:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup -run 'Test(PlanRestoreBlocksInvalidManifestIdentity|PlanRestoreAcceptsBenignManifestMetadata|RehearseRestoreArchiveFailsSensitiveManifestMetadata)' -count=1 -v
```

Result before implementation:

- `TestPlanRestoreBlocksInvalidManifestIdentity/metadata_secret_field` failed because `verify-manifest` remained planned.
- `TestPlanRestoreBlocksInvalidManifestIdentity/metadata_private_value` failed because `verify-manifest` remained planned.
- `TestRehearseRestoreArchiveFailsSensitiveManifestMetadata/secret_field` failed because archive rehearsal succeeded.
- `TestRehearseRestoreArchiveFailsSensitiveManifestMetadata/nested_private_value` failed because archive rehearsal succeeded.
- `TestPlanRestoreAcceptsBenignManifestMetadata` passed, preserving compatibility for benign generated metadata.

## Verification

Commands passed after implementation:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup -run 'Test(PlanRestoreBlocksInvalidManifestIdentity|PlanRestoreAcceptsBenignManifestMetadata|RehearseRestoreArchiveFailsSensitiveManifestMetadata|RehearseRestoreArchiveFailsInvalidManifestIdentity)' -count=1 -v
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup -count=1
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'Backup|Restore|Support' -count=1
make test-manager
make fmt-check
make secret-scan
git diff --check
make contract-check-strict
python3 scripts/quality/check_hexshield_contract_candidate.py
```

Post-source-commit cleanup scans found no matching transient files or project Docker containers, volumes, networks, or images to remove.
