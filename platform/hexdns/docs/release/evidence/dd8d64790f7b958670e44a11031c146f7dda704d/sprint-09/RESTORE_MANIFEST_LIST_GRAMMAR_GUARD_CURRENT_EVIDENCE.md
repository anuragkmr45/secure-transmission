---
title: Restore manifest list grammar guard evidence
status: current-source evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0014, HDNS-S005]
---

# Restore Manifest List Grammar Guard Evidence

Source commit: `6428f7c4804cdda1a22a3c220057eb5113bea669`

## Summary

Restore planning and restore archive rehearsal now reject malformed top-level
backup manifest list metadata. `sections` entries must be bounded printable
unpadded identifiers and must not be duplicated. `warnings` entries must be
bounded printable unpadded text. Empty lists remain accepted for compatibility.

Before this change, padded section entries and control-character warning entries
were accepted by restore planning and archive rehearsal. Rehearsal now reports
invalid manifest identity metadata while database replacement remains blocked.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/backup/backup.go` | `86235e58012202d4a1446eac7d08366a0c5e4db735e0a0792c42b5871887490d` |
| `services/manager-api/internal/backup/backup_test.go` | `69e6ed02bed86b4fe3e4f02fe0c7e8daabe73f93ce0466b69afff631047b41a5` |

## Expected-Red Proof

Before the implementation, the focused Dockerized regression failed because
restore planning left manifest verification planned for malformed list metadata
and archive rehearsal accepted the malformed list entries:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup -run 'Test(PlanRestoreBlocksInvalidManifestIdentity|RehearseRestoreArchiveFailsInvalidManifestListMetadata)' -count=1 -v
```

Result: expected failure. The padded `sections` entry and control-character
`warnings` entry were accepted before implementation.

## Verification

Passed after the fix:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup -run 'Test(PlanRestoreBlocksInvalidManifestIdentity|RehearseRestoreArchiveFailsInvalidManifestListMetadata|RehearseRestoreArchiveFailsInvalidManifestIdentity)' -count=1 -v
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
