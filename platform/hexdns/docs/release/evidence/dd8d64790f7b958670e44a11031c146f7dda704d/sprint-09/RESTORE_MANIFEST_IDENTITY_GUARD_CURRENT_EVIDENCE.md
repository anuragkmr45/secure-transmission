---
title: Restore Manifest Identity Guard Evidence
status: current
scope: HDNS-B0014 bounded restore preflight hardening
source_commit: 687c848ee75de91240921e3ba55de8b32095b8e5
evidence_date: 2026-07-28
---

# Restore Manifest Identity Guard Evidence

Source commit `687c848ee75de91240921e3ba55de8b32095b8e5` makes restore planning
and restore archive rehearsal validate top-level backup manifest identity before
any restore plan can treat manifest verification as ready, and before rehearsal
continues into archive/artifact verification.

The guard fails closed for malformed or non-current identity metadata:

- `product` must identify `HexDNS Airgap`.
- `productVersion` must be present, bounded, trimmed, and free of control
  characters.
- `backupNumber` must be present and use the `BKP-` identity.
- `createdAt` must be a canonical UTC RFC3339 timestamp.
- `kind` must be one of the restorable backup kinds.
- `encryptionStatus` must be one of the supported backup encryption states.

## Verification

- Expected-red Dockerized focused regression failed before implementation because
  `PlanRestore` left `verify-manifest` planned for malformed manifest identity
  and `RehearseRestoreArchive` succeeded with `product=AegisDNS Airgap`.
- Focused Dockerized restore identity regressions pass:
  `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup -run 'TestPlanRestoreBlocksInvalidManifestIdentity|TestRehearseRestoreArchiveFailsInvalidManifestIdentity' -count=1 -v`.
- Full Dockerized backup package regression passes:
  `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup -count=1`.
- Dockerized Manager backup/restore API subset passes:
  `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'Test(Backup|Restore).*' -count=1`.
- `make test-manager` passes.
- Source-standard gates pass: `make fmt-check`, `make secret-scan`, and
  `git diff --check`.

## Remaining Scope

This is bounded non-destructive restore preflight hardening only. PostgreSQL/WAL
PITR restore, destructive isolated restore target execution, recovery epoch
assignment after destructive restore, post-restore Manager/PowerDNS
reconciliation, stale-writer rejection after restored database state, forward
recovery generation, production backup custody, clean-target HDNS-T0398,
independent UAT, release, and GA remain open.
