---
title: Restore Artifact Size Guard Evidence
status: current
scope: HDNS-B0014 bounded restore preflight hardening
source_commit: 1fbbbe49d17e8112c98f300132a04b527859441c
evidence_date: 2026-07-28
---

# Restore Artifact Size Guard Evidence

Source commit `1fbbbe49d17e8112c98f300132a04b527859441c` makes restore
planning and restore archive rehearsal reject backup manifests whose artifact
metadata contains negative `sizeBytes`.

Before this guard, a negative manifest artifact size could leave
`verify-manifest` planned and could bypass the rehearsal size comparison while
checksum verification still passed. After the guard, malformed artifact size
metadata blocks restore planning and fails archive rehearsal before the
non-destructive restore can be reported as verified.

## Verification

- Expected-red Dockerized focused regression failed before implementation
  because `PlanRestore` left `verify-manifest` planned for a manifest artifact
  with `sizeBytes=-1`, and `RehearseRestoreArchive` succeeded with the same
  negative artifact-size metadata.
- Focused Dockerized restore artifact-size regressions pass:
  `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup -run 'TestPlanRestoreBlocksInvalidArtifactMetadata/negative_size|TestRehearseRestoreArchiveFailsNegativeManifestArtifactSize' -count=1 -v`.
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
