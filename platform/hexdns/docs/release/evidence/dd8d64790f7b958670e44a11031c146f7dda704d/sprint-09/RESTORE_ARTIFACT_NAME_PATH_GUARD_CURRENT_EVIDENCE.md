---
title: Restore Artifact Name Path Guard Evidence
status: current
scope: HDNS-B0014 bounded restore preflight hardening
source_commit: 91fc6fcbc07ef874fae4d9b53eea58f763bdf641
evidence_date: 2026-07-28
---

# Restore Artifact Name Path Guard Evidence

Source commit `91fc6fcbc07ef874fae4d9b53eea58f763bdf641` makes restore
planning and restore archive rehearsal reject backup manifest artifacts whose
`name` and `path` fields disagree when both are present.

Before this guard, restore validation trusted `path` and ignored a conflicting
`name`, so contradictory artifact identity could still leave
`verify-manifest` planned and allow archive rehearsal to succeed. After the
guard, generated manifests with matching `name` and `path` remain valid, while
conflicting artifact identity fails closed as invalid manifest metadata.

## Verification

- Expected-red Dockerized focused regression failed before implementation
  because `PlanRestore` left `verify-manifest` planned for a manifest artifact
  whose `name` and `path` disagreed, and `RehearseRestoreArchive` succeeded
  while ignoring the conflicting `name`.
- Focused Dockerized restore artifact identity regressions pass:
  `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup -run 'TestPlanRestoreBlocksInvalidArtifactMetadata/name_path_mismatch|TestRehearseRestoreArchiveFailsManifestArtifactNamePathMismatch' -count=1 -v`.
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
