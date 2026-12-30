---
title: Restore post-reconciliation policy metadata evidence
status: current-worktree evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0014]
---

# Restore Post-Reconciliation Policy Metadata Evidence

Scope: M4 backup/restore maturity increment for non-destructive restore
rehearsal and restore-plan truth. This adds a portable backup metadata artifact
that records the post-restore controls required before any destructive database
replacement can be considered executable.

## Current Behavior

- Manager-created backup archives now include
  `metadata/post-restore-reconciliation-policy.json`.
- Restore planning treats that artifact as required recovery metadata, beside
  audit, TSIG, DNSSEC, signing-key, Agent journal policy, and replay-safety
  desired-state artifacts.
- The generated policy explicitly keeps database replacement blocked until:
  recovery epoch assignment, Manager/PowerDNS reconciliation, independent
  authoritative observation, stale-writer rejection, and forward recovery
  generation are handled.
- Restore archive rehearsal validates a present post-restore policy as a JSON
  object and fails closed if it omits required boolean controls, policy text, or
  required post-restore control names.
- Public backup creation tests now assert the new artifact is present in current
  backup manifests.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/api/backup.go` | `02278c47f73ea86bf147ca6d82fdc6cddf6f538c9df18c577ede3d80f3589847` |
| `services/manager-api/internal/api/backup_test.go` | `4f90cf1a61f3bdaba7cf2ea12ab6f18a97379e96cc83113895f7a6df47b930e1` |
| `services/manager-api/internal/backup/backup.go` | `6f580822cce4d5155c544848d5ac1506029c3d8b2af8060afd3c21a1c846acb9` |
| `services/manager-api/internal/backup/backup_test.go` | `1178f3ea5736f46d8322645f612b2f8825a5164cc7fabd87d26df126203ed539` |

## Verification

Passed:

- Focused Dockerized backup package regressions:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup -run 'TestRehearseRestoreArchiveFailsInvalidPostRestoreReconciliationPolicy|TestRehearseRestoreArchiveFailsInvalidRecoveryMetadataShape|TestPlanRestoreRequiresRecoveryMetadataArtifacts' -count=1 -v`
- Focused Dockerized public Manager API regressions:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestBackupCreateVerifyAndRestoreDisabledByDefault|TestRestoreCreateFailsBlockedReplaySafetyPreflight|TestRestoreCreateFailsIncompleteReplaySafetyPreflight|TestRestoreCreateFailsInvalidRecoveryMetadataPreflight|TestRestorePlanExposesDestructiveRecoveryObligations' -count=1 -v`
- Full Dockerized backup package regression:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup -count=1`
- Dockerized public Manager backup/restore/support API subset:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestBackup|TestRestore|TestSupportBundle' -count=1`
- Full Manager regression:
  - `make test-manager`
- Formatting, tracker, docs, secret, diff, and active-index gates:
  - `make fmt-check`
  - `python3 scripts/quality/validate_tracker.py`
  - `make docs-check`
  - `make secret-scan`
  - `git diff --check`
  - `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/update_active_execution_index.py`
  - `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/update_active_execution_index.py --validate-only`

## Remaining Limits

- No PostgreSQL physical backup, WAL archiving, or PITR restore.
- No isolated destructive restore target or controlled production cutover.
- No database replacement execution.
- No Manager collection of Agent local journal bytes.
- No recovery epoch assignment after destructive database restore.
- No post-restore Manager/PowerDNS/independent authoritative reconciliation
  execution.
- No stale-writer rejection proven after a destructive restored database state.
- No actual forward recovery generation after restore.
- No measured production RTO/RPO or production DR drill.

HDNS-B0014 remains In Progress.
