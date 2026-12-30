---
title: Restore artifact kind plan guard evidence
scope: HDNS-CODEX-M4 backup/restore plan metadata hardening
source_commit: d79185e31f0ab0588b48a98151d91873a55da968
---

# Restore Artifact Kind Plan Guard Evidence

Scope: HDNS-CODEX-M4 backup/restore plan metadata hardening. This slice makes restore planning reject contradictory declared artifact kinds for required replay-safety and recovery metadata manifest entries. It does not implement destructive database replacement, PostgreSQL/WAL PITR, isolated restore target execution, recovery reconciliation, or production DR certification.

## Behavior

- `manager/zone-desired-states.json` and `manager/node-desired-states.json` block `verify-replay-safety-metadata` when they declare a non-`restore-safety-state` kind.
- Required recovery metadata paths block `verify-recovery-metadata-artifacts` when they declare the wrong kind, including Agent journal policy, post-restore reconciliation policy, audit, TSIG, DNSSEC and signing-key metadata artifacts.
- Legacy no-kind fixtures remain rehearsal-compatible; this guard rejects contradictory declared kind metadata without moving content validation out of archive rehearsal.

## Verification

- Expected-red before implementation: `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup -run '^TestPlanRestoreBlocksMismatchedRecoveryMetadataArtifactKind$' -count=1 -v` failed because a manifest that labelled `metadata/agent-journal-backup-policy.json` as `manager-state` still left `verify-recovery-metadata-artifacts` planned.
- Focused after implementation: `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup -run 'TestPlanRestoreBlocksMismatchedRecoveryMetadataArtifactKind|TestPlanRestoreRequiresRecoveryMetadataArtifacts|TestPlanRestoreBlocksInvalidBackupJobArchiveChecksum|TestRehearseRestoreArchiveFailsNonExactRecoveryPolicyLists' -count=1 -v` passed.
- Backup package: `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup -count=1` passed.
- Adjacent API subset: `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'Test(Backup|Restore|SupportBundle)' -count=1` passed.
- Manager gate: `make test-manager` passed.
- Source gates before evidence sync passed: `make fmt-check`, `git diff --check`, `python3 scripts/quality/update_active_execution_index.py --validate-only`, `make secret-scan`, `make contract-check-strict`, and `make tracker-check`.
- Pre-sync `make docs-check` failed only on reviewed-hash drift for `services/manager-api/internal/backup/backup.go` and `services/manager-api/internal/backup/backup_test.go`.

## Reviewed Hashes

- `services/manager-api/internal/backup/backup.go`: `ba35b7e5f718261c3c45790e2d918c0499e51d849afccdbfbf1fb48c819cca39`
- `services/manager-api/internal/backup/backup_test.go`: `a3e59fe1bd7275eca7514c5444c3514de228996e60c69f7e0c5911be24b1eddc`

## Remaining Gaps

This is bounded Manager restore-plan source-test hardening only. PostgreSQL/WAL PITR restore, destructive isolated restore target execution, recovery epoch assignment, post-restore Manager/PowerDNS reconciliation, stale-writer rejection after restored database state, forward recovery generation, production backup custody, clean-target HDNS-T0398, external acceptance, UAT, release, and GA remain open external or later Codex gates.
