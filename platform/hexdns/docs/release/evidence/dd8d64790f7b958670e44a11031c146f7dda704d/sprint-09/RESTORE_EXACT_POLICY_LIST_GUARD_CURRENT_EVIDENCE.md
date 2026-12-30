---
title: Restore exact policy list guard evidence
scope: HDNS-CODEX-M4 backup/restore recovery metadata hardening
source_commit: f004021880e8d8f85c4ed0cfda8b16bae6d15ab9
---

# Restore Exact Policy List Guard Evidence

Scope: HDNS-CODEX-M4 backup/restore recovery metadata hardening. This slice makes restore archive rehearsal require exact canonical policy lists for Agent journal artifacts and post-restore controls. It does not implement destructive database replacement, PostgreSQL/WAL PITR, isolated restore target execution, recovery reconciliation, or production DR certification.

## Behavior

- `metadata/agent-journal-backup-policy.json` `requiredNodeLocalArtifacts` must contain exactly the canonical five Agent-local recovery artifacts in order.
- `metadata/post-restore-reconciliation-policy.json` `requiredPostRestoreControls` must contain exactly the canonical five post-restore controls in order.
- Extra, missing, malformed, or reordered entries now produce recovery metadata warnings and keep the restore rehearsal failed while preserving the `database replacement remains blocked` boundary.

## Verification

- Expected-red before implementation: `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup -run '^TestRehearseRestoreArchiveFailsNonExactRecoveryPolicyLists$' -count=1 -v` failed because non-exact policy lists still rehearsed successfully.
- Focused after implementation: `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup -run 'TestRehearseRestoreArchiveFailsNonExactRecoveryPolicyLists|TestRehearseRestoreArchiveFailsMalformedRecoveryPolicyListEntries|TestRehearseRestoreArchiveFailsInvalidPostRestoreReconciliationPolicy|TestRehearseRestoreArchiveFailsReorderedPostRestoreProofContract' -count=1 -v` passed.
- Backup package: `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup -count=1` passed.
- Adjacent API subset: `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'Test(Backup|Restore|SupportBundle)' -count=1` passed.
- Manager gate: `make test-manager` passed.
- Source gates before evidence sync passed: `make fmt-check`, `git diff --check`, `python3 scripts/quality/update_active_execution_index.py --validate-only`, `make secret-scan`, `make contract-check-strict`, and `make tracker-check`.
- Pre-sync `make docs-check` failed only on reviewed-hash drift for `services/manager-api/internal/backup/backup.go` and `services/manager-api/internal/backup/backup_test.go`.

## Reviewed Hashes

- `services/manager-api/internal/backup/backup.go`: `ecc73be83999424c7a0c10a9b761547f56f3ff55187904965d8920100fdac358`
- `services/manager-api/internal/backup/backup_test.go`: `53f0add98cae1e78854bc8e872d974c30a22295e62ad18c7d6528e558b444fae`

## Remaining Gaps

This is bounded Manager restore preflight source-test hardening only. PostgreSQL/WAL PITR restore, destructive isolated restore target execution, recovery epoch assignment, post-restore Manager/PowerDNS reconciliation, stale-writer rejection after restored database state, forward recovery generation, production backup custody, clean-target HDNS-T0398, external acceptance, UAT, release, and GA remain open external or later Codex gates.
