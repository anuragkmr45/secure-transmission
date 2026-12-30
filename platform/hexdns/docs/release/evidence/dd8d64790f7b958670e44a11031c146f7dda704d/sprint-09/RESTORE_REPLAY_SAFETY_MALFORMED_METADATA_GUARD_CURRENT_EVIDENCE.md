# Restore Replay-Safety Malformed Metadata Guard Evidence

Scope: M4 backup/restore maturity increment for non-destructive restore rehearsal. This hardens restore archive rehearsal when replay-safety artifacts are present but malformed. It is not PostgreSQL WAL/PITR restore, not destructive database replacement, not isolated restore-target evidence, and not production DR certification.

## Current Behavior

- `RehearseRestoreArchive` now fails the rehearsal when present replay-safety artifacts cannot be parsed as valid JSON.
- Malformed `manager/zone-desired-states.json` or `manager/node-desired-states.json` no longer produces a successful restore rehearsal merely because archive checksums and manifest artifact hashes match.
- The failed rehearsal preserves `replaySafetyPreflight.status=blocked`, preflight warnings, and the destructive boundary message that database replacement remains blocked.
- Empty replay-safety snapshots for a Manager with no governed desired-state history remain compatible with existing non-destructive rehearsal behavior; this guard targets corrupted replay-safety artifacts.

## Expected-Red

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup ./internal/api -run 'TestRehearseRestoreArchiveFailsBlockedReplaySafetyMetadata|TestRestoreCreateFailsBlockedReplaySafetyPreflight' -count=1`
- Before implementation, `TestRehearseRestoreArchiveFailsBlockedReplaySafetyMetadata` failed because a restore rehearsal with malformed replay-safety JSON returned `status=succeeded` while the replay-safety preflight was `blocked`.

## Verification

- Focused Dockerized restore replay-safety regression passed after implementation:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup ./internal/api -run 'TestRehearseRestoreArchiveFailsBlockedReplaySafetyMetadata|TestRestoreCreateFailsBlockedReplaySafetyPreflight' -count=1`
- Affected restore compatibility regressions passed after narrowing the guard to malformed JSON:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup ./internal/api -run 'TestRehearseRestoreArchiveFailsBlockedReplaySafetyMetadata|TestRestoreCreateFailsBlockedReplaySafetyPreflight|TestRestoreCreateWhenEnabledRunsArchiveRehearsal|TestRestoreCreateWhenEnabledRehearsesEncryptedArchiveWithConfiguredKey|TestRestoreCancelRejectsMachinePrincipalBeforeMutation|TestRestoreRehearsalMetricsExposeLastSuccess' -count=1`
- Full Manager regression passed:
  - `make test-manager`
- Repository gates passed:
  - `make fmt-check`
  - `make secret-scan`
  - `git diff --check`
  - `python3 scripts/quality/check_hexshield_contract_candidate.py`

## Reviewed Source

- Source commit: `c5e7ff0a3f8f7b19adc318b527b2a0e225ff7a93`
- `services/manager-api/internal/backup/backup.go`: `76ddf1c5fac63942515e4ef0a996d4681a269d233ab278325efa02fcaf299716`
- `services/manager-api/internal/backup/backup_test.go`: `b64540c05b22f1e2b344c60f4aa2ebddbfa6e0568dfa82b616e441cb546acb23`
- `services/manager-api/internal/api/backup_test.go`: `c1c1214712a19f93b704541a5de9f6420bc2e866f7df8967902a231c68cf9f30`

## Cleanup

Pre-commit cleanup audit found no project-scoped HexDNS/lab Docker containers, volumes, networks or images, and no `.hexdns-airgap-work/smoke`, `.hexdns-lab`, Python cache or coverage artifacts.

## Remaining Limits

- No PostgreSQL physical backup, WAL archiving, or PITR restore.
- No isolated destructive restore target or controlled production cutover.
- No recovery epoch assignment after destructive database restore.
- No post-restore Manager/PowerDNS/independent authoritative reconciliation execution.
- No stale-writer rejection proven after a destructive restored database state.
- No actual forward recovery generation after restore.
- No production backup-custody ceremony or independent restore acceptance.

HDNS-B0014 remains In Progress.
