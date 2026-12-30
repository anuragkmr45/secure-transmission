# Restore Plan Recovery Metadata Current Evidence

Commit under test: `1ae29d774b35a4245620136c858592e316927f92`.

Scope: M4 backup/restore maturity increment. This makes restore planning inspect the backup manifest for recovery metadata artifacts before presenting a restore path. It is not PostgreSQL PITR, not destructive database restore, not Agent local-journal capture, and not post-restore reconciliation.

## Implemented Behavior

- `PlanRestore` now checks whether the backup manifest includes required restore recovery metadata artifacts:
  - `manager/zone-desired-states.json`
  - `manager/node-desired-states.json`
  - `manager/audit-events.json`
  - `manager/tsig-keys.json`
  - `manager/dnssec-status.json`
  - `manager/dnssec-keys.json`
  - `manager/dnssec-trust-anchors.json`
  - `metadata/signing-key-metadata.json`
  - `metadata/agent-journal-backup-policy.json`
- Restore plans now return `verify-recovery-metadata-artifacts` as `planned` for current backups that include those artifacts, or `blocked` with a missing-artifact warning for legacy or incomplete backups.
- Restore plans now mark `verify-replay-safety-metadata` as `blocked` when the replay-safety desired-state artifacts are absent.
- Restore plans now expose explicit blocked gates for:
  - `assign-recovery-epoch`
  - `restore-reconciliation`
  - `reject-stale-writers-after-restore`
  - `forward-recovery-generation`
- `POST /api/v1/restores/plan` keeps `canExecute=false` and `dryRun=true`; the new plan steps make the remaining destructive restore and forward-recovery work visible without claiming production restore readiness.

## Verification

Passed:

- Dockerized focused Go test:
  - `go test ./internal/backup -count=1 -v`
- Dockerized public API backup/restore/support subset:
  - `go test ./internal/api -run 'Test(Backup|Restore|SupportBundle)' -count=1 -v`
- `make test-manager`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`

The backup package regression proves a legacy manifest with only replay-safety artifacts keeps replay-safety verification planned but blocks recovery metadata verification with a warning. The same test proves a complete manifest allows the recovery metadata step to stay planned while the destructive restore gates remain blocked. The API regression creates a backup through the public Manager API and verifies `/api/v1/restores/plan` exposes `verify-recovery-metadata-artifacts=planned`, keeps `forward-recovery-generation=blocked`, and does not warn about missing recovery metadata for current backups.

## Remaining Gaps

- No PostgreSQL physical backup, WAL archiving, or PITR restore.
- No isolated destructive restore target or controlled cutover.
- No database replacement.
- No Agent local journal bytes are collected by Manager backup archives.
- No recovery epoch assignment after destructive database restore.
- No post-restore Manager/PowerDNS reconciliation.
- No stale-writer rejection after a destructive restored database state.
- No actual forward recovery generation after restore.
- No measured RTO/RPO.
- No production backup custody ceremony or independent restore acceptance.
