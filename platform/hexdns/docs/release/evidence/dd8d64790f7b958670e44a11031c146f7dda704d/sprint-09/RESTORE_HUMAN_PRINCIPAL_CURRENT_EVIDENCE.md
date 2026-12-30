# Restore Human Principal Current Evidence

Commit under test: current worktree after `ce1a81d9`.

Scope: M4 security-lifecycle increment for restore mutations. This hardens the current non-destructive restore rehearsal lane. It does not implement PostgreSQL PITR, destructive database restore, or production DR certification.

## Implemented Behavior

- `POST /api/v1/restores` still requires `backups:write`, and now additionally requires a human user principal before restore creation reaches the handler.
- `POST /api/v1/restores/{id}/cancel` still requires `backups:write`, and now additionally requires a human user principal before restore cancellation reaches the handler.
- API tokens with `backups:write` receive a generic `403 FORBIDDEN` and a redacted `authz.human_principal_required` audit event.
- Machine-principal restore creation is denied before restore job creation.
- Machine-principal restore cancellation is denied before restore job status mutation.

## Verification

Passed:

- Dockerized focused Go tests:
  - `go test ./internal/api -run "TestRestore(CreateWhenEnabledRunsArchiveRehearsal|CreateRejectsMachinePrincipalBeforeRestoreJob|CancelRejectsMachinePrincipalBeforeMutation)|TestBackupCreateVerifyAndRestoreDisabledByDefault" -count=1`

## Remaining Gaps

- No PostgreSQL physical backup, WAL archiving, or PITR restore.
- No isolated restore target or controlled cutover.
- No recovery epoch assignment after database restore.
- No stale-generation or stale-writer rejection after restored database state.
- No post-restore Manager/PowerDNS reconciliation.
- No production step-up ceremony or independent operator UAT for restore.
