# Backup Support Human Principal Current Evidence

Commit under test: current worktree after `6117bda3`.

## Scope

This is an HDNS-M4 security-lifecycle increment for backup and support artifact administration mutations. It hardens backup archive creation, backup archive verification metadata updates, and support-bundle archive creation against machine-principal execution.

This evidence does not change read-only backup, restore, or support-bundle inventory/download routes. Restore creation and cancellation were already guarded separately.

## Implemented Behavior

- `POST /api/v1/backups` still requires `backups:write`, and now also requires a human user principal before backup archive creation, manifest writes, metadata persistence, or route-handler audit append.
- `POST /api/v1/backups/{id}/verify` still requires `backups:write`, and now also requires a human user principal before archive verification result persistence.
- `POST /api/v1/support-bundles` still requires `support:write`, and now also requires a human user principal before support-bundle archive creation, manifest writes, metadata persistence, or route-handler audit append.
- Scoped API tokens receive generic, non-cacheable `403 FORBIDDEN` responses and audited `authz.human_principal_required` denials before those route handlers run.

## Verification

Dockerized focused Go tests:

```sh
docker run --rm -v "$PWD":/work -w /work/services/manager-api golang:1.22-alpine sh -c 'gofmt -w internal/api/server.go internal/api/backup_test.go && go test ./internal/api -run "Test(BackupSupportMutationsRejectMachinePrincipalBeforeStateChange|BackupCreateVerifyAndRestoreDisabledByDefault|RestoreCreateWhenEnabledRunsArchiveRehearsal|SupportBundleCreateReturnsSanitizedManifest|RestoreCreateRejectsMachinePrincipalBeforeRestoreJob|RestoreCancelRejectsMachinePrincipalBeforeMutation|BackupRestoreSupportPostEndpointsRejectUnsupportedQueryBeforeMutation|BackupEndpointsRequireAuth|EncryptedBackupArchive)" -count=1'
```

Result: pass.

## Remaining Gaps

- No production backup archive, encrypted custody, PITR, restore, or support-bundle UAT.
- No destructive restore execution acceptance.
- No production trusted-time, secret, certificate, audit anchoring, or compliance retention acceptance.
