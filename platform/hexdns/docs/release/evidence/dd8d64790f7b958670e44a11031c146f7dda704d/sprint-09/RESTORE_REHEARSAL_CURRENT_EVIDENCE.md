# Restore Rehearsal Current Evidence

Commit under test: `0e109d06220d557b83156d1a062f90cfd6e74e87`.

Scope: M4 backup/restore maturity increment. This is a non-destructive restore rehearsal for portable HexDNS backup archives. It is not PostgreSQL PITR, not database replacement, not PowerDNS database restore, and not production DR certification.

## Implemented Behavior

- `POST /api/v1/restores` remains disabled by default and returns `RESTORE_DISABLED`.
- With `HEXDNS_ENABLE_RESTORE=true`, `POST /api/v1/restores` creates a dry-run restore job that:
  - verifies the backup archive SHA-256 checksum;
  - opens the backup tar.gz archive;
  - verifies every archive entry is a regular safe relative path;
  - matches every archive entry to the manifest;
  - verifies artifact size and SHA-256 checksum;
  - inspects verified `manager/zone-desired-states.json` and `manager/node-desired-states.json` restore-safety artifacts when present;
  - records `replaySafetyPreflight` with desired-state generation/hash counts, node desired-state generation counts, zone-delivery fence count, maximum zone epoch, recovery epoch, and fencing token;
  - records current Manager high-water comparison fields for zone/node desired-state counts, maximum generations, zone epoch, recovery epoch, and fencing token;
  - blocks stale-backup replay when current Manager desired-state generation, epoch, or fencing-token high-water exceeds the backup metadata, returning a failed dry-run restore job with `staleRestoreBlocked=true`;
  - reports `replaySafetyPreflight.status=blocked` when those metadata artifacts are absent or incomplete, without treating the archive integrity rehearsal itself as failed;
  - records `status=succeeded`, `rehearsal=true`, `archiveChecksumValid=true`, `artifactCount`, and `verifiedArtifacts` when all artifacts match.
- Backup creation now includes compact restore-safety artifacts for zone desired-state generation/hash and node desired-state generation/fence epoch/token metadata. These artifacts deliberately exclude full rendered node configuration and other backup content that may contain secret-like keys.
- Encrypted archives remain unreadable as plaintext tar.gz on disk; with the configured backup encryption key available, restore rehearsal verifies the encrypted archive checksum, decrypts the archive in memory, verifies the decrypted tar.gz artifacts against the manifest, and records `decryptedArchiveValid=true`.
- Encrypted archives still fail closed before artifact verification when the configured backup encryption key is unavailable or mismatched.
- Restore plans still return `CanExecute=false`; database replacement and service restart steps stay blocked.

## Verification

Passed:

- `bash -n scripts/dev/lab-restore-plan-smoke.sh`
- `bash -n scripts/dev/encrypted-backup-smoke.sh`
- `make restore-plan-smoke`
- `make encrypted-backup-smoke`
- Dockerized focused Go tests:
  - `go test ./internal/backup ./internal/api -run 'Test(WriteArchiveVerifyAndTamper|RehearseRestoreArchive|BackupCreateVerifyAndRestoreDisabledByDefault|RestoreCreateWhenEnabledRunsArchiveRehearsal|RestoreCreateWhenEnabledRehearsesEncryptedArchiveWithConfiguredKey|BackupRestoreSupportPostEndpointsRejectUnsupportedQueryBeforeMutation)' -count=1`
  - `go test ./internal/api -run TestRestoreCreateBlocksStaleBackupReplayAgainstCurrentDesiredState -count=1 -v`
  - `go test ./internal/api -run 'Test(Backup|Restore|SupportBundle)' -count=1 -v`
- `make contract-check-strict`
- `make docs-check`
- `make tracker-check`
- `make fmt-check`
- `make test-manager`
- `make secret-scan`
- `git diff --check`

The lab smoke created one backup under default restore-disabled Manager configuration, verified that restore execution returned `RESTORE_DISABLED`, restarted only the project `manager-api` container with `HEXDNS_ENABLE_RESTORE=true`, created a fresh backup in that enabled container, and verified a `202` dry-run restore job with `status=succeeded`, `rehearsal=true`, `archiveChecksumValid=true`, and the destructive database-replacement boundary in the response.

The encrypted-backup smoke runs Manager with backup encryption and restore rehearsal explicitly enabled, verifies that the encrypted archive is not readable as plaintext tar.gz, verifies the encrypted archive checksum, and verifies a dry-run restore job with `archiveChecksumValid=true`, `decryptedArchiveValid=true`, `rehearsal=true`, and the destructive database-replacement boundary in the response.

Focused current-worktree tests additionally prove a synthetic archive with complete restore-safety metadata returns `replaySafetyPreflight.status=passed` and the expected max generation/epoch/token summary, while ordinary archives without that metadata report a blocked preflight instead of silently implying post-restore replay safety. The current stale-backup regression takes a fenced desired-state backup, advances the Manager zone desired generation, then verifies restore rehearsal returns `status=failed`, `replaySafetyPreflight.currentStateChecked=true`, `staleRestoreBlocked=true`, and preserves the destructive database-replacement boundary.

## Remaining Gaps

- No PostgreSQL physical backup, WAL archiving, or PITR restore.
- No isolated restore target or controlled cutover.
- No recovery epoch assignment after database restore.
- No destructive database replacement or isolated restore target; stale backup rejection is currently a non-destructive preflight against live Manager high-water state.
- No stale-writer rejection after a destructive restored database state.
- No post-restore Manager/PowerDNS reconciliation.
- No measured RTO/RPO.
- No production encrypted restore custody ceremony or independent key-recovery acceptance.
