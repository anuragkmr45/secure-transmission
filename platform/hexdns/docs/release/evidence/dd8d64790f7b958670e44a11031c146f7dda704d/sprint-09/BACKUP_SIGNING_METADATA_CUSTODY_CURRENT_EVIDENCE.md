# Backup Signing Metadata Custody Current Evidence

Scope: M4 backup/restore maturity increment for desired-state signing-key metadata backup custody and restore rehearsal. This proves portable Manager backups retain public signing custody status without embedding local signing key files, and restore rehearsal rejects tampered signing metadata that contains private or local key-custody material. It is not production key ceremony completion, HSM custody, PostgreSQL WAL/PITR restore, destructive database replacement, or production DR certification.

## Current Behavior

- `metadata/signing-key-metadata.json` in Manager backup archives contains signer public custody state:
  - enabled/disabled state;
  - signing status;
  - active signing key ID;
  - trusted public key count;
  - overlap key count.
- The public backup API regression creates a real desired-state signer, creates a backup through `POST /api/v1/backups`, reads `metadata/signing-key-metadata.json` from the generated archive, and proves:
  - active key ID and public custody counts are present;
  - private key file paths are absent;
  - public key file paths are absent;
  - private key or key-material fields are absent.
- Restore archive rehearsal now rejects signing-key metadata containing local/private key custody fields or sensitive private-key payload strings before any destructive database replacement path is available.
- Public signing metadata remains accepted by restore rehearsal when consistency checks pass.
- The public restore API regression now tampers a real backup archive with both unredacted TSIG metadata and private signing-key metadata, submits `POST /api/v1/restores`, and proves the API creates a failed dry-run restore job after replay-safety passes while preserving the database-replacement blocked boundary and not leaking raw TSIG or private-key payload material in the response.

## Verification

Passed:

- Focused Dockerized restore signing metadata custody regressions:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup -run 'TestRehearseRestoreArchive(FailsPrivateSigningKeyMetadata|AcceptsPublicSigningKeyMetadata)' -count=1 -v`
- Focused Dockerized public backup signing metadata archive regression:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestBackupSigningKeyMetadataExcludesKeyCustodyMaterial' -count=1 -v`
- Focused Dockerized public restore API signing metadata custody regression:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestRestoreCreateFailsInvalidRecoveryMetadataPreflight' -count=1 -v`
- Full Dockerized backup package regression:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup -count=1`
- Dockerized Manager backup/restore/support API subset:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestBackup|TestRestore|TestSupportBundle' -count=1`
- Full Manager regression:
  - `make test-manager`
- Static and hygiene gates:
  - `make fmt-check`
  - `python3 scripts/quality/validate_tracker.py`
  - `make docs-check`
  - `make secret-scan`
  - `git diff --check`
  - `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/update_active_execution_index.py --validate-only`

## Reviewed Source

- Baseline source before backup custody slice: `52677bde`
- Baseline source before public restore API reinforcement: `e2aa5ee8`
- Pending slice files:
  - `services/manager-api/internal/backup/backup.go`
  - `services/manager-api/internal/backup/backup_test.go`
  - `services/manager-api/internal/api/backup_test.go`

## Remaining Limits

- No production signing-key ceremony, HSM custody, or hardware-backed key lifecycle qualification.
- No PostgreSQL physical backup, WAL archiving, or PITR restore.
- No isolated destructive restore target or controlled production cutover.
- No Manager collection of Agent local journal bytes.
- No recovery epoch assignment after destructive database restore.
- No post-restore Manager/PowerDNS/independent authoritative reconciliation execution.
- No stale-writer rejection proven after a destructive restored database state.
- No actual forward recovery generation after restore.

HDNS-B0014 remains In Progress.
