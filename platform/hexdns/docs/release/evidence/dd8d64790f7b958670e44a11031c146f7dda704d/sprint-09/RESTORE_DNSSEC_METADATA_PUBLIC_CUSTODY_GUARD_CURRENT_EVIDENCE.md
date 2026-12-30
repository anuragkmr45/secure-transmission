# Restore DNSSEC Metadata Public Custody Guard Current Evidence

Scope: M4 backup/restore maturity increment for non-destructive restore rehearsal. This hardens restore archive rehearsal for DNSSEC recovery metadata by rejecting private-key, secret, key-material, key-file, password, or PIN fields and private-key payload strings in DNSSEC status/key/trust-anchor artifacts. It is not HSM custody approval, DNSSEC production-signing qualification, PostgreSQL WAL/PITR restore, destructive database replacement, or production DR certification.

## Current Behavior

- `RehearseRestoreArchive` still accepts public DNSSEC recovery metadata such as `DNSKEY`, `DS`, key tag, key type, algorithm, status, and trust-anchor publication fields.
- `manager/dnssec-status.json`, `manager/dnssec-keys.json`, and `manager/dnssec-trust-anchors.json` must remain JSON arrays of objects.
- Present DNSSEC recovery metadata now fails restore rehearsal when an entry contains private DNSSEC custody fields such as `privateKey`, `privateKeyFile`, `privateMaterial`, `keyMaterial`, `keyFile`, `secret`, `password`, or `pin`.
- Nested DNSSEC recovery metadata also fails when a string value looks like private key payload material.
- Failures are reported as restore recovery-metadata preflight warnings and retain the destructive boundary message that database replacement remains blocked.

## Verification

Passed:

- Focused Dockerized DNSSEC recovery metadata regressions:
  - `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/backup -run 'TestRehearseRestoreArchive(FailsPrivateDNSSECMetadata|AcceptsPublicDNSSECMetadata)' -count=1 -v`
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

- Baseline source before this slice: `0dba9129`
- Pending slice files:
  - `services/manager-api/internal/backup/backup.go`
  - `services/manager-api/internal/backup/backup_test.go`

## Remaining Limits

- No HSM-backed DNSSEC custody ceremony or non-exportability proof.
- No exact pinned PowerDNS PKCS11 signer qualification.
- No PostgreSQL physical backup, WAL archiving, or PITR restore.
- No isolated destructive restore target or controlled production cutover.
- No Manager collection of Agent local journal bytes.
- No recovery epoch assignment after destructive database restore.
- No post-restore Manager/PowerDNS/independent authoritative reconciliation execution.
- No stale-writer rejection proven after a destructive restored database state.
- No actual forward recovery generation after restore.

HDNS-B0014 remains In Progress.
