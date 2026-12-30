# Restore Metadata Prefix Field Guard Current Evidence

Scope: M4 backup/restore maturity increment for non-destructive restore
rehearsal. This hardens recovery metadata preflight by rejecting sensitive
audit and DNSSEC custody fields even when the private marker is embedded in a
longer field name. It is not PostgreSQL WAL/PITR restore, destructive database
replacement, isolated restore-target proof, post-restore reconciliation, or
production DR certification.

## Current Behavior

- `RehearseRestoreArchive` still accepts public DNSSEC recovery metadata such
  as `DNSKEY`, `DS`, key tag, key type, algorithm, status, and trust-anchor
  publication fields.
- `RehearseRestoreArchive` still accepts redacted audit metadata and public
  audit integrity fields such as `eventHash` and `previousHash`.
- DNSSEC recovery metadata now fails restore rehearsal when field names contain
  private custody markers such as `private`, `secret`, or `credential`, even
  when the exact field name was not enumerated, for example `kskPrivateKey`.
- Audit recovery metadata now fails restore rehearsal when field names contain
  sensitive markers such as `password`, `secret`, `token`, `apiKey`,
  `credential`, or `private`, even when the exact field name was not
  enumerated, for example `previousApiToken`.
- Failures are reported as restore recovery-metadata preflight warnings and
  retain the destructive boundary message that database replacement remains
  blocked.

## Verification

Passed:

- Expected-red focused Dockerized DNSSEC metadata regression before
  implementation:
  - `docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/repo -w /repo/services/manager-api golang:1.22-alpine go test ./internal/backup -run TestRehearseRestoreArchiveFailsPrivateDNSSECMetadata -count=1`
- Focused Dockerized restore metadata regressions:
  - `docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/repo -w /repo/services/manager-api golang:1.22-alpine go test ./internal/backup -run 'TestRehearseRestoreArchive(FailsSensitiveAuditMetadata|FailsPrivateDNSSECMetadata|AcceptsRedactedAuditMetadata|AcceptsPublicDNSSECMetadata)' -count=1`
- Full Dockerized backup package regression:
  - `docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/repo -w /repo/services/manager-api golang:1.22-alpine go test ./internal/backup -count=1`
- Dockerized Manager backup/restore/support API subset:
  - `docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/repo -w /repo/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestBackup|TestRestore|TestSupportBundle' -count=1`
- Full Manager regression:
  - `make test-manager`
- Static and hygiene gates:
  - `make fmt-check`
  - `python3 scripts/quality/validate_tracker.py`
  - `make docs-check`
  - `make secret-scan`
  - `git diff --check`
  - `python3 scripts/quality/update_active_execution_index.py --validate-only`

## Reviewed Source

- Baseline source before this slice: `7f6c554b174cff3d284c2a39220add8f1937e9ea`
- Pending slice files:
  - `services/manager-api/internal/backup/backup.go`
    - SHA-256: `6f580822cce4d5155c544848d5ac1506029c3d8b2af8060afd3c21a1c846acb9`
  - `services/manager-api/internal/backup/backup_test.go`
    - SHA-256: `1178f3ea5736f46d8322645f612b2f8825a5164cc7fabd87d26df126203ed539`

## Remaining Limits

- No PostgreSQL physical backup, WAL archiving, or PITR restore.
- No isolated destructive restore target or controlled production cutover.
- No Manager collection of Agent local journal bytes.
- No recovery epoch assignment after destructive database restore.
- No post-restore Manager/PowerDNS/independent authoritative reconciliation
  execution.
- No stale-writer rejection proven after a destructive restored database state.
- No actual forward recovery generation after restore.
- No production custody ceremony, clean-target T0398, UAT, release, or GA
  evidence.

HDNS-B0014 remains In Progress.
