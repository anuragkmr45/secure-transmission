# Backup Recovery Metadata Artifacts Current Evidence

Commit under test: `e38a4b36a2712643cd04f8b9a81fe2a6b2d21621`.

Scope: M4 backup/restore maturity increment. This extends the existing portable JSON backup archive with recovery metadata artifacts needed for later restore planning and custody review. It is not PostgreSQL PITR, not database replacement, and not Agent local-journal capture.

## Implemented Behavior

- Full backup archives now include `manager/audit-events.json`.
- Full backup archives now include redacted TSIG metadata in `manager/tsig-keys.json`.
- Full backup archives now include DNSSEC metadata in:
  - `manager/dnssec-status.json`
  - `manager/dnssec-keys.json`
  - `manager/dnssec-trust-anchors.json`
- Full backup archives now include desired-state signing metadata in `metadata/signing-key-metadata.json` without private signing-key material.
- Full backup archives now include `metadata/agent-journal-backup-policy.json`, explicitly recording that Agent durable inbox, local journal, durable fence state, last-known-good state, and enrolled identity remain node-local artifacts that must be backed up on each Agent host.
- Restore replay-safety artifacts remain present as `manager/zone-desired-states.json` and `manager/node-desired-states.json`.

## Verification

Passed:

- Dockerized focused Go test:
  - `go test ./internal/api -run 'Test(Backup|Restore|SupportBundle)' -count=1 -v`
- `make test-manager`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`

The backup API regression seeds a TSIG key, creates a full backup through the public API, verifies the manifest contains the new audit, TSIG, DNSSEC, signing-key metadata, and Agent journal policy artifacts, then reads `manager/tsig-keys.json` from the tar.gz archive to prove the raw TSIG material is absent and the TSIG preview is redacted.

## Remaining Gaps

- No PostgreSQL physical backup, WAL archiving, or PITR restore.
- No isolated restore target or controlled cutover.
- No destructive database replacement.
- No Agent local journal bytes are collected by the Manager backup archive.
- No recovery epoch assignment after database restore.
- No post-restore Manager/PowerDNS reconciliation.
- No measured RTO/RPO.
- No production backup custody ceremony or independent restore acceptance.
