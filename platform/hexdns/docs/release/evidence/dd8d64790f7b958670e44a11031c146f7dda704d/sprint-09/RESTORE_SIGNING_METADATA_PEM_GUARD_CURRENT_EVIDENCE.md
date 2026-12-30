---
title: Restore signing metadata PEM guard evidence
status: current-worktree evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0014]
---

# Restore Signing Metadata PEM Guard Evidence

Scope: M4 backup/restore maturity increment for non-destructive restore
rehearsal. This hardens recovery metadata preflight so alternate private-key
PEM labels embedded in `metadata/signing-key-metadata.json` are treated as
private custody material. It is not PostgreSQL WAL/PITR restore, not
destructive database replacement, not signing-key custody ceremony proof, and
not production DR certification.

## Current Behavior

- `RehearseRestoreArchive` continues to validate backup archive checksum,
  manifest artifact metadata, replay-safety metadata, and recovery metadata
  before any restore result can be considered usable.
- Signing-key recovery metadata already rejected explicit private/local field
  names such as `privateKeyFile` and sensitive strings such as
  `BEGIN PRIVATE KEY`.
- This slice extends sensitive string detection to PEM private-key blocks whose
  label includes an algorithm or implementation qualifier, such as
  `BEGIN RSA PRIVATE KEY` or `BEGIN OPENSSH PRIVATE KEY`.
- A backup with valid replay-safety high-water metadata but private key
  material embedded under a nominally public signing-key field now fails restore
  rehearsal with a recovery-metadata warning and preserves the destructive
  boundary message that database replacement remains blocked.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/backup/backup.go` | `6f580822cce4d5155c544848d5ac1506029c3d8b2af8060afd3c21a1c846acb9` |
| `services/manager-api/internal/backup/backup_test.go` | `1178f3ea5736f46d8322645f612b2f8825a5164cc7fabd87d26df126203ed539` |

## Verification

Expected-red before implementation:

- `docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/repo -w /repo/services/manager-api golang:1.22-alpine go test ./internal/backup -run TestRehearseRestoreArchiveFailsAlternatePrivateSigningKeyPEM -count=1`
  failed because restore rehearsal succeeded with `BEGIN RSA PRIVATE KEY`
  material embedded in signing-key metadata.

Passed after implementation:

- Focused Dockerized PEM guard regression:
  - `docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/repo -w /repo/services/manager-api golang:1.22-alpine go test ./internal/backup -run TestRehearseRestoreArchiveFailsAlternatePrivateSigningKeyPEM -count=1`
- Full Dockerized backup package regression:
  - `docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/repo -w /repo/services/manager-api golang:1.22-alpine go test ./internal/backup -count=1`
- Dockerized Manager backup/restore/support API subset:
  - `docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/repo -w /repo/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestBackup|TestRestore|TestSupportBundle' -count=1`
- Full Manager regression:
  - `make test-manager`
- Static, contract, documentation, security, and hygiene gates:
  - `make fmt-check`
  - `python3 scripts/quality/validate_tracker.py`
  - `make docs-check`
  - `make secret-scan`
  - `git diff --check`
  - `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/update_active_execution_index.py`
  - `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/update_active_execution_index.py --validate-only`
  - `make contract-check-strict`

`make contract-check-strict` initially failed on the pre-existing stale
HexShield candidate source pin for `services/manager-api/openapi/openapi.yaml`.
The candidate manifest was repinned to current reviewed HEAD
`27024565fd8c17187640c231783f939c2ea1d236` without changing contract
material, after which `make contract-check-strict` passed.

Cleanup audit found no project-scoped lab/HexDNS Docker containers, volumes,
or transient cache/build artifacts to remove.

## Remaining Limits

- No PostgreSQL physical backup, WAL archiving, or PITR restore.
- No isolated destructive restore target or controlled production cutover.
- No Manager collection of Agent local journal bytes.
- No recovery epoch assignment after destructive database restore.
- No post-restore Manager/PowerDNS/independent authoritative reconciliation
  execution.
- No stale-writer rejection proven after a destructive restored database state.
- No actual forward recovery generation after restore.
- No production backup-custody or signing-key custody ceremony.

HDNS-B0014 remains In Progress.
